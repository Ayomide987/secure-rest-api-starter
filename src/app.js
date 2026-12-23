'use strict';
/**
 * Secure REST API starter — LAB PROJECT by Ayomide Titus Alonge.
 * Zero dependencies: Node.js built-ins only (http, crypto).
 * In-memory store on purpose: the point is the security mechanics,
 * not a database. See README for what a production version changes.
 */
const http = require('node:http');
const crypto = require('node:crypto');

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const nowSec = () => Math.floor(Date.now() / 1000);

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$16384$8$1$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}
function verifyPassword(password, stored) {
  try {
    const [, N, r, p, saltB64, hashB64] = stored.split('$');
    const expected = Buffer.from(hashB64, 'base64url');
    const actual = crypto.scryptSync(password, Buffer.from(saltB64, 'base64url'),
      expected.length, { N: +N, r: +r, p: +p });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch { return false; }
}
// Dummy hash so "unknown email" costs the same scrypt work as "wrong password"
// (blunts user-enumeration via timing).
const DUMMY_HASH = hashPassword(crypto.randomBytes(24).toString('hex'));

function createApp(options = {}) {
  const config = {
    jwtSecret: options.jwtSecret ?? process.env.JWT_SECRET ?? 'demo-only-change-me-in-production',
    accessTtlSec: options.accessTtlSec ?? +(process.env.ACCESS_TTL_SECONDS || 900),
    refreshTtlSec: options.refreshTtlSec ?? +(process.env.REFRESH_TTL_SECONDS || 7 * 24 * 3600),
    adminEmails: new Set((options.adminEmails ??
      (process.env.ADMIN_EMAILS || '').split(',')).map((e) => e.trim().toLowerCase()).filter(Boolean)),
    rateLimit: options.rateLimit ?? { windowMs: 60_000, max: 120 },
    authRateLimit: options.authRateLimit ?? { windowMs: 60_000, max: 10 },
  };

  const users = new Map();        // id -> user
  const usersByEmail = new Map(); // email -> id
  const refreshTokens = new Map();// sha256(token) -> {userId, familyId, expiresAt, used, revoked}
  const notes = new Map();        // id -> note
  const auditLog = [];            // {ts, event, userId, ip, detail}
  const buckets = new Map();      // rate-limit key -> {count, resetAt}

  const audit = (event, req, userId = null, detail = '') =>
    auditLog.push({ ts: new Date().toISOString(), event, userId, ip: req.socket.remoteAddress, detail });

  function signAccessToken(user, ttlSec = config.accessTtlSec) {
    const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    const payload = b64url(JSON.stringify({
      sub: user.id, role: user.role, type: 'access',
      iat: nowSec(), exp: nowSec() + ttlSec, jti: crypto.randomUUID(),
    }));
    const sig = crypto.createHmac('sha256', config.jwtSecret)
      .update(`${header}.${payload}`).digest('base64url');
    return `${header}.${payload}.${sig}`;
  }
  function verifyAccessToken(token) {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) return null;
    const [header, payload, sig] = parts;
    const expected = crypto.createHmac('sha256', config.jwtSecret)
      .update(`${header}.${payload}`).digest();
    const given = Buffer.from(sig, 'base64url');
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
    let claims;
    try { claims = JSON.parse(Buffer.from(payload, 'base64url').toString()); } catch { return null; }
    if (claims.type !== 'access' || !claims.sub || claims.exp <= nowSec()) return null;
    return claims;
  }

  function issueRefreshToken(userId, familyId = crypto.randomUUID()) {
    const token = crypto.randomBytes(48).toString('base64url');
    refreshTokens.set(sha256(token), {
      userId, familyId, expiresAt: Date.now() + config.refreshTtlSec * 1000,
      used: false, revoked: false,
    });
    return token;
  }
  function tokenPair(user, familyId) {
    return {
      accessToken: signAccessToken(user),
      refreshToken: issueRefreshToken(user.id, familyId),
      tokenType: 'Bearer', expiresIn: config.accessTtlSec,
    };
  }
  const publicUser = (u) => ({ id: u.id, email: u.email, name: u.name, role: u.role, createdAt: u.createdAt });

  function rateLimited(key, { windowMs, max }) {
    const now = Date.now();
    let b = buckets.get(key);
    if (!b || b.resetAt <= now) { b = { count: 0, resetAt: now + windowMs }; buckets.set(key, b); }
    b.count += 1;
    return { limited: b.count > max, remaining: Math.max(0, max - b.count), resetAt: b.resetAt };
  }

  function send(req, res, status, body, extraHeaders = {}) {
    res.writeHead(status, {
      'Content-Type': 'application/json',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Cache-Control': 'no-store',
      'X-Request-Id': req.requestId,
      ...extraHeaders,
    });
    res.end(JSON.stringify(body));
  }
  const fail = (req, res, status, code, message, details) =>
    send(req, res, status, { error: { code, message, ...(details ? { details } : {}) }, requestId: req.requestId });

  function readBody(req) {
    return new Promise((resolve, reject) => {
      let size = 0; const chunks = [];
      req.on('data', (c) => {
        size += c.length;
        if (size > 64 * 1024) { reject(Object.assign(new Error('body too large'), { status: 413, code: 'PAYLOAD_TOO_LARGE' })); req.destroy(); }
        else chunks.push(c);
      });
      req.on('end', () => {
        if (!chunks.length) return resolve({});
        try { resolve(JSON.parse(Buffer.concat(chunks).toString())); }
        catch { reject(Object.assign(new Error('invalid JSON'), { status: 400, code: 'INVALID_JSON' })); }
      });
      req.on('error', reject);
    });
  }

  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  function validateCredentials(body) {
    const details = [];
    if (typeof body.email !== 'string' || !EMAIL_RE.test(body.email) || body.email.length > 254)
      details.push({ field: 'email', issue: 'must be a valid email address' });
    if (typeof body.password !== 'string' || body.password.length < 10 || body.password.length > 128)
      details.push({ field: 'password', issue: 'must be 10-128 characters' });
    if (body.name !== undefined && (typeof body.name !== 'string' || body.name.trim().length < 1 || body.name.length > 80))
      details.push({ field: 'name', issue: 'must be 1-80 characters' });
    return details;
  }
  function validateNote(body, partial = false) {
    const details = [];
    if ((!partial || body.title !== undefined) &&
        (typeof body.title !== 'string' || !body.title.trim() || body.title.length > 120))
      details.push({ field: 'title', issue: 'required, 1-120 characters' });
    if (body.body !== undefined && (typeof body.body !== 'string' || body.body.length > 5000))
      details.push({ field: 'body', issue: 'must be a string up to 5000 characters' });
    return details;
  }

  function authenticate(req, res) {
    const [scheme, token] = String(req.headers.authorization || '').split(' ');
    const claims = scheme === 'Bearer' ? verifyAccessToken(token) : null;
    const user = claims && users.get(claims.sub);
    if (!user) { fail(req, res, 401, 'UNAUTHORIZED', 'Missing, invalid or expired access token'); return null; }
    return user;
  }
  function requireRole(req, res, user, role) {
    if (user.role !== role) {
      audit('rbac_denied', req, user.id, `${req.method} ${req.url} requires ${role}`);
      fail(req, res, 403, 'FORBIDDEN', `Requires role: ${role}`);
      return false;
    }
    return true;
  }

  const server = http.createServer(async (req, res) => {
    req.requestId = crypto.randomUUID();
    const url = new URL(req.url, 'http://localhost');
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const ip = req.socket.remoteAddress || 'unknown';
    try {
      // General per-IP rate limit on everything.
      const general = rateLimited(`ip:${ip}`, config.rateLimit);
      if (general.limited)
        return fail(req, res, 429, 'RATE_LIMITED', 'Too many requests, slow down');

      if (req.method === 'GET' && path === '/health')
        return send(req, res, 200, { status: 'ok', service: 'secure-rest-api-lab', time: new Date().toISOString() });

      const isAuthRoute = path.startsWith('/auth/');
      if (isAuthRoute && req.method === 'POST') {
        const auth = rateLimited(`auth:${ip}`, config.authRateLimit);
        if (auth.limited) {
          audit('rate_limited', req, null, path);
          return send(req, res, 429,
            { error: { code: 'RATE_LIMITED', message: 'Too many auth attempts, slow down' }, requestId: req.requestId },
            { 'Retry-After': String(Math.ceil((auth.resetAt - Date.now()) / 1000)) });
        }
      }

      if (req.method === 'POST' && path === '/auth/register') {
        const body = await readBody(req);
        const details = validateCredentials(body);
        if (details.length) return fail(req, res, 422, 'VALIDATION_ERROR', 'Invalid input', details);
        const email = body.email.toLowerCase();
        if (usersByEmail.has(email)) return fail(req, res, 409, 'EMAIL_TAKEN', 'Email already registered');
        const user = {
          id: crypto.randomUUID(), email, name: (body.name || '').trim() || email.split('@')[0],
          // Role is NEVER taken from the request body. Admin only via ADMIN_EMAILS allowlist.
          role: config.adminEmails.has(email) ? 'admin' : 'user',
          passwordHash: hashPassword(body.password), createdAt: new Date().toISOString(),
        };
        users.set(user.id, user); usersByEmail.set(email, user.id);
        audit('register', req, user.id, email);
        return send(req, res, 201, { user: publicUser(user), ...tokenPair(user) });
      }

      if (req.method === 'POST' && path === '/auth/login') {
        const body = await readBody(req);
        const details = validateCredentials(body);
        if (details.length) return fail(req, res, 422, 'VALIDATION_ERROR', 'Invalid input', details);
        const email = body.email.toLowerCase();
        const user = users.get(usersByEmail.get(email));
        // Always run scrypt, even for unknown emails (timing equalisation).
        const ok = verifyPassword(body.password, user ? user.passwordHash : DUMMY_HASH);
        if (!user || !ok) {
          audit('login_failed', req, user?.id ?? null, email);
          return fail(req, res, 401, 'INVALID_CREDENTIALS', 'Invalid email or password');
        }
        audit('login_success', req, user.id, email);
        return send(req, res, 200, { user: publicUser(user), ...tokenPair(user) });
      }

      if (req.method === 'POST' && path === '/auth/refresh') {
        const body = await readBody(req);
        if (typeof body.refreshToken !== 'string' || !body.refreshToken)
          return fail(req, res, 422, 'VALIDATION_ERROR', 'Invalid input',
            [{ field: 'refreshToken', issue: 'required' }]);
        const record = refreshTokens.get(sha256(body.refreshToken));
        if (!record || record.revoked || record.expiresAt <= Date.now())
          return fail(req, res, 401, 'INVALID_REFRESH_TOKEN', 'Refresh token invalid or expired');
        if (record.used) {
          // REUSE DETECTION: an already-rotated token was presented again.
          // Assume theft: revoke the whole token family, force re-login.
          for (const r of refreshTokens.values()) if (r.familyId === record.familyId) r.revoked = true;
          audit('refresh_reuse_detected', req, record.userId, `family ${record.familyId} revoked`);
          return fail(req, res, 401, 'REFRESH_TOKEN_REUSED', 'Refresh token reuse detected; session revoked');
        }
        record.used = true;
        const user = users.get(record.userId);
        audit('refresh', req, user.id);
        return send(req, res, 200, tokenPair(user, record.familyId));
      }

      if (req.method === 'POST' && path === '/auth/logout') {
        const body = await readBody(req);
        if (typeof body.refreshToken === 'string') {
          const record = refreshTokens.get(sha256(body.refreshToken));
          if (record) {
            for (const r of refreshTokens.values()) if (r.familyId === record.familyId) r.revoked = true;
            audit('logout', req, record.userId);
          }
        }
        return send(req, res, 200, { ok: true }); // idempotent, reveals nothing
      }

      if (req.method === 'GET' && path === '/me') {
        const user = authenticate(req, res); if (!user) return;
        return send(req, res, 200, { user: publicUser(user) });
      }

      if (req.method === 'GET' && path === '/admin/users') {
        const user = authenticate(req, res); if (!user) return;
        if (!requireRole(req, res, user, 'admin')) return;
        return send(req, res, 200, { users: [...users.values()].map(publicUser) });
      }
      if (req.method === 'GET' && path === '/admin/audit-log') {
        const user = authenticate(req, res); if (!user) return;
        if (!requireRole(req, res, user, 'admin')) return;
        return send(req, res, 200, { events: auditLog.slice(-200) });
      }

      // Notes CRUD — every operation is ownership-scoped.
      if (path === '/notes' && req.method === 'POST') {
        const user = authenticate(req, res); if (!user) return;
        const body = await readBody(req);
        const details = validateNote(body);
        if (details.length) return fail(req, res, 422, 'VALIDATION_ERROR', 'Invalid input', details);
        const note = {
          id: crypto.randomUUID(), ownerId: user.id, title: body.title.trim(),
          body: body.body || '', createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
        };
        notes.set(note.id, note);
        return send(req, res, 201, { note });
      }
      if (path === '/notes' && req.method === 'GET') {
        const user = authenticate(req, res); if (!user) return;
        const mine = [...notes.values()].filter((n) => n.ownerId === user.id);
        return send(req, res, 200, { notes: mine });
      }
      const noteMatch = path.match(/^\/notes\/([\w-]+)$/);
      if (noteMatch && ['GET', 'PATCH', 'DELETE'].includes(req.method)) {
        const user = authenticate(req, res); if (!user) return;
        const note = notes.get(noteMatch[1]);
        // 404 (not 403) for someone else's note: don't confirm it exists.
        if (!note || note.ownerId !== user.id)
          return fail(req, res, 404, 'NOT_FOUND', 'Note not found');
        if (req.method === 'GET') return send(req, res, 200, { note });
        if (req.method === 'DELETE') { notes.delete(note.id); return send(req, res, 200, { ok: true }); }
        const body = await readBody(req);
        const details = validateNote(body, true);
        if (details.length) return fail(req, res, 422, 'VALIDATION_ERROR', 'Invalid input', details);
        if (body.title !== undefined) note.title = body.title.trim();
        if (body.body !== undefined) note.body = body.body;
        note.updatedAt = new Date().toISOString();
        return send(req, res, 200, { note });
      }

      return fail(req, res, 404, 'NOT_FOUND', 'Route not found');
    } catch (err) {
      if (err.status) return fail(req, res, err.status, err.code || 'BAD_REQUEST', err.message);
      console.error(err);
      return fail(req, res, 500, 'INTERNAL_ERROR', 'Something went wrong'); // no stack leak
    }
  });

  return { server, config, _internals: { users, notes, auditLog, signAccessToken } };
}

module.exports = { createApp };
