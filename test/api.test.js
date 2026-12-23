'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../src/app');

let server, base, internals;
const ADMIN = 'admin@example.com';

before(async () => {
  const app = createApp({
    jwtSecret: 'test-secret-not-for-production',
    adminEmails: [ADMIN],
    rateLimit: { windowMs: 60_000, max: 1000 },
    authRateLimit: { windowMs: 60_000, max: 100 },
  });
  server = app.server; internals = app._internals;
  await new Promise((r) => server.listen(0, r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

async function call(method, path, { body, token } = {}) {
  const res = await fetch(base + path, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: res.status, json: await res.json().catch(() => ({})) };
}
const register = (email, password = 'correct-horse-10') =>
  call('POST', '/auth/register', { body: { email, password, name: 'Test User' } });

test('health endpoint responds ok', async () => {
  const r = await call('GET', '/health');
  assert.equal(r.status, 200);
  assert.equal(r.json.status, 'ok');
});

test('register returns user + token pair, password never echoed', async () => {
  const r = await register('ada@example.com');
  assert.equal(r.status, 201);
  assert.equal(r.json.user.email, 'ada@example.com');
  assert.equal(r.json.user.role, 'user');
  assert.ok(r.json.accessToken && r.json.refreshToken);
  assert.ok(!JSON.stringify(r.json).includes('correct-horse'));
  assert.ok(!JSON.stringify(r.json).toLowerCase().includes('passwordhash'));
});

test('role in request body is ignored (no self-promotion to admin)', async () => {
  const r = await call('POST', '/auth/register',
    { body: { email: 'mallory@example.com', password: 'correct-horse-10', role: 'admin' } });
  assert.equal(r.status, 201);
  assert.equal(r.json.user.role, 'user');
});

test('duplicate email is rejected with 409', async () => {
  const r = await register('ada@example.com');
  assert.equal(r.status, 409);
  assert.equal(r.json.error.code, 'EMAIL_TAKEN');
});

test('validation errors use the error envelope (422 + details)', async () => {
  const r = await call('POST', '/auth/register', { body: { email: 'not-an-email', password: 'short' } });
  assert.equal(r.status, 422);
  assert.equal(r.json.error.code, 'VALIDATION_ERROR');
  assert.equal(r.json.error.details.length, 2);
  assert.ok(r.json.requestId);
});

test('login works; wrong password and unknown email both give generic 401', async () => {
  const ok = await call('POST', '/auth/login', { body: { email: 'ada@example.com', password: 'correct-horse-10' } });
  assert.equal(ok.status, 200);
  assert.ok(ok.json.accessToken);
  const wrong = await call('POST', '/auth/login', { body: { email: 'ada@example.com', password: 'wrong-password-1' } });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.json.error.code, 'INVALID_CREDENTIALS');
  const ghost = await call('POST', '/auth/login', { body: { email: 'ghost@example.com', password: 'whatever-12345' } });
  assert.equal(ghost.status, 401);
  assert.equal(ghost.json.error.message, wrong.json.error.message); // no enumeration
});

test('protected route rejects missing, garbage and expired tokens', async () => {
  assert.equal((await call('GET', '/me')).status, 401);
  assert.equal((await call('GET', '/me', { token: 'garbage.token.here' })).status, 401);
  const user = [...internals.users.values()].find((u) => u.email === 'ada@example.com');
  const expired = internals.signAccessToken(user, -10); // already expired
  assert.equal((await call('GET', '/me', { token: expired })).status, 401);
  const tampered = expired.slice(0, -2) + 'xx';
  assert.equal((await call('GET', '/me', { token: tampered })).status, 401);
});

test('RBAC: normal user denied admin routes, allowlisted admin allowed', async () => {
  const ada = await call('POST', '/auth/login', { body: { email: 'ada@example.com', password: 'correct-horse-10' } });
  const denied = await call('GET', '/admin/users', { token: ada.json.accessToken });
  assert.equal(denied.status, 403);
  assert.equal(denied.json.error.code, 'FORBIDDEN');

  const admin = await register(ADMIN);
  assert.equal(admin.json.user.role, 'admin');
  const allowed = await call('GET', '/admin/users', { token: admin.json.accessToken });
  assert.equal(allowed.status, 200);
  assert.ok(allowed.json.users.length >= 3);
});

test('notes CRUD is ownership-scoped (broken access control proof)', async () => {
  const a = await register('owner@example.com');
  const b = await register('intruder@example.com');
  const created = await call('POST', '/notes',
    { token: a.json.accessToken, body: { title: 'Secret plans', body: 'mine only' } });
  assert.equal(created.status, 201);
  const id = created.json.note.id;

  // Intruder cannot read, patch or delete it — and gets 404, not confirmation it exists.
  assert.equal((await call('GET', `/notes/${id}`, { token: b.json.accessToken })).status, 404);
  assert.equal((await call('PATCH', `/notes/${id}`, { token: b.json.accessToken, body: { title: 'pwned' } })).status, 404);
  assert.equal((await call('DELETE', `/notes/${id}`, { token: b.json.accessToken })).status, 404);
  const bList = await call('GET', '/notes', { token: b.json.accessToken });
  assert.equal(bList.json.notes.length, 0);

  // Owner can.
  const got = await call('GET', `/notes/${id}`, { token: a.json.accessToken });
  assert.equal(got.json.note.title, 'Secret plans');
  const patched = await call('PATCH', `/notes/${id}`, { token: a.json.accessToken, body: { title: 'Updated' } });
  assert.equal(patched.json.note.title, 'Updated');
  assert.equal((await call('DELETE', `/notes/${id}`, { token: a.json.accessToken })).status, 200);
  assert.equal((await call('GET', `/notes/${id}`, { token: a.json.accessToken })).status, 404);
});

test('refresh rotation works once; reuse revokes the whole family', async () => {
  const login = await call('POST', '/auth/login', { body: { email: 'ada@example.com', password: 'correct-horse-10' } });
  const first = login.json.refreshToken;
  const rotated = await call('POST', '/auth/refresh', { body: { refreshToken: first } });
  assert.equal(rotated.status, 200);
  assert.ok(rotated.json.accessToken);
  assert.notEqual(rotated.json.refreshToken, first);

  // Replaying the old token = reuse -> family revoked, newest token also dead.
  const reuse = await call('POST', '/auth/refresh', { body: { refreshToken: first } });
  assert.equal(reuse.status, 401);
  assert.equal(reuse.json.error.code, 'REFRESH_TOKEN_REUSED');
  const newest = await call('POST', '/auth/refresh', { body: { refreshToken: rotated.json.refreshToken } });
  assert.equal(newest.status, 401);
});

test('logout revokes the refresh family', async () => {
  const login = await call('POST', '/auth/login', { body: { email: 'ada@example.com', password: 'correct-horse-10' } });
  assert.equal((await call('POST', '/auth/logout', { body: { refreshToken: login.json.refreshToken } })).status, 200);
  assert.equal((await call('POST', '/auth/refresh', { body: { refreshToken: login.json.refreshToken } })).status, 401);
});

test('audit log records auth events and is admin-only', async () => {
  const admin = await call('POST', '/auth/login', { body: { email: ADMIN, password: 'correct-horse-10' } });
  const r = await call('GET', '/admin/audit-log', { token: admin.json.accessToken });
  assert.equal(r.status, 200);
  const events = r.json.events.map((e) => e.event);
  for (const expected of ['register', 'login_success', 'login_failed', 'refresh', 'refresh_reuse_detected', 'rbac_denied', 'logout'])
    assert.ok(events.includes(expected), `audit log missing ${expected}`);
});

test('unknown route returns enveloped 404', async () => {
  const r = await call('GET', '/nope');
  assert.equal(r.status, 404);
  assert.equal(r.json.error.code, 'NOT_FOUND');
});
