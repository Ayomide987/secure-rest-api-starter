# Secure REST API Starter

**Lab project** by **Ayomide Titus Alonge** (Ibadan, Nigeria) — Portfolio Lab #1: Backend & API Security.

A production-shaped REST API built with **zero dependencies** — Node.js built-ins only
(`http`, `crypto`, `node:test`). No framework, no npm install, nothing to audit in a
supply chain. Clone it, run it, read every line: the whole service is one readable file.

> **Honest label:** this is a lab project built to prove API-security skills. It is not
> client work and it is not a production deployment — the store is in-memory and it
> terminates no TLS. [What production changes](#what-a-production-version-changes) is
> listed explicitly below.

## The problem

Most portfolio APIs prove CRUD. Hiring managers for backend/security roles probe the
parts that actually get breached: password storage, token lifecycle, broken access
control (OWASP API1/API5), credential stuffing, user enumeration, and whether anyone
is logging auth events. This starter implements each of those deliberately, with tests
that attack them.

## Features

- **Passwords:** scrypt (N=16384, r=8, p=1), per-user 16-byte salt, `timingSafeEqual`
  comparison. Unknown emails run scrypt against a dummy hash, so login timing does not
  reveal whether an account exists; error messages are identical too.
- **Access tokens:** HS256 JWT, 15-minute default life, `exp`/`iat`/`jti`/`role` claims,
  HMAC verified in constant time.
- **Refresh tokens:** opaque 48-byte random values, stored only as SHA-256 hashes,
  **rotated on every use**, grouped into families. Replaying an already-rotated token
  triggers **reuse detection**: the whole family is revoked and the event is audited —
  the standard response to a stolen refresh token.
- **RBAC:** `user` / `admin`. Role is never read from the request body (a test tries to
  self-promote and fails); admins are granted only via the `ADMIN_EMAILS` allowlist.
- **Ownership checks:** notes are scoped to their owner on every operation. Another
  user's note returns **404, not 403**, so its existence is never confirmed.
- **Rate limiting:** per-IP general limit plus a stricter per-IP auth limit
  (credential-stuffing brake), `429` with `Retry-After`.
- **Validation & errors:** field-level validation, 64 KB body cap, one consistent error
  envelope `{ error: { code, message, details? }, requestId }`, no stack traces leaked.
- **Audit log:** register, login success/failure, refresh, reuse detection, logout,
  RBAC denials and rate-limit hits — readable by admins at `GET /admin/audit-log`.
- **Hardening headers:** `nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`,
  per-request `X-Request-Id`.

## Architecture

```mermaid
flowchart LR
  Client -->|Bearer access token| API[Node http server<br/>src/app.js]
  API --> RL[Rate limiter<br/>per-IP + auth]
  API --> Auth[Auth<br/>scrypt + HS256 JWT]
  API --> RBAC[RBAC + ownership checks]
  API --> Store[(In-memory store<br/>users · notes · refresh hashes)]
  API --> Audit[Audit log<br/>admin-only]
```

```text
src/app.js      the whole service (createApp, injectable config for tests)
src/server.js   entry point: env config + listen
test/           node:test suites (API behaviour + rate limiting)
openapi.yaml    OpenAPI 3.0 spec for every endpoint
```

**Why Node built-ins instead of Express + libraries?** Two reasons. First, it runs
anywhere Node 18+ runs, with no install step and no dependency risk. Second, it forces
the security mechanics into the open: a reviewer can see exactly how tokens are signed,
passwords hashed and access checked, instead of trusting middleware. In a real product
I would use a framework and vetted libraries — and be able to explain what they do,
because I have built the primitives here.

## Run it

```bash
node src/server.js          # http://localhost:3000  (no npm install needed)
# optional config — see .env.example
JWT_SECRET=$(node -e "console.log(require('crypto').randomBytes(48).toString('hex'))") \
ADMIN_EMAILS=you@example.com node src/server.js
```

Without `JWT_SECRET` the server warns and uses a clearly-marked demo default. Never use
that default anywhere real.

## Try it

```bash
# health
curl localhost:3000/health

# register (note: adding "role":"admin" to this body does nothing — try it)
curl -X POST localhost:3000/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct-horse-10","name":"Ada"}'

# login -> copy accessToken / refreshToken from the response
curl -X POST localhost:3000/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct-horse-10"}'

# create and list notes
curl -X POST localhost:3000/notes -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <accessToken>' -d '{"title":"First note","body":"hello"}'
curl localhost:3000/notes -H 'Authorization: Bearer <accessToken>'

# rotate the refresh token — then replay the OLD one and watch the family get revoked
curl -X POST localhost:3000/auth/refresh -H 'Content-Type: application/json' \
  -d '{"refreshToken":"<refreshToken>"}'
```

## Tests

```bash
npm test        # node --test, zero dependencies
```

14 tests cover: health, registration (and that password material never leaks),
self-promotion attempt, duplicate email, validation envelope, login + generic 401 for
wrong password *and* unknown email, missing/garbage/expired/tampered tokens, RBAC
denial and admin access, ownership denial on read/patch/delete/list, refresh rotation,
reuse detection revoking the family, logout revocation, audit-log contents, enveloped
404s, and the auth rate limit returning `429` with `Retry-After`.

## Security decisions & trade-offs

| Decision | Why | Trade-off |
|---|---|---|
| scrypt from stdlib | Memory-hard, no dependency, parameters stored with the hash for future upgrades | bcrypt/argon2id would be first choice with libraries available |
| Short access token + rotating refresh | Stolen access token dies in minutes; stolen refresh token is detected on reuse | Access tokens cannot be revoked before expiry (kept short for that reason) |
| Refresh tokens hashed at rest | A store leak does not hand out live sessions | Lookup is by hash, so tokens must be high-entropy (48 random bytes) |
| 404 for other users' resources | Prevents ID enumeration confirming existence | Slightly harder debugging; acceptable |
| Identical login errors + dummy-hash timing | Blocks account enumeration | Costs one scrypt per failed attempt (rate limit caps abuse) |
| In-memory store & limiter | Keeps the lab readable and dependency-free | Single instance only; state lost on restart |

## What a production version changes

Postgres (or similar) with migrations · Redis-backed rate limiting across instances ·
TLS termination + HSTS · httpOnly/Secure/SameSite cookies or a BFF pattern for browsers ·
email verification and password reset with single-use expiring tokens · MFA ·
structured logging shipped to a SIEM with alerting on `login_failed` spikes and
`refresh_reuse_detected` · dependency and secret scanning in CI · load and abuse testing.

## Lessons / next steps

Building the primitives by hand made the failure modes concrete: rotation is easy,
*reuse detection* is the part that needs family tracking; RBAC is easy, remembering
that role must never come from the client is the discipline. Next labs in this series
build on it: a SOC log-triage dashboard fed by this audit log, and an intentionally
vulnerable variant of this API with a fix report.

## Author

Ayomide Titus Alonge — founder-builder, Ibadan, Nigeria, working remotely worldwide.
Part of a public portfolio series; every project is labelled shipped / in-build /
lab / concept. This one is a **lab**.
