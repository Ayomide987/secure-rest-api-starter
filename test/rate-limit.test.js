'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../src/app');

// Separate app instance with a tight auth limit so the test is fast and isolated.
let server, base;
before(async () => {
  const app = createApp({
    jwtSecret: 'test-secret',
    rateLimit: { windowMs: 60_000, max: 1000 },
    authRateLimit: { windowMs: 60_000, max: 3 },
  });
  server = app.server;
  await new Promise((r) => server.listen(0, r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

test('auth rate limit returns 429 with Retry-After after the limit', async () => {
  const attempt = () => fetch(base + '/auth/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'nobody@example.com', password: 'whatever-12345' }),
  });
  for (let i = 0; i < 3; i++) assert.equal((await attempt()).status, 401);
  const blocked = await attempt();
  assert.equal(blocked.status, 429);
  assert.ok(blocked.headers.get('retry-after'));
  const json = await blocked.json();
  assert.equal(json.error.code, 'RATE_LIMITED');
});
