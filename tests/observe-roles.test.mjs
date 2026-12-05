import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { once } from 'node:events';
import { randomBytes, scryptSync } from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import net from 'node:net';
import os from 'node:os';

// Boots the real server (production mode, synthetic fixtures, temp data dir) and checks
// authorization on the server side for every /api/observe endpoint.
async function fixture(t, extraEnv = {}) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'fx1-observe-'));
  const now = new Date().toISOString();
  const salt = randomBytes(16).toString('hex');
  const password = randomBytes(24).toString('hex');
  const passwordHash = salt + ':' + scryptSync(password, salt, 64).toString('hex');
  const operators = ['admin', 'analyst', 'viewer'].map((role) => ({ id: role, username: role + '-fixture', role, createdAt: now, passwordHash }));
  await writeFile(path.join(dir, 'state.json'), JSON.stringify({ version: 1, operators, settings: { airGapForced: true } }), { mode: 0o600 });
  await writeFile(path.join(dir, 'audit.jsonl'), JSON.stringify({ id: 'prior', timestamp: now, action: 'fixture' }) + '\n', { mode: 0o600 });
  const secret = randomBytes(32).toString('hex');
  const passcode = 'passcode-' + randomBytes(12).toString('hex');
  const probe = net.createServer().listen(0, '127.0.0.1'); await once(probe, 'listening');
  const port = probe.address().port; await new Promise((r) => probe.close(r));
  const entry = fileURLToPath(new URL('../server.ts', import.meta.url));
  const child = spawn(process.execPath, [entry], { cwd: dir, stdio: 'ignore',
    env: { PATH: process.env.PATH, NODE_ENV: 'production', PORT: String(port), FX1_OWNER_ID: 'admin', FX1_DATA_DIR: dir, FX1_SESSION_SECRET: secret, FX1_ADMIN_PASSCODE: passcode, ...extraEnv } });
  const closed = once(child, 'close');
  t.after(async () => { child.kill(); await closed; await rm(dir, { recursive: true, force: true }); });
  const request = (route, token, options = {}) => fetch('http://127.0.0.1:' + port + route, {
    ...options, headers: { 'content-type': 'application/json', 'X-FX1-Client': 'studio', ...(token && { authorization: 'Bearer ' + token }), ...options.headers } });
  for (let i = 0; i < 200; i++) { try { if ((await request('/livez')).ok) break; } catch {} await new Promise((r) => setTimeout(r, 30)); }
  const login = async (role) => {
    const r = await request('/api/auth/login', null, { method: 'POST', body: JSON.stringify({ username: role + '-fixture', password }), headers: { 'X-FX1-Client': 'test' } });
    assert.equal(r.status, 200); return (await r.json()).token;
  };
  return { request, secret, passcode, password, tokens: { admin: await login('admin'), analyst: await login('analyst'), viewer: await login('viewer') } };
}

const ENDPOINTS = { overview: '/api/observe/overview', logs: '/api/observe/logs', security: '/api/observe/security-events' };
const EXPECT = {
  admin: { overview: 200, logs: 200, security: 200 },
  analyst: { overview: 200, logs: 200, security: 403 },
  viewer: { overview: 200, logs: 403, security: 403 },
};

test('every observe endpoint rejects missing, malformed, tampered and forged credentials', async (t) => {
  const f = await fixture(t);
  const [payload, sig] = f.tokens.viewer.split('.');
  const body = JSON.parse(Buffer.from(payload, 'base64url').toString());
  const forged = Buffer.from(JSON.stringify({ ...body, role: 'admin' })).toString('base64url') + '.' + sig;
  const bogus = Buffer.from(JSON.stringify({ sid: 'x', sub: 'admin', role: 'admin', exp: Date.now() + 1e6 })).toString('base64url') + '.AAAA';
  for (const url of Object.values(ENDPOINTS)) {
    for (const token of [null, '', 'garbage', f.tokens.viewer + 'x', forged, bogus, f.secret]) {
      const r = await f.request(url, token);
      assert.equal(r.status, 401, `${url} with ${String(token).slice(0, 12)}`);
      const text = await r.text();
      assert.ok(!text.includes(f.secret));
    }
    // cookie transport is authenticated by the same check
    const viaCookie = await f.request(url, null, { headers: { cookie: '__Host-fx1=' + f.tokens.viewer + 'x' } });
    assert.equal(viaCookie.status, 401);
  }
});

test('role matrix is enforced by the server for every endpoint', async (t) => {
  const f = await fixture(t);
  for (const [role, expected] of Object.entries(EXPECT)) {
    for (const [name, url] of Object.entries(ENDPOINTS)) {
      const r = await f.request(url, f.tokens[role]);
      assert.equal(r.status, expected[name], `${role} ${name}`);
      const text = await r.text();
      if (r.status !== 200) assert.ok(!/"logs"|"events"|"metrics"/.test(text), `${role} ${name} body leaked on denial`);
    }
    // a role cannot be raised by a query string or header
    const sneaky = await f.request(ENDPOINTS.security + '?role=admin', f.tokens[role], { headers: { 'x-role': 'admin', 'x-fx1-role': 'admin' } });
    assert.equal(sneaky.status, EXPECT[role].security);
  }
});

test('observe API is read-only: other methods never succeed', async (t) => {
  const f = await fixture(t);
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) for (const url of Object.values(ENDPOINTS)) {
    const r = await f.request(url, f.tokens.admin, { method, body: '{}' });
    assert.ok(r.status >= 400, `${method} ${url} -> ${r.status}`);
  }
  assert.equal((await f.request('/api/observe/unknown', f.tokens.admin)).status, 404);
});

test('viewers see health only; analysts and administrators see more; counts of restricted data stay hidden', async (t) => {
  const f = await fixture(t);
  await f.request('/api/observe/overview', null); // generates a security event (401)
  const get = async (role) => (await f.request(ENDPOINTS.overview, f.tokens[role])).json();
  const viewer = await get('viewer'), analyst = await get('analyst'), admin = await get('admin');
  assert.deepEqual(viewer.access, { role: 'viewer', logs: false, sensitiveLogs: false });
  assert.deepEqual(analyst.access, { role: 'analyst', logs: true, sensitiveLogs: false });
  assert.deepEqual(admin.access, { role: 'admin', logs: true, sensitiveLogs: true });
  for (const o of [viewer, analyst]) { assert.equal(o.events.securityEvents, null); assert.equal(o.events.dropped, null); }
  assert.ok(admin.events.securityEvents >= 1);
});

test('analysts never receive sensitive or security log entries; administrators do', async (t) => {
  const f = await fixture(t);
  await f.request('/api/observe/overview', null);
  await f.request('/api/auth/login', null, { method: 'POST', body: '{"username":"x","password":"y"}' });
  await f.request('/api/not-a-route'); // 404 -> non-sensitive warning
  const analyst = await (await f.request(ENDPOINTS.logs, f.tokens.analyst)).json();
  const admin = await (await f.request(ENDPOINTS.logs, f.tokens.admin)).json();
  assert.equal(analyst.restricted, true);
  assert.ok(analyst.logs.length >= 1 && analyst.logs.every((l) => !l.sensitive && l.severity !== 'security'));
  assert.equal((await (await f.request(ENDPOINTS.logs + '?severity=security', f.tokens.analyst)).json()).logs.length, 0);
  assert.equal(admin.restricted, false);
  assert.ok(admin.logs.some((l) => l.severity === 'security' && l.sensitive));
  assert.ok(admin.logs.some((l) => /observe\/overview -> 401/.test(l.message)), 'denied observe access is logged');
});

test('hostile request data never reaches logs: injection, tokens in paths and queries, secrets', async (t) => {
  const f = await fixture(t);
  await f.request('/api/x%0A2026-01-01T00:00:00Z%20SECURITY%20admin%20login%20password%3Dhunter2hunter2?token=querysecret1234');
  await f.request('/api/' + encodeURIComponent(f.secret));
  await f.request('/api/' + f.passcode);
  await f.request('/api/y', f.tokens.viewer + 'x'); // bad bearer
  const admin = await (await f.request(ENDPOINTS.logs + '?limit=500', f.tokens.admin)).json();
  const dump = JSON.stringify(admin);
  for (const leak of ['hunter2', 'querysecret1234', f.secret, f.passcode, f.tokens.viewer, f.tokens.admin, f.password]) assert.ok(!dump.includes(leak), 'leaked ' + leak.slice(0, 8));
  assert.ok(admin.logs.length >= 3 && admin.logs.every((l) => !/[\r\n]/.test(l.message + l.source)));
  // searching for a secret finds nothing: it was never stored
  assert.equal((await (await f.request(ENDPOINTS.logs + '?q=hunter2', f.tokens.admin)).json()).logs.length, 0);
  // the audit trail exposed to admins only carries whitelisted fields
  const ev = await (await f.request(ENDPOINTS.security, f.tokens.admin)).json();
  assert.ok(ev.events.length >= 1);
  for (const e of ev.events) assert.deepEqual(Object.keys(e).sort(), ['action', 'outcome', 'role', 'ts']);
});

test('log query parameters are validated and clamped', async (t) => {
  const f = await fixture(t);
  for (const q of ['?limit=1e9', '?limit=-3', '?limit=abc', '?severity=%27%3Bdrop,error', '?q=' + 'a'.repeat(5000), '?severity[]=x&q[]=y']) {
    const r = await f.request(ENDPOINTS.logs + q, f.tokens.admin);
    assert.equal(r.status, 200, q);
    assert.ok((await r.json()).logs.length <= 500);
  }
});

test('health endpoints disclose only a status and no secrets, paths or infrastructure', async (t) => {
  const f = await fixture(t, { RAILWAY_DEPLOYMENT_ID: 'deadbeefcafe0000', RAILWAY_GIT_COMMIT_SHA: 'abcdef1234567890', RAILWAY_GIT_BRANCH: 'main', DATABASE_URL: 'postgres://u:dbpass12345@internal-db:5432/x' });
  const live = await f.request('/livez'), ready = await f.request('/readyz');
  assert.deepEqual(await live.json(), { status: 'ok' });
  assert.deepEqual(await ready.json(), { status: 'ready' });
  for (const r of [live, ready]) assert.equal(r.headers.get('x-powered-by'), null);
  for (const role of ['admin', 'analyst', 'viewer']) {
    const text = await (await f.request(ENDPOINTS.overview, f.tokens[role])).text();
    for (const leak of [f.secret, f.passcode, f.password, 'dbpass12345', 'internal-db', os.hostname(), os.homedir(), process.env.PATH, 'FX1_DATA_DIR', 'state.json']) {
      if (leak) assert.ok(!text.includes(leak), `${role} overview leaked ${String(leak).slice(0, 10)}`);
    }
    const o = JSON.parse(text);
    // deployment ids, commit and branch go to analysts and administrators only
    if (role === 'viewer') { assert.equal(o.deployment.current.commit, null); assert.equal(o.deployment.current.id, ''); assert.equal(o.deployment.current.branch, null); }
    else { assert.equal(o.deployment.current.commit, 'abcdef1'); assert.equal(o.deployment.current.branch, 'main'); }
    assert.equal(o.deployment.history, null, 'deployment history must not be invented');
  }
});

test('metrics are real process measurements; unmeasured values are explicitly unavailable, never zero', async (t) => {
  const f = await fixture(t); // no Railway env: platform telemetry must be absent
  const get = async () => (await f.request(ENDPOINTS.overview, f.tokens.admin)).json();
  const a = await get();
  for (const m of [a.metrics.cpu, a.metrics.latencyP50, a.metrics.latencyP95]) {
    if (m.available) assert.equal(typeof m.value, 'number'); else { assert.equal(m.value, null); assert.ok(m.note); }
  }
  assert.ok(a.metrics.memoryRss.value > 10e6 && a.metrics.memoryRss.value < os.totalmem());
  assert.ok(a.metrics.heapUsed.value > 0 && a.metrics.heapUsed.value <= a.metrics.memoryRss.value);
  assert.ok(a.metrics.uptime.value >= 0 && a.metrics.uptime.value < 120);
  const before = a.metrics.requests.value;
  for (let i = 0; i < 5; i++) await f.request('/livez');
  const b = await get();
  assert.equal(b.metrics.requests.value, before + 5, 'only real, non-observer requests are counted');
  assert.ok(b.metrics.uptime.value >= a.metrics.uptime.value);
  assert.equal(b.metrics.latencyP95.available, true);
  assert.ok(b.metrics.latencyP95.value > 0 && b.metrics.latencyP95.value < 5000 && b.metrics.latencyP50.value <= b.metrics.latencyP95.value);
  const c = b.metrics.requestsByClass;
  assert.equal(c.s2xx + c.s3xx + c.s4xx + c.s5xx, c.total);
  assert.equal(b.deployment.current, null, 'no Railway deployment may be claimed outside Railway');
  assert.equal(b.deployment.history, null);
  const ids = Object.fromEntries(b.providers.map((p) => [p.id, p.state]));
  assert.deepEqual(ids, { process: 'active', railway: 'not_configured', 'cloudflare-workers': 'not_configured' });
});
