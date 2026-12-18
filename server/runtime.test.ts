import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { readFile, writeFile, access } from 'node:fs/promises';
import { createServer, request } from 'node:http';
import path from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import express from 'express';
import { registerProbes } from './probes.ts';
import { productionFixture } from './testSupport/production.ts';
import { signedRequest } from './testSupport/signedRequest.ts';

const viaProxy = { 'x-forwarded-proto': 'https' };

async function offlineState(dir: string) {
  await writeFile(path.join(dir, 'state.json'), JSON.stringify({
    version: 1, operators: [], settings: { airGapForced: true },
  }));
}

test('probes report process state and drain rejects ordinary traffic', async (t) => {
  const app = express();
  const probes = registerProbes(app);
  app.use(probes.gate);
  app.get('/ordinary', (_req, res) => { res.sendStatus(204); });
  const server = createServer(app).listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.close(); server.closeAllConnections(); });
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const url = `http://127.0.0.1:${address.port}`;
  for (const state of ['starting', 'ready', 'draining']) {
    if (state === 'ready') probes.ready();
    if (state === 'draining') probes.stop();
    const live = await fetch(url + '/livez');
    assert.deepEqual(await live.json(), { status: 'live' });
    const ready = await fetch(url + '/readyz');
    assert.equal(ready.status, state === 'ready' ? 200 : 503);
    assert.deepEqual(await ready.json(), { status: state === 'ready' ? 'ready' : 'not_ready' });
    const ordinary = await fetch(url + '/ordinary');
    assert.equal(ordinary.status, state === 'ready' ? 204 : 503);
    await ordinary.arrayBuffer();
  }
});

test('declared production start exposes only minimal HTTP probes and protects detailed health', { timeout: 90_000 }, async (t) => {
  const fixture = await productionFixture(t);
  const { url, owner } = fixture;
  await offlineState(fixture.dir);
  assert.equal((await fixture.start('0').exited).code, 1);
  await assert.rejects(access(owner), { code: 'ENOENT' });
  const direct = fixture.start();
  await direct.ready();
  for (const [probePath, status] of [['/livez', 'live'], ['/readyz', 'ready']]) {
    const full = await fetch(url + probePath);
    assert.equal(full.status, 200);
    assert.equal(full.headers.get('cache-control'), 'no-store');
    assert.equal(full.headers.get('x-content-type-options'), 'nosniff');
    assert.deepEqual(await full.json(), { status });
    const head = await fetch(url + probePath, { method: 'HEAD' });
    assert.equal(head.status, 200);
    assert.equal(await head.text(), '');
    const wrongMethod = await fetch(url + probePath, { method: 'POST' });
    assert.equal(wrongMethod.status, 426);
    await wrongMethod.arrayBuffer();
  }
  for (const pathname of ['/livez/extra', '/readyz/', '/LIVEZ', '/api/health', '/api/auth/me']) {
    const result = await fetch(url + pathname, { headers: viaProxy });
    assert.equal(result.status, 426);
    await result.arrayBuffer();
  }
});

test('production restart preserves sessions and replay protection after draining a request', {
  timeout: 90_000, skip: process.platform === 'win32' && 'requires graceful service-manager shutdown on Windows',
}, async (t) => {
  const fixture = await productionFixture(t);
  const { url, owner } = fixture;
  await offlineState(fixture.dir);
  const first = fixture.start(undefined, true);
  await first.ready();
  const jsonHeaders = { ...viaProxy, 'content-type': 'application/json' };

  for (const endpoint of ['/api/auth/me', '/api/health', '/api/integrations/white-hacker/v1/status']) {
    const res = await fetch(url + endpoint, { headers: viaProxy });
    assert.equal(res.status, 401);
    await res.arrayBuffer();
  }
  const login = await fetch(url + '/api/auth/login', {
    method: 'POST', headers: jsonHeaders, body: JSON.stringify({ username: 'admin', password: fixture.password }),
  });
  assert.equal(login.status, 200);
  const { token } = await login.json();
  assert.ok(typeof token === 'string');
  const auth = { ...viaProxy, authorization: `Bearer ${token}` };
  const health = await fetch(url + '/api/health', { headers: auth });
  assert.equal(health.status, 200);
  assert.equal(health.headers.get('cache-control'), 'no-store');
  assert.equal((await health.json()).supervisorRunning, true);

  const pair = generateKeyPairSync('ed25519');
  const issued = await fetch(url + '/api/settings/service-integrations/white-hacker/keys', {
    method: 'POST', headers: { ...jsonHeaders, ...auth },
    body: JSON.stringify({
      keyId: 'key-current', publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' }),
      expiresAt: new Date(Date.now() + 600_000).toISOString(),
    }),
  });
  assert.equal(issued.status, 201);
  await issued.arrayBuffer();
  const originalUrl = '/api/integrations/white-hacker/v1/auth/verify';
  const { headers } = signedRequest({ privateKey: pair.privateKey, originalUrl });
  const accepted = await fetch(url + originalUrl, { headers: { ...headers, ...viaProxy } });
  assert.equal(accepted.status, 200);
  await accepted.arrayBuffer();

  // Hold a legitimate HTTP connection open while shutdown stops accepting new work.
  const req = request(url + '/api/auth/login', {
    method: 'POST', agent: false, headers: { ...jsonHeaders, expect: '100-continue', 'content-length': 1 },
  });
  const response = once(req, 'response');
  void response.catch(() => {});
  const continued = once(req, 'continue');
  t.after(() => req.destroy());
  req.flushHeaders();
  await continued;
  const marker = await readFile(owner, 'utf8');
  first.child.kill('SIGTERM');
  let draining = false;
  for (let attempts = 0; attempts < 40 && !draining; attempts++) {
    const res = await fetch(url + '/readyz', { signal: AbortSignal.timeout(500) }).catch(() => null);
    draining = !res || res.status === 503;
    await res?.arrayBuffer();
    if (!draining) await delay(25);
  }
  assert.equal(draining, true);
  assert.equal(await readFile(owner, 'utf8'), marker);
  req.end('{');
  const [drainedResponse] = await response;
  assert.equal(drainedResponse.statusCode, 400);
  const payload = await Array.fromAsync(drainedResponse);
  assert.deepEqual(JSON.parse(Buffer.concat(payload.map((chunk) => Buffer.from(chunk as Uint8Array))).toString()), { error: 'Request rejected.' });
  assert.equal((await first.exited).code, 0);
  await assert.rejects(access(owner), { code: 'ENOENT' });

  const second = fixture.start(undefined, true);
  await second.ready();
  const restored = await fetch(url + '/api/auth/me', { headers: auth });
  assert.equal(restored.status, 200);
  await restored.arrayBuffer();
  const replayed = await fetch(url + originalUrl, { headers: { ...headers, ...viaProxy } });
  assert.equal(replayed.status, 401);
  await replayed.arrayBuffer();
  const fresh = signedRequest({ privateKey: pair.privateKey, originalUrl });
  const next = await fetch(url + originalUrl, { headers: { ...fresh.headers, ...viaProxy } });
  assert.equal(next.status, 200);
  await next.arrayBuffer();
  const revoked = await fetch(url + '/api/auth/logout', { method: 'POST', headers: auth });
  assert.equal(revoked.status, 200);
  await revoked.arrayBuffer();
  const afterLogout = await fetch(url + '/api/auth/me', { headers: auth });
  assert.equal(afterLogout.status, 401);
  await afterLogout.arrayBuffer();
  second.child.kill('SIGTERM');
  assert.equal((await second.exited).code, 0);
  await assert.rejects(access(owner), { code: 'ENOENT' });
});

test('a hanging HTTP request cannot hold the production lock beyond the drain deadline', {
  timeout: 60_000, skip: process.platform === 'win32' && 'requires graceful service-manager shutdown on Windows',
}, async (t) => {
  const fixture = await productionFixture(t);
  await offlineState(fixture.dir);
  const server = fixture.start(undefined, true);
  await server.ready();
  const req = request(fixture.url + '/api/auth/login', {
    method: 'POST', agent: false,
    headers: { ...viaProxy, 'content-type': 'application/json', expect: '100-continue', 'content-length': 1 },
  });
  t.after(() => { req.destroy(); });
  const continued = once(req, 'continue');
  const disconnected = once(req, 'error');
  req.flushHeaders();
  await continued;
  server.child.kill('SIGTERM');
  const { code, stderr } = await server.exited;
  await disconnected;
  assert.equal(code, 1);
  assert.match(stderr, /shutdown deadline exceeded/);
  await assert.rejects(access(fixture.owner), { code: 'ENOENT' });
});
