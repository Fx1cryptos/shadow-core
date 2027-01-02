import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { readFile, writeFile, access } from 'node:fs/promises';
import { createServer, request } from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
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
    if (state === 'draining') {
      probes.stop();
      probes.ready(); // A late listener callback must not reopen a draining process.
    }
    const live = await fetch(url + '/livez');
    assert.deepEqual(await live.json(), { status: 'live' });
    const ready = await fetch(url + '/readyz');
    assert.equal(ready.headers.get('retry-after'), state === 'ready' ? null : '5');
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

test('development operator restart preserves sessions and replay protection after draining a request', {
  timeout: 90_000, skip: process.platform === 'win32' && 'requires graceful service-manager shutdown on Windows',
}, async (t) => {
  const fixture = await productionFixture(t, 'development');
  const { url, owner } = fixture;
  await offlineState(fixture.dir);
  const first = fixture.start(undefined, true);
  await first.ready();
  const jsonHeaders = { ...viaProxy, 'content-type': 'application/json' };

  for (const endpoint of ['/api/auth/me', '/api/health', '/api/emailosint/targets', '/api/integrations/white-hacker/v1/status']) {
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
  const emailOsint = await fetch(url + '/api/emailosint/targets', { headers: auth });
  assert.equal(emailOsint.status, 200);
  assert.deepEqual((await emailOsint.json()).targets, []);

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
  const revokedKey = generateKeyPairSync('ed25519');
  const issuedRevocable = await fetch(url + '/api/settings/service-integrations/white-hacker/keys', {
    method: 'POST', headers: { ...jsonHeaders, ...auth }, body: JSON.stringify({
      keyId: 'key-revoked', publicKeyPem: revokedKey.publicKey.export({ type: 'spki', format: 'pem' }),
      expiresAt: new Date(Date.now() + 600_000).toISOString(),
    }),
  });
  assert.equal(issuedRevocable.status, 201);
  await issuedRevocable.arrayBuffer();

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
  const requestWithRevocableKey = () => signedRequest({ privateKey: revokedKey.privateKey, originalUrl, keyId: 'key-revoked' }).headers;
  const beforeKeyRevocation = await fetch(url + originalUrl, { headers: { ...viaProxy, ...requestWithRevocableKey() } });
  assert.equal(beforeKeyRevocation.status, 200);
  await beforeKeyRevocation.arrayBuffer();
  const keyRevocation = await fetch(url + '/api/settings/service-integrations/white-hacker/keys/key-revoked', {
    method: 'DELETE', headers: auth,
  });
  assert.equal(keyRevocation.status, 200);
  await keyRevocation.arrayBuffer();
  const revoked = await fetch(url + '/api/auth/logout', { method: 'POST', headers: auth });
  assert.equal(revoked.status, 200);
  await revoked.arrayBuffer();
  const afterLogout = await fetch(url + '/api/auth/me', { headers: auth });
  assert.equal(afterLogout.status, 401);
  await afterLogout.arrayBuffer();
  second.child.kill('SIGTERM');
  assert.equal((await second.exited).code, 0);
  await assert.rejects(access(owner), { code: 'ENOENT' });

  const third = fixture.start(undefined, true);
  await third.ready();
  const revokedSessionAfterRestart = await fetch(url + '/api/auth/me', { headers: auth });
  assert.equal(revokedSessionAfterRestart.status, 401);
  await revokedSessionAfterRestart.arrayBuffer();
  const revokedKeyAfterRestart = await fetch(url + originalUrl, { headers: { ...viaProxy, ...requestWithRevocableKey() } });
  assert.equal(revokedKeyAfterRestart.status, 401);
  await revokedKeyAfterRestart.arrayBuffer();
  third.child.kill('SIGTERM');
  assert.equal((await third.exited).code, 0);
  await assert.rejects(access(owner), { code: 'ENOENT' });
});

async function serviceFixture(dir: string) {
  const pair = generateKeyPairSync('ed25519');
  const permissions = ['service:verify', 'service:status:read', 'learning:write', 'learning:review'];
  const createdAt = new Date().toISOString();
  await writeFile(path.join(dir, 'state.json'), JSON.stringify({
    version: 1, operators: [], settings: { airGapForced: true },
    serviceIntegrations: [{ id: 'white-hacker', status: 'active', permissions, createdAt,
      createdBy: 'fixture', keys: [{ id: 'key-current', createdAt, permissions,
        expiresAt: new Date(Date.now() + 600_000).toISOString(),
        publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' }) }] }],
  }));
  return (originalUrl: string, rawBody?: Buffer) => ({
    ...viaProxy,
    ...signedRequest({ privateKey: pair.privateKey, originalUrl, rawBody, method: rawBody ? 'POST' : 'GET' }).headers,
  });
}

test('production rejects operator entry and preserves service replay protection across restart', {
  timeout: 60000, skip: process.platform === 'win32' && 'requires graceful shutdown',
}, async t => {
  const fixture = await productionFixture(t);
  const sign = await serviceFixture(fixture.dir);
  const route = '/api/integrations/white-hacker/v1/auth/verify';
  const headers = sign(route);
  for (const expected of [200, 401]) {
    const server = fixture.start(undefined, true);
    await server.ready();
    for (const path of ['auth/login', 'auth/setup', 'settings/service-integrations/white-hacker/keys', 'brain/query', 'emailosint/targets',
      'shadowtools/wifitool/inventory', 'shadowtools/screentool/image']) {
      const response = await fetch(fixture.url + '/api/' + path, { headers: viaProxy, method: 'POST' });
      assert.equal(response.status, 404);
    }
    for (const method of ['GET', 'POST', 'DELETE']) {
      const response = await fetch(fixture.url + '/api/shadowtools/security-reports', { headers: viaProxy, method });
      assert.equal(response.status, 404);
    }
    for (const suffix of ['instruction', '123e4567-e89b-42d3-a456-426614174001/delete']) {
      const path = '/api/integrations/white-hacker/v1/learning/records/' + suffix;
      const body = Buffer.from('{}');
      const response = await fetch(fixture.url + path, {
        method: 'POST', body, headers: { ...sign(path, body), 'content-type': 'application/json' },
      });
      assert.equal(response.status, 403);
      // A review-only service key must fail before owner verification on deletion.
      assert.equal((await response.json()).error,
        suffix.endsWith('/delete') ? 'Service permission denied.' : 'Owner authorization required.');
    }
    assert.equal((await fetch(fixture.url + route, { headers })).status, expected);
    assert.equal((await fetch(fixture.url + route, { headers: sign(route) })).status, 200);
    server.child.kill('SIGTERM');
    assert.equal((await server.exited).code, 0);
  }
});

test('production drain waits for a disconnected handler without releasing its lock', {
  timeout: 45_000, skip: process.platform === 'win32' && 'requires graceful service-manager shutdown on Windows',
}, async (t) => {
  const fixture = await productionFixture(t);
  const sign = await serviceFixture(fixture.dir);
  const preload = path.join(fixture.dir, 'delayed-health.mjs');
  const admitted = path.join(fixture.dir, 'health-admitted');
  const finish = path.join(fixture.dir, 'finish-health');
  await writeFile(preload, `
    import { writeFile, access } from 'node:fs/promises';
    import { setTimeout } from 'node:timers/promises';
    globalThis.fetch = async (url) => {
      if (new URL(url).pathname !== '/api/tags') throw new Error('unexpected fixture egress');
      await writeFile(${JSON.stringify(admitted)}, '');
      for (;;) {
        if (await access(${JSON.stringify(finish)}).then(() => true, () => false)) break;
        await setTimeout(20);
      }
      return Response.json({ models: [] });
    };
  `);
  const server = fixture.start(undefined, true, pathToFileURL(preload).href);
  await server.ready();
  const route = '/api/integrations/white-hacker/v1/capabilities';
  const req = request(fixture.url + route, { agent: false, headers: sign(route) });
  req.on('error', () => {});
  const disconnected = new Promise<void>((resolve) => req.on('close', resolve));
  req.end();
  try {
    for (let attempts = 0; attempts < 100; attempts++) {
      if (await access(admitted).then(() => true, () => false)) break;
      await delay(25);
    }
    await access(admitted);
    req.destroy();
    await disconnected;
    const owner = await readFile(fixture.owner, 'utf8');
    server.child.kill('SIGTERM');
    let draining = false;
    for (let attempts = 0; attempts < 50 && !draining; attempts++) {
      const readiness = await fetch(fixture.url + '/readyz', { signal: AbortSignal.timeout(300) }).catch(() => null);
      draining = !readiness || readiness.status === 503;
      await readiness?.arrayBuffer();
      if (!draining) await delay(20);
    }
    assert.equal(draining, true);
    assert.equal(await readFile(fixture.owner, 'utf8'), owner);
    assert.equal(server.child.exitCode, null);
    const competitor = await fixture.start().exited;
    assert.match(competitor.stderr, /SHADOWCORE_STATE_LOCK_HELD/);
    await writeFile(finish, '');
    assert.equal((await server.exited).code, 0);
    await assert.rejects(access(fixture.owner), { code: 'ENOENT' });
  } finally {
    req.destroy();
    await writeFile(finish, '');
  }
});

test('a hanging HTTP request cannot hold the production lock beyond the drain deadline', {
  timeout: 60_000, skip: process.platform === 'win32' && 'requires graceful service-manager shutdown on Windows',
}, async (t) => {
  const fixture = await productionFixture(t);
  await offlineState(fixture.dir);
  const server = fixture.start(undefined, true);
  await server.ready();
  const req = request(fixture.url + '/api/integrations/white-hacker/v1/command-centre/status', {
    method: 'POST', agent: false,
    headers: { ...viaProxy, 'content-type': 'application/json', expect: '100-continue', 'content-length': 1 },
  });
  t.after(() => { req.destroy(); });
  const continued = once(req, 'continue');
  const disconnected = once(req, 'error');
  req.flushHeaders();
  await continued;
  const owner = await readFile(fixture.owner, 'utf8');
  const started = performance.now();
  server.child.kill('SIGTERM');
  const contender = await fixture.start().exited;
  assert.match(contender.stderr, /SHADOWCORE_STATE_LOCK_HELD/);
  assert.equal(await readFile(fixture.owner, 'utf8'), owner);
  const { code, stderr } = await server.exited;
  const elapsed = performance.now() - started;
  assert.ok(elapsed >= 14_900 && elapsed < 22_000, `shutdown deadline elapsed: ${elapsed}ms`);
  await disconnected;
  assert.equal(code, 1);
  assert.match(stderr, /shutdown deadline exceeded/);
  await assert.rejects(access(fixture.owner), { code: 'ENOENT' });
});

test('lock ownership failure makes a production shutdown unsuccessful', {
  timeout: 45_000, skip: process.platform === 'win32' && 'requires graceful service-manager shutdown on Windows',
}, async (t) => {
  const fixture = await productionFixture(t);
  await offlineState(fixture.dir);
  const server = fixture.start();
  await server.ready();
  const record = JSON.parse(await readFile(fixture.owner, 'utf8'));
  const changed = JSON.stringify({ ...record, token: 'synthetic-different-owner' });
  await writeFile(fixture.owner, changed);
  server.child.kill('SIGTERM');
  const result = await server.exited;
  assert.equal(result.code, 1);
  assert.match(result.stderr, /Failed to release the SHADOWCORE persistent-state lock/);
  assert.equal(await readFile(fixture.owner, 'utf8'), changed);
});

test('hard termination retains ownership and a replacement refuses the stale lock', {
  timeout: 45_000, skip: process.platform === 'win32' && 'Windows service-manager forced stop is qualified separately',
}, async (t) => {
  const fixture = await productionFixture(t);
  await offlineState(fixture.dir);
  const server = fixture.start();
  await server.ready();
  const record = await readFile(fixture.owner, 'utf8');
  server.child.kill('SIGKILL');
  await server.exited;
  assert.equal(server.child.signalCode, 'SIGKILL');
  assert.equal(await readFile(fixture.owner, 'utf8'), record);
  const replacement = await fixture.start().exited;
  assert.equal(replacement.code, 1);
  assert.match(replacement.stderr, /SHADOWCORE_STATE_LOCK_HELD/);
  assert.equal(await readFile(fixture.owner, 'utf8'), record);
});
