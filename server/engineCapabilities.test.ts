import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import express from 'express';
import { signedRequest } from './testSupport/signedRequest.ts';

test('engine declaration authenticates before probes and reports only verified availability', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'engine-status-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  process.env.FX1_DATA_DIR = dir;
  const { enabled } = await import('./providerPolicy.ts');
  for (const id of ['openai', 'gemini', 'cerebras', 'anthropic', 'groq', 'openrouter']) {
    delete process.env['FX1_' + id.toUpperCase() + '_ENABLED'];
    assert.equal(enabled(id), false);
  }
  // Synthetic policy inputs only. This fixture injects probes and never performs inference.
  process.env.FX1_OPENAI_ENABLED = 'true';
  process.env.FX1_GEMINI_ENABLED = 'true';
  delete process.env.GEMINI_API_KEY;
  process.env.OPENAI_API_KEY = 'synthetic-unverified';
  const { registerEngineCapabilities } = await import('./engineCapabilities.ts');
  const { createApplicationWork } = await import('./applicationWork.ts');
  const { provisionWhiteHackerKey, revokeWhiteHackerKey } = await import('./serviceAuth.ts');
  const { updateState, readAuditLogs } = await import('./store.ts');
  const actor = { id: 'test', role: 'admin' as const, username: 'test', createdAt: new Date().toISOString() };
  const accountId = 'fx1_' + 'e'.repeat(64);
  process.env.FX1_HEART_ACCOUNT_OWNERS = JSON.stringify({ [accountId]: actor.id });
  const originalUrl = '/api/integrations/white-hacker/v1/capabilities';
  function provision(keyId: string, permission: string) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    assert.ok(provisionWhiteHackerKey({ actor, accountId, keyId, permissions: [permission],
      publicKeyPem: publicKey.export({ format: 'pem', type: 'spki' }),
      expiresAt: new Date(Date.now() + 600_000).toISOString() }).ok);
    return () => signedRequest({ originalUrl, privateKey, keyId }).headers;
  }
  const status = provision('status', 'service:status:read');
  const device = provision('device', 'devices:read');
  const app = express();
  let probes = 0;
  let storage: 'available' | 'schema_missing' | 'not_configured' = 'available';
  updateState(draft => { draft.settings.ollamaModel = 'internal-model-name'; });
  let models = ['different-model', 'internal-model-name:latest'];
  registerEngineCapabilities(app, createApplicationWork().track, {
    storage: async () => { probes++; return { state: storage }; },
    local: async () => ({ reachable: true, models }),
  });
  const server = app.listen(0, '127.0.0.1');
  t.after(() => { server.close(); });
  await new Promise(resolve => server.once('listening', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const url = 'http://127.0.0.1:' + address.port + originalUrl;
  const get = (headers = status()) => fetch(url, { headers });
  assert.equal((await fetch(url)).status, 401);
  assert.equal((await get({ ...status(), 'x-fx1-signature': device()['x-fx1-signature'] })).status, 401);
  assert.equal((await get(device())).status, 403);
  assert.equal(probes, 0);

  const headers = status();
  const ok = await get(headers);
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get('cache-control'), 'no-store');
  const data = await ok.json();
  assert.deepEqual(data.capabilities.providers, ['deterministic', 'ollama']);
  assert.deepEqual(data.capabilities.memory, ['account-scoped-approved-knowledge']);
  assert.equal(data.health.providers.gemini, 'not_configured');
  assert.equal(data.health.providers.openai, 'unverified');
  assert.equal(data.health.providers.altare, 'disabled');
  assert.equal(data.health.providers.groq, 'disabled');
  assert.equal(data.health.providers.openrouter, 'disabled');
  const { reserveCloudCall } = await import('./providerPolicy.ts');
  const { loadState, appendAuditLog } = await import('./store.ts');
  delete process.env.FX1_DAILY_LIMIT_MICROS;
  assert.throws(() => reserveCloudCall('openai'));
  process.env.FX1_DAILY_LIMIT_MICROS = '10';
  process.env.FX1_OPENAI_REQUEST_MICROS = '6';
  reserveCloudCall('openai');
  assert.throws(() => reserveCloudCall('openai'));
  assert.equal(loadState().providerBudget?.reservedMicros, 6);
  assert.ok(readAuditLogs().some(e => e.action === 'provider:reserve'));
  for (let i = 0; i < 5; i++) appendAuditLog({ actor: 'test', role: 'service', actorType: 'service',
    action: 'heart:devices:read', outcome: 'denied', detail: 'Denied.' });
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(readAuditLogs().some(e => e.action === 'sentinel:finding'));
  assert.doesNotMatch(JSON.stringify(data), /internal-model-name|synthetic-unverified|127\.0\.0\.1|fx1_/);
  assert.equal((await get(headers)).status, 401);
  assert.equal(probes, 1);

  updateState(draft => { draft.settings.airGapForced = true; });
  storage = 'schema_missing';
  models = ['different-model'];
  const degraded = await (await get()).json();
  assert.deepEqual(degraded.capabilities.providers, ['deterministic']);
  assert.equal(degraded.health.providers.ollama, 'unavailable');
  assert.equal(degraded.health.providers.openai, 'disabled');
  assert.equal(degraded.health.memory, 'unavailable');
  assert.deepEqual(degraded.capabilities.memory, []);
  assert.deepEqual(degraded.capabilities.reasoning, []);
  assert.ok(degraded.unavailable.includes('brain-query'));
  storage = 'not_configured';
  assert.equal((await (await get()).json()).health.memory, 'not_configured');
  assert.ok(revokeWhiteHackerKey('status', actor));
  assert.equal((await get()).status, 401);
  for (const outcome of ['allowed', 'denied']) {
    assert.ok(readAuditLogs().some(e => e.action === 'service:status:read' && e.outcome === outcome));
  }
});
