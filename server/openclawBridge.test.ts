import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import express, { type Express } from 'express';
import type { OperatorUser } from '../src/types/fx1.ts';

// Keep all test state away from the existing bridge and canonical worktrees.
const testDataDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'shadowcore-openclaw-'));
process.env.FX1_DATA_DIR = testDataDirectory;
const bridge = await import('./openclawBridge.ts');
const store = await import('./store.ts');
test.after(() => fs.rmSync(testDataDirectory, { recursive: true, force: true }));
type BridgeDependencies = import('./openclawBridge.ts').OpenClawBridgeDependencies;

function generateTestEd25519() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(), privateKey };
}

function signRequest(params: {
  privateKey: crypto.KeyObject;
  serviceId: string;
  keyId: string;
  method: string;
  url: string;
  timestamp: string;
  nonce: string;
  body?: string;
}): string {
  const rawBody = params.body ? Buffer.from(params.body, 'utf8') : Buffer.alloc(0);
  const payload = Buffer.from(JSON.stringify([
    'FX1-SERVICE-REQUEST-V1', params.serviceId, params.keyId,
    params.method.toUpperCase(), params.url, params.timestamp, params.nonce,
    crypto.createHash('sha256').update(rawBody).digest('hex'),
  ]), 'utf8');
  return crypto.sign(null, payload, params.privateKey).toString('base64url');
}

const mockOperator: OperatorUser = {
  id: 'test-operator', username: 'test-admin', role: 'admin', createdAt: new Date().toISOString(),
};
const permissions = ['service:verify', 'service:status:read', 'devices:status:read'] as const;

test('OpenClaw HEART bridge remains a narrow authenticated service boundary', async (t) => {
  const first = generateTestEd25519();
  const firstKeyId = 'openclaw-test-key';
  const provisioned = bridge.provisionOpenClawKey({
    keyId: firstKeyId,
    publicKeyPem: first.publicKeyPem,
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    permissions: [...permissions],
    actor: mockOperator,
  });
  assert.equal(provisioned.ok, true);

  function makeApp(dependencies: BridgeDependencies = {}): { app: Express; close: () => Promise<void>; baseUrl: string } {
    const app = express();
    app.use(express.json({ verify: (req: any, _res, body) => { req.rawBody = Buffer.from(body); } }));
    bridge.registerOpenClawBridge(app, dependencies);
    const server = app.listen(0);
    const address = server.address() as { port: number };
    return {
      app,
      baseUrl: `http://127.0.0.1:${address.port}`,
      close: () => new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve())),
    };
  }

  const running = makeApp();
  t.after(running.close);

  async function signedRequest(params: {
    path: string;
    method?: string;
    keyId?: string;
    key?: crypto.KeyObject;
    serviceId?: string;
    timestamp?: string;
    nonce?: string;
    corrupt?: boolean;
  }) {
    const method = params.method ?? 'GET';
    const timestamp = params.timestamp ?? String(Math.floor(Date.now() / 1000));
    const nonce = params.nonce ?? crypto.randomBytes(24).toString('base64url');
    let signature = signRequest({
      privateKey: params.key ?? first.privateKey,
      serviceId: params.serviceId ?? bridge.OPENCLAW_SERVICE_ID,
      keyId: params.keyId ?? firstKeyId,
      method,
      url: params.path,
      timestamp,
      nonce,
    });
    if (params.corrupt) signature = `${signature[0] === 'A' ? 'B' : 'A'}${signature.slice(1)}`;
    return fetch(`${running.baseUrl}${params.path}`, {
      method,
      headers: {
        'X-FX1-Service-ID': params.serviceId ?? bridge.OPENCLAW_SERVICE_ID,
        'X-FX1-Key-ID': params.keyId ?? firstKeyId,
        'X-FX1-Timestamp': timestamp,
        'X-FX1-Nonce': nonce,
        'X-FX1-Signature': signature,
      },
    });
  }

  await t.test('first service allowlist is exactly verify, status, and device status read', () => {
    assert.deepEqual(bridge.OPENCLAW_ALLOWED_PERMISSIONS, permissions);
    const state = store.loadState();
    const service = state.serviceIntegrations.find((entry) => entry.id === 'openclaw');
    assert.deepEqual(service?.permissions, permissions);
    assert.deepEqual(service?.keys.find((key) => key.id === firstKeyId)?.permissions, permissions);
  });

  await t.test('auth verify accepts a valid Ed25519 service request and reports device registry unavailable', async () => {
    const response = await signedRequest({ path: '/api/integrations/openclaw/v1/auth/verify' });
    const body = await response.json() as any;
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.equal(body.authenticated, true);
    assert.equal(body.serviceId, 'openclaw');
    assert.deepEqual(body.permissions, permissions);
    assert.deepEqual(body.capabilities.deviceStatus, { available: false, reason: 'heart_device_registry_not_configured' });
  });

  await t.test('authenticated status does not claim device or model operation', async () => {
    const response = await signedRequest({ path: '/api/integrations/openclaw/v1/status' });
    const body = await response.json() as any;
    assert.equal(response.status, 200);
    assert.equal(body.status, 'available');
    assert.deepEqual(body.capabilities.deviceStatus, { available: false, reason: 'heart_device_registry_not_configured' });
  });

  await t.test('invalid signature is rejected', async () => {
    const response = await signedRequest({ path: '/api/integrations/openclaw/v1/auth/verify', corrupt: true });
    assert.equal(response.status, 401);
  });

  await t.test('timestamp outside the 60 second window is rejected', async () => {
    const response = await signedRequest({
      path: '/api/integrations/openclaw/v1/auth/verify',
      timestamp: String(Math.floor(Date.now() / 1000) - 120),
    });
    assert.equal(response.status, 401);
  });

  await t.test('nonce replay is denied', async () => {
    const nonce = crypto.randomBytes(24).toString('base64url');
    assert.equal((await signedRequest({ path: '/api/integrations/openclaw/v1/auth/verify', nonce })).status, 200);
    assert.equal((await signedRequest({ path: '/api/integrations/openclaw/v1/auth/verify', nonce })).status, 401);
  });

  await t.test('foreign service identity is rejected', async () => {
    assert.equal((await signedRequest({
      path: '/api/integrations/openclaw/v1/auth/verify', serviceId: 'white-hacker',
    })).status, 401);
  });

  await t.test('same public key cannot be registered under another key ID', () => {
    const currentKey = store.loadState().serviceIntegrations.find((entry) => entry.id === 'openclaw')!.keys[0]!;
    store.updateState((draft) => {
      draft.serviceIntegrations.push({
        id: 'white-hacker', status: 'active', permissions: ['service:verify'],
        createdAt: new Date().toISOString(), createdBy: 'fixture-white-hacker',
        keys: [{ ...currentKey, id: 'white-hacker-test-key', permissions: ['service:verify'] }],
      });
    });
    const result = bridge.provisionOpenClawKey({
      keyId: 'duplicate-public-key', publicKeyPem: first.publicKeyPem.replace(/\n/g, '\r\n'),
      expiresAt: new Date(Date.now() + 60_000).toISOString(), permissions: [...permissions], actor: mockOperator,
    });
    assert.equal(result.ok, false);
    assert.equal(result.status, 409);
  });

  await t.test('legacy broad permission cannot be provisioned for OpenClaw', () => {
    const another = generateTestEd25519();
    const result = bridge.provisionOpenClawKey({
      keyId: 'escalated-key', publicKeyPem: another.publicKeyPem,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      permissions: ['learning:write' as never], actor: mockOperator,
    });
    assert.equal(result.ok, false);
    assert.equal(result.status, 403);
  });

  await t.test('per-key permissions are intersected and cannot be widened by service grants', async () => {
    const narrow = generateTestEd25519();
    const result = bridge.provisionOpenClawKey({
      keyId: 'verify-only', publicKeyPem: narrow.publicKeyPem,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      permissions: ['service:verify'], actor: mockOperator,
    });
    assert.equal(result.ok, true);
    const verify = await signedRequest({
      path: '/api/integrations/openclaw/v1/auth/verify', keyId: 'verify-only', key: narrow.privateKey,
    });
    assert.equal(verify.status, 200);
    const status = await signedRequest({
      path: '/api/integrations/openclaw/v1/status', keyId: 'verify-only', key: narrow.privateKey,
    });
    assert.equal(status.status, 403);
  });

  await t.test('key revocation immediately denies that key', async () => {
    const revokedKey = generateTestEd25519();
    const provision = bridge.provisionOpenClawKey({
      keyId: 'revoked-test-key', publicKeyPem: revokedKey.publicKeyPem,
      expiresAt: new Date(Date.now() + 60_000).toISOString(), permissions: [...permissions], actor: mockOperator,
    });
    assert.equal(provision.ok, true);
    assert.equal(bridge.revokeOpenClawKey('revoked-test-key', mockOperator), true);
    assert.equal((await signedRequest({
      path: '/api/integrations/openclaw/v1/auth/verify', keyId: 'revoked-test-key', key: revokedKey.privateKey,
    })).status, 401);
  });

  await t.test('audit failure prevents a verified request from being admitted', async () => {
    const app = makeApp({ auditWriter: () => { throw new Error('synthetic audit failure'); } });
    t.after(app.close);
    const nonce = crypto.randomBytes(24).toString('base64url');
    const timestamp = String(Math.floor(Date.now() / 1000));
    const response = await fetch(`${app.baseUrl}/api/integrations/openclaw/v1/auth/verify`, {
      headers: {
        'X-FX1-Service-ID': 'openclaw', 'X-FX1-Key-ID': firstKeyId,
        'X-FX1-Timestamp': timestamp, 'X-FX1-Nonce': nonce,
        'X-FX1-Signature': signRequest({
          privateKey: first.privateKey, serviceId: 'openclaw', keyId: firstKeyId,
          method: 'GET', url: '/api/integrations/openclaw/v1/auth/verify',
          timestamp, nonce,
        }),
      },
    });
    assert.equal(response.status, 503);
  });

  await t.test('replay persistence failure denies the request', async () => {
    const app = makeApp({ consumeReplay: () => { throw new Error('synthetic persistence failure'); } });
    t.after(app.close);
    const nonce = crypto.randomBytes(24).toString('base64url');
    const timestamp = String(Math.floor(Date.now() / 1000));
    const response = await fetch(`${app.baseUrl}/api/integrations/openclaw/v1/auth/verify`, {
      headers: {
        'X-FX1-Service-ID': 'openclaw', 'X-FX1-Key-ID': firstKeyId,
        'X-FX1-Timestamp': timestamp, 'X-FX1-Nonce': nonce,
        'X-FX1-Signature': signRequest({
          privateKey: first.privateKey, serviceId: 'openclaw', keyId: firstKeyId,
          method: 'GET', url: '/api/integrations/openclaw/v1/auth/verify', timestamp, nonce,
        }),
      },
    });
    assert.equal(response.status, 503);
  });

  await t.test('unauthenticated requests cannot flood authorization audit', async () => {
    let auditCalls = 0;
    const app = makeApp({ auditWriter: (entry) => {
      auditCalls += 1;
      return { ...entry, id: 'test-audit-id', timestamp: new Date().toISOString() };
    } });
    t.after(app.close);
    for (let i = 0; i < 5; i += 1) {
      const response = await fetch(`${app.baseUrl}/api/integrations/openclaw/v1/auth/verify`);
      assert.equal(response.status, 401);
    }
    assert.equal(auditCalls, 0);
  });

  await t.test('audit failure after key write leaves the created key revoked and reports failure', () => {
    const candidate = generateTestEd25519();
    let calls = 0;
    const auditWriter: typeof store.appendAuditLog = (_entry) => {
      calls += 1;
      if (calls === 2) throw new Error('synthetic completion audit failure');
      return {} as ReturnType<typeof store.appendAuditLog>;
    };
    assert.throws(() => bridge.provisionOpenClawKey({
      keyId: 'audit-failure-key', publicKeyPem: candidate.publicKeyPem,
      expiresAt: new Date(Date.now() + 60_000).toISOString(), permissions: [...permissions], actor: mockOperator,
    }, auditWriter), /synthetic completion audit failure/);
    const stored = store.loadState().serviceIntegrations.find((entry) => entry.id === 'openclaw')?.keys
      .find((entry) => entry.id === 'audit-failure-key');
    assert.ok(stored?.revokedAt);
  });

  await t.test('revoked service cannot be reactivated by provisioning and old keys stay denied', async () => {
    assert.equal(bridge.revokeOpenClawService(mockOperator), true);
    const replacement = generateTestEd25519();
    const result = bridge.provisionOpenClawKey({
      keyId: 'replacement-key', publicKeyPem: replacement.publicKeyPem,
      expiresAt: new Date(Date.now() + 60_000).toISOString(), permissions: [...permissions], actor: mockOperator,
    });
    assert.equal(result.ok, false);
    assert.equal(result.status, 409);
    assert.equal(store.loadState().serviceIntegrations.find((entry) => entry.id === 'openclaw')?.status, 'revoked');
    assert.equal((await signedRequest({ path: '/api/integrations/openclaw/v1/auth/verify' })).status, 401);
  });

  await t.test('task, telemetry, MIND-write and local-admin routes are unavailable', async () => {
    const paths = [
      '/api/integrations/openclaw/v1/health',
      '/api/integrations/openclaw/v1/devices/health',
      '/api/integrations/openclaw/v1/devices/test-device/status',
      '/api/integrations/openclaw/v1/tasks/claim',
      '/api/integrations/openclaw/v1/mind/proposals',
      '/api/settings/service-integrations/openclaw/keys',
      '/api/openclaw/tasks',
    ];
    for (const route of paths) {
      const response = await fetch(`${running.baseUrl}${route}`, { method: route.includes('/claim') || route.includes('/proposals') || route.includes('/keys') || route.includes('/tasks') ? 'POST' : 'GET' });
      assert.equal(response.status, 404, route);
    }
  });
});
