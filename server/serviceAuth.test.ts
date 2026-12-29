import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { once } from 'node:events';
import express from 'express';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import type { Request, Response } from 'express';
import type { AuthenticatedServiceRequest } from './serviceAuth.ts';
import type { ServicePermission } from './store.ts';
import { signedRequest } from './testSupport/signedRequest.ts';

function mockResponse(): {
  response: Response;
  statusCode: number;
  body: unknown;
} {
  const result = { statusCode: 200, body: undefined as unknown };
  const response = {
    status(code: number) {
      result.statusCode = code;
      return this;
    },
    json(body: unknown) {
      result.body = body;
      return this;
    },
  } as unknown as Response;
  return {
    response,
    get statusCode() { return result.statusCode; },
    get body() { return result.body; },
  };
}

async function removeTemporaryDirectory(directory: string): Promise<void> {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    try {
      fs.rmSync(directory, { recursive: true, force: true });
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'EPERM' || attempt === 4) throw err;
      for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
        const entryPath = path.join(directory, entry.name);
        if (entry.isDirectory()) {
          await removeTemporaryDirectory(entryPath);
        } else if (entry.isFile()) {
          fs.chmodSync(entryPath, 0o600);
        }
      }
      fs.chmodSync(directory, 0o700);
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

test('service authentication verifies Ed25519 requests and fails closed', async (testContext) => {
  const originalCwd = process.cwd();
  const testDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fx1-service-auth-'));
  const originalNodeEnv = process.env.NODE_ENV;
  const originalHeartOwners = process.env.FX1_HEART_ACCOUNT_OWNERS;
  process.chdir(testDir);
  process.env.NODE_ENV = 'test';

  try {
    const serviceAuth = await import(`./serviceAuth.ts?service-auth-test=${Date.now()}`);
    const store = await import('./store.ts');
    const security = await import('./security.ts');
    assert.deepEqual(store.loadState().serviceIntegrations, []);
    assert.deepEqual(store.loadState().serviceReplayRecords, []);
    const pair = crypto.generateKeyPairSync('ed25519');
    const publicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const privateKeyPem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const actor = {
      id: 'existing-admin',
      username: 'admin',
      role: 'admin' as const,
      createdAt: new Date().toISOString(),
    };
    const provisioned = serviceAuth.provisionWhiteHackerKey({
      keyId: 'key-current',
      publicKeyPem,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
      actor,
    });
    assert.equal(provisioned.ok, true);

    const invoke = (
      request: AuthenticatedServiceRequest,
      permission: ServicePermission = 'service:verify'
    ) => {
      const middleware = serviceAuth.requireServiceAuth(permission);
      const mocked = mockResponse();
      let nextCalled = false;
      middleware(request, mocked.response, () => { nextCalled = true; });
      return { nextCalled, ...mocked };
    };

    const valid = signedRequest({ privateKey: pair.privateKey });
    const validResult = invoke(valid.request);
    assert.equal(validResult.nextCalled, true);
    assert.equal(valid.request.service?.id, 'white-hacker');
    assert.deepEqual(valid.request.service?.permissions, [
      'service:verify',
      'service:status:read',
      'learning:read',
      'learning:write',
      'learning:review',
      'observations:write',
      'feedback:write',
      'devices:read',
      'devices:manage',
      'brain:query',
    ]);
    assert.ok(store.loadState().serviceReplayRecords.some((entry) => entry.nonce === valid.headers['x-fx1-nonce']));

    store.updateState((state) => {
      const key = state.serviceIntegrations[0].keys.find((entry) => entry.id === 'key-current');
      if (key) key.permissions = ['service:verify', 'service:status:read'];
    });
    const deniedLearning = signedRequest({
      privateKey: pair.privateKey,
      method: 'GET',
      originalUrl: '/api/integrations/white-hacker/v1/learning/read',
    });
    const deniedLearningResult = invoke(deniedLearning.request, 'learning:read');
    assert.equal(deniedLearningResult.statusCode, 403);
    assert.equal(deniedLearningResult.nextCalled, false);
    store.updateState((state) => {
      const key = state.serviceIntegrations[0].keys.find((entry) => entry.id === 'key-current');
      if (key) key.permissions = [
        'service:verify', 'service:status:read', 'learning:read', 'learning:write', 'learning:review',
        'observations:write', 'feedback:write', 'devices:read', 'devices:manage', 'brain:query',
      ];
    });

    const tamperedBody = signedRequest({ privateKey: pair.privateKey, method: 'POST', rawBody: Buffer.from('{"a":1}') });
    const alteredBodyRequest = {
      ...tamperedBody.request,
      rawBody: Buffer.from('{"a":2}'),
    } as AuthenticatedServiceRequest;
    assert.equal(invoke(alteredBodyRequest).statusCode, 401);

    const tamperedPath = signedRequest({ privateKey: pair.privateKey });
    const alteredPathRequest = {
      ...tamperedPath.request,
      originalUrl: '/api/integrations/white-hacker/v1/other',
    } as AuthenticatedServiceRequest;
    assert.equal(invoke(alteredPathRequest).statusCode, 401);

    const invalidSignature = signedRequest({ privateKey: pair.privateKey });
    invalidSignature.headers['x-fx1-signature'] = crypto.randomBytes(64).toString('base64url');
    assert.equal(invoke(invalidSignature.request).statusCode, 401);

    const expiredTimestamp = signedRequest({
      privateKey: pair.privateKey,
      timestamp: Math.floor((Date.now() - 61_000) / 1000).toString(),
    });
    assert.equal(invoke(expiredTimestamp.request).statusCode, 401);

    const replay = signedRequest({ privateKey: pair.privateKey });
    assert.equal(invoke(replay.request).nextCalled, true);
    assert.equal(invoke(replay.request).statusCode, 401);

    // A timestamp accepted at the future edge stays verifiable for the full nonce window.
    const clock = Math.floor(Date.now() / 1000) * 1000;
    const exactBoundary = signedRequest({
      privateKey: pair.privateKey, timestamp: String(clock / 1000 + 60),
    });
    const frozen = testContext.mock.method(Date, 'now', () => clock);
    try {
      assert.equal(invoke(exactBoundary.request).nextCalled, true);
      frozen.mock.mockImplementation(() => clock + 120_000);
      assert.equal(invoke(exactBoundary.request).statusCode, 401);
      assert.ok(store.loadState().serviceReplayRecords.some((entry) => entry.nonce === exactBoundary.headers['x-fx1-nonce']));
      frozen.mock.mockImplementation(() => clock + 120_001);
      assert.equal(invoke(exactBoundary.request).statusCode, 401);
    } finally {
      frozen.mock.restore();
    }

    const app = express();
    const route = '/api/integrations/white-hacker/v1/auth/verify';
    app.get(route, serviceAuth.requireServiceAuth('service:verify'), (_req, res) => res.sendStatus(204));
    const listener = app.listen(0, '127.0.0.1');
    try {
      await once(listener, 'listening');
      const address = listener.address();
      assert.ok(address && typeof address !== 'string');
      const { headers } = signedRequest({ privateKey: pair.privateKey });
      const statuses = await Promise.all(Array.from({ length: 8 }, async () => {
        const response = await fetch(`http://127.0.0.1:${address.port}${route}`, { headers });
        await response.text();
        return response.status;
      }));
      assert.deepEqual(statuses.sort(), [204, 401, 401, 401, 401, 401, 401, 401]);
      const disk = JSON.parse(fs.readFileSync(path.join(testDir, '.fx1-data', 'state.json'), 'utf8'));
      assert.equal(disk.serviceReplayRecords.filter((r: { nonce: string }) => r.nonce === headers['x-fx1-nonce']).length, 1);
    } finally {
      await new Promise<void>((resolve) => listener.close(() => resolve()));
    }

    const unknownKey = signedRequest({ privateKey: pair.privateKey, keyId: 'unknown-key' });
    assert.equal(invoke(unknownKey.request).statusCode, 401);
    const unknownService = signedRequest({ privateKey: pair.privateKey, serviceId: 'unknown-service' });
    assert.equal(invoke(unknownService.request).statusCode, 401);

    const statusRequest = signedRequest({
      privateKey: pair.privateKey,
      originalUrl: '/api/integrations/white-hacker/v1/status',
    });
    assert.equal(invoke(statusRequest.request, 'service:status:read').nextCalled, true);

    const secondPair = crypto.generateKeyPairSync('ed25519');
    const duplicateKey = serviceAuth.provisionWhiteHackerKey({
      keyId: 'key-duplicate',
      publicKeyPem,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
      actor,
    });
    assert.deepEqual(duplicateKey, { ok: false, reason: 'duplicate' });
    const invalidKey = serviceAuth.provisionWhiteHackerKey({
      keyId: 'key-invalid',
      publicKeyPem: secondPair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
      expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
      actor,
    });
    assert.deepEqual(invalidKey, { ok: false, reason: 'invalid' });
    const overlongExpiry = serviceAuth.provisionWhiteHackerKey({
      keyId: 'key-overlong',
      publicKeyPem: secondPair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      expiresAt: new Date(Date.now() + 366 * 24 * 60 * 60 * 1000).toISOString(),
      actor,
    });
    assert.deepEqual(overlongExpiry, { ok: false, reason: 'invalid' });

    assert.equal(serviceAuth.revokeWhiteHackerKey('key-current', actor), true);
    const revokedKeyRequest = signedRequest({ privateKey: pair.privateKey });
    assert.equal(invoke(revokedKeyRequest.request).statusCode, 401);

    const secondaryPair = crypto.generateKeyPairSync('ed25519');
    store.updateState((draft) => {
      draft.serviceIntegrations[0].permissions = ['service:verify'];
    });
    const secondaryProvision = serviceAuth.provisionWhiteHackerKey({
      keyId: 'key-secondary',
      publicKeyPem: secondaryPair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
      actor,
    });
    assert.equal(secondaryProvision.ok, true);
    const secondary = () => signedRequest({ privateKey: secondaryPair.privateKey, keyId: 'key-secondary' }).request;
    assert.deepEqual(store.loadState().serviceIntegrations[0].permissions, ['service:verify']);
    assert.equal(invoke(secondary(), 'brain:query').statusCode, 403);
    assert.equal(invoke(secondary()).nextCalled, true);

    const accountId = 'fx1_' + 'a'.repeat(64);
    process.env.FX1_HEART_ACCOUNT_OWNERS = JSON.stringify({ [accountId]: actor.id });
    const existingSecondaryPermissions = [...store.loadState().serviceIntegrations[0].keys
      .find((key) => key.id === 'key-secondary')!.permissions];
    const deletionPair = crypto.generateKeyPairSync('ed25519');
    const deleteKey = {
      accountId,
      permissions: ['service:verify', 'learning:delete'],
      keyId: 'key-delete',
      publicKeyPem: deletionPair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
      actor,
    };
    const deleteRequest = () => signedRequest({ privateKey: deletionPair.privateKey, keyId: deleteKey.keyId }).request;
    const auditPath = path.join(testDir, '.fx1-data', 'audit.jsonl');
    const eventsForDeleteKey = () => fs.readFileSync(auditPath, 'utf8').split('\n')
      .flatMap(line => {
        try { return [JSON.parse(line)]; } catch { return []; }
      })
      .filter(event => event.serviceKeyId === deleteKey.keyId);
    const append = fs.appendFileSync;

    const statePath = path.join(testDir, '.fx1-data', 'state.json');
    const readDisk = () => JSON.parse(fs.readFileSync(statePath, 'utf8'));
    const baselineState = store.loadState();
    const baselineAudit = fs.readFileSync(auditPath);
    const assertRecovery = () => {
      const storeUrl = new URL('./store.ts', import.meta.url).href;
      const recovered = spawnSync(process.execPath, [
        '--import', import.meta.resolve('tsx'), '--input-type=module', '-e',
        `import { loadState } from ${JSON.stringify(storeUrl)};
         const service = loadState().serviceIntegrations[0];
         if (!service.permissions.includes('learning:delete') ||
             !service.keys.some(key => key.id === 'key-delete')) process.exit(1);`,
      ], { encoding: 'utf8' });
      assert.equal(recovered.status, 0, recovered.stderr);
      assert.equal(readDisk().pendingAudit, undefined);
      assert.deepEqual(serviceAuth.provisionWhiteHackerKey(deleteKey), { ok: false, reason: 'duplicate' });
      assert.equal(readDisk().serviceIntegrations[0].keys.filter(
        (key: { id: string }) => key.id === deleteKey.keyId).length, 1);
      assert.deepEqual(eventsForDeleteKey().map(event => event.action),
        ['service:key_provision', 'service:permission_grant']);
      assert.ok(eventsForDeleteKey().every(event => event.initiatedByOperatorId === actor.id));
      assert.equal(invoke(deleteRequest(), 'learning:delete').nextCalled, true);
    };

    for (const torn of [false, true]) {
      await testContext.test(torn ? 'recovers a torn grant audit' : 'recovers an initial audit append failure', t => {
        // Each fault starts from a fixture with no delete grant or pending audit.
        store.saveState(baselineState);
        fs.writeFileSync(auditPath, baselineAudit);
        let interrupted = false;
        t.mock.method(fs, 'appendFileSync', (...args: Parameters<typeof append>) => {
          const [file, data, options] = args;
          if (typeof file === 'number' && (interrupted || !torn || String(data).includes('service:permission_grant'))) {
            if (torn && !interrupted) append(file, Buffer.from(data).subarray(0, 20), options);
            interrupted = true;
            throw new Error('Provision audit unavailable');
          }
          return append(file, data, options);
        });
        assert.throws(() => serviceAuth.provisionWhiteHackerKey(deleteKey), store.PersistentStateError);
        assert.equal(interrupted, true);
        const persisted = readDisk();
        assert.ok(persisted.serviceIntegrations[0].keys.some(
          (key: { id: string }) => key.id === deleteKey.keyId));
        assert.deepEqual(persisted.pendingAudit.entries.map((entry: { action: string }) => entry.action),
          ['service:key_provision', 'service:permission_grant']);
        const auditTail = fs.readFileSync(auditPath).subarray(baselineAudit.length);
        const [provision, grant] = persisted.pendingAudit.entries;
        assert.deepEqual(auditTail, torn
          ? Buffer.concat([Buffer.from(JSON.stringify(provision) + '\n'), Buffer.from(JSON.stringify(grant)).subarray(0, 20)])
          : Buffer.alloc(0));
        assert.equal(invoke(deleteRequest(), 'learning:delete').statusCode, 503);
        t.mock.restoreAll();
        // A divergent suffix must block access, never be truncated or overwritten.
        append(auditPath, '!');
        assert.equal(invoke(deleteRequest(), 'learning:delete').statusCode, 503);
        assert.ok(readDisk().pendingAudit);
        assert.equal(fs.readFileSync(auditPath, 'utf8').at(-1), '!');
        fs.writeFileSync(auditPath, Buffer.concat([baselineAudit, auditTail]));
        assertRecovery();
      });
    }

    const afterDeletionGrant = store.loadState().serviceIntegrations[0];
    assert.ok(afterDeletionGrant.permissions.includes('learning:delete'));
    assert.deepEqual(afterDeletionGrant.keys.find((key) => key.id === 'key-delete')!.permissions,
      ['service:verify', 'learning:delete']);
    assert.deepEqual(afterDeletionGrant.keys.find((key) => key.id === 'key-secondary')!.permissions,
      existingSecondaryPermissions);

    const defaultPair = crypto.generateKeyPairSync('ed25519');
    const defaultProvision = serviceAuth.provisionWhiteHackerKey({
      keyId: 'key-default-after-delete',
      publicKeyPem: defaultPair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
      actor,
    });
    assert.equal(defaultProvision.ok, true);
    assert.equal(store.loadState().serviceIntegrations[0].keys
      .find((key) => key.id === 'key-default-after-delete')!.permissions.includes('learning:delete'), false);
    store.updateState((draft) => {
      draft.serviceIntegrations[0].keys.find((key) => key.id === 'key-secondary')!.expiresAt = new Date(0).toISOString();
    });
    assert.equal(invoke(secondary()).statusCode, 401);
    store.updateState((draft) => {
      draft.serviceIntegrations[0].keys.find((key) => key.id === 'key-secondary')!.expiresAt = new Date(Date.now() + 60_000).toISOString();
    });
    assert.equal(invoke(secondary()).nextCalled, true);
    assert.equal(serviceAuth.revokeWhiteHackerService(actor), true);
    assert.equal(invoke(signedRequest({ privateKey: secondaryPair.privateKey, keyId: 'key-secondary' }).request).statusCode, 401);
    assert.deepEqual(serviceAuth.provisionWhiteHackerKey({
      keyId: 'key-after-revoke',
      publicKeyPem,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
      actor,
    }), { ok: false, reason: 'revoked' });

    const adminPassword = 'Existing-Admin-Passphrase';
    const viewerPassword = 'Existing-Viewer-Passphrase';
    store.updateState((state) => {
      state.operators.push(
        { ...actor, passwordHash: security.hashPassword(adminPassword) },
        {
          id: 'existing-viewer',
          username: 'viewer',
          role: 'viewer',
          createdAt: new Date().toISOString(),
          passwordHash: security.hashPassword(viewerPassword),
        }
      );
    });
    const authenticatedAdmin = security.authenticateOperatorCredentials('admin', adminPassword);
    assert.equal(authenticatedAdmin?.role, 'admin');
    const operatorToken = security.signSessionToken(authenticatedAdmin!).token;
    assert.equal(security.verifySessionToken(operatorToken)?.id, actor.id);
    const serviceOnlyRequest = {
      headers: { authorization: undefined, 'x-fx1-service-id': 'white-hacker' },
      method: 'GET',
      path: '/api/settings',
    } as unknown as Request;
    const humanResponse = mockResponse();
    let humanNextCalled = false;
    security.requireAuth(['admin'])(serviceOnlyRequest, humanResponse.response, () => { humanNextCalled = true; });
    assert.equal(humanResponse.statusCode, 401);
    assert.equal(humanNextCalled, false);

    const viewer = security.authenticateOperatorCredentials('viewer', viewerPassword)!;
    const viewerToken = security.signSessionToken(viewer).token;
    const viewerRequest = {
      headers: { authorization: `Bearer ${viewerToken}` },
      method: 'POST',
      path: '/admin-only',
    } as unknown as Request;
    const viewerResponse = mockResponse();
    security.requireAuth(['admin'])(viewerRequest, viewerResponse.response, () => { humanNextCalled = true; });
    assert.equal(viewerResponse.statusCode, 403);
    assert.equal(humanNextCalled, false);

    const logs = store.readAuditLogs(100);
    const serviceEvents = logs.filter((entry) => entry.serviceId === 'white-hacker' && entry.actorType === 'service');
    assert.equal(serviceEvents[0]?.serviceKeyId, 'key-secondary');
    assert.ok(serviceEvents.some((entry) => entry.serviceKeyId === 'key-current'));
    assert.ok(serviceEvents.every((entry) => entry.initiatedByOperatorId === undefined));
    const provisioningEvent = logs.find((entry) => entry.action === 'service:key_provision');
    assert.equal(provisioningEvent?.actorType, 'human');
    assert.equal(provisioningEvent?.initiatedByOperatorId, actor.id);
    const auditText = fs.readFileSync(path.join(testDir, '.fx1-data', 'audit.jsonl'), 'utf8');
    assert.equal(auditText.includes(privateKeyPem), false);
    assert.equal(auditText.includes(valid.signature), false);
    assert.equal(auditText.includes(publicKeyPem), false);

    fs.writeFileSync(path.join(testDir, '.fx1-data', 'state.json'), '{invalid-json', { mode: 0o600 });
    const persistenceFailureRequest = signedRequest({ privateKey: pair.privateKey });
    assert.equal(invoke(persistenceFailureRequest.request).statusCode, 503);
  } finally {
    process.chdir(originalCwd);
    if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = originalNodeEnv;
    if (originalHeartOwners === undefined) delete process.env.FX1_HEART_ACCOUNT_OWNERS;
    else process.env.FX1_HEART_ACCOUNT_OWNERS = originalHeartOwners;
    await removeTemporaryDirectory(testDir);
  }
});
