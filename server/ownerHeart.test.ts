import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { request as httpRequest } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { test } from 'node:test';
import express from 'express';
import type { PoolClient } from 'pg';
import type { AccountTransactionRunner } from './learning.ts';
import type { AuthenticatedServiceRequest } from './serviceAuth.ts';
import { signedRequest } from './testSupport/signedRequest.ts';

test('signed owner workflow: independent approval, MIND, BRAIN and durable denial', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'heart-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const accountId = 'fx1_' + 'a'.repeat(64);
  const other = 'fx1_' + 'b'.repeat(64);
  process.env.FX1_DATA_DIR = dir;
  process.env.FX1_HEART_ACCOUNT_OWNERS = JSON.stringify({ [accountId]: 'env-admin' });
  process.env.FX1_ADMIN_PASSCODE = crypto.randomUUID();
  const { registerOwnerApprovals } = await import('./ownerApproval.ts');
  const { createApplicationWork } = await import('./applicationWork.ts');
  const { receiveRevocation, requireHeart } = await import('./ownerHeart.ts');
  const { requireServiceAuth, revokeWhiteHackerKey } = await import('./serviceAuth.ts');
  const { signSessionToken } = await import('./security.ts');
  const { appendAuditLog, loadState, readAuditLogs, updateState } = await import('./store.ts');
  const { loadLearningSnapshot } = await import('./learning.ts');
  const { registerWhiteHackerBrainRoute } = await import('./whiteHackerBrainRoute.ts');
  const actor = { id: 'env-admin', username: 'admin', role: 'admin' as const, createdAt: new Date().toISOString() };
  const bearer = 'Bearer ' + signSessionToken(actor).token;
  const app = express();
  app.use(express.json({ verify(req, _, buf) { (req as AuthenticatedServiceRequest).rawBody = buf; } }));
  const devices = new Map<string, { hash: unknown; last_seen_at: Date | null; revoked_at: Date | null }>();
  let writes = 0;
  let duringInference: (() => Promise<void>) | undefined;
  let duringCredential: (() => Promise<void>) | undefined;
  let revoked = false;
  const transaction: AccountTransactionRunner = async (id, operation) => {
    assert.equal(id, accountId);
    return operation({ query: async (sql: string, values: unknown[]) => {
      if (/fx1_devices/.test(sql)) {
        assert.equal(values[0], accountId);
        const id = String(values[1]);
        const row = devices.get(id);
        if (sql.includes('INSERT INTO')) {
          assert.ok(!row);
          devices.set(id, { hash: values[2], last_seen_at: null, revoked_at: null });
        } else if (sql.includes('SELECT')) {
          return { rows: row ? [row] : [] };
        } else {
          if (!row || revoked || row.revoked_at) return { rowCount: 0 };
          if (sql.includes('SET revoked_at')) row.revoked_at = new Date();
          else if (row.hash === values[2]) row.last_seen_at = new Date();
          else return { rowCount: 0 };
          await duringCredential?.();
          return { rowCount: 1 };
        }
      }
      if (sql.includes('INSERT INTO fx1_brain_interactions')) writes++;
      return { rows: [] };
    } } as unknown as PoolClient);
  };
  const { registerEngineCapabilities } = await import('./engineCapabilities.ts');
  const { track } = createApplicationWork();
  const { registerMedia } = await import('./media.ts');
  registerMedia(app, track, transaction);
  const { registerEyesProcessing } = await import('./eyesProcessing.ts');
  const { eyesPython, processEyesImage } = await import('./eyesWorker.ts');
  let duringEyes: (() => Promise<void>) | undefined;
  let eyesJobs = 0;
  let failAudit: string | undefined;
  registerEyesProcessing(app, track, transaction, async (bytes, mime, recheck, signal) => {
    eyesJobs++;
    await duringEyes?.();
    recheck();
    if (eyesPython()) return processEyesImage(bytes, mime, recheck, signal);
    return { width: 1, height: 1, quality: {
      meanBrightness: 0, darkFraction: 1, brightFraction: 0, laplacianVariance: 0,
    } };
  }, entry => {
    if (entry.detail === failAudit) throw new Error('Private audit failure detail.');
    return appendAuditLog(entry);
  });
  registerOwnerApprovals(app, track, transaction);
  const { registerCommandCentre } = await import('./commandCentre.ts');
  const mountCommandCentre = (target: typeof app) => registerCommandCentre(target, track, transaction, async () => ({
    memory: 'unavailable', conversation: 'unavailable', providers: { deterministic: 'available',
      ollama: 'unavailable', gemini: 'disabled', anthropic: 'disabled', openai: 'disabled',
      groq: 'disabled', openrouter: 'disabled', cerebras: 'disabled', altare: 'disabled' },
  }));
  registerEngineCapabilities(app, track, {
    storage: async () => ({ state: 'available' }),
    local: async () => ({ reachable: false, models: [] }),
  });
  const base = '/api/integrations/white-hacker/v1/';
  app.get(base + 'auth/verify', requireHeart('service:verify'), (req: AuthenticatedServiceRequest, res) =>
    res.json({ authenticated: true, serviceId: req.service!.id, keyId: req.service!.keyId,
      permissions: req.service!.permissions }));
  app.post(base + 'learning/read', requireHeart('learning:read'), async (req: AuthenticatedServiceRequest, res) => {
    res.json(await loadLearningSnapshot({ ...req.body, recheck: req.recheckOwner }, transaction));
  });
  app.post(base + 'owner/session/revocations', requireServiceAuth('owner:session:revoke'), receiveRevocation);
  registerWhiteHackerBrainRoute(app, {
    runAccountTransaction: transaction, checkInternetConnectivity: async () => false,
    queryBrain: async () => {
      await duringInference?.();
      return { id: 'fixture', role: 'brain', content: 'fixture', createdAt: actor.createdAt };
    },
  });
  async function listen(target: typeof app, context: typeof t) {
    const server = target.listen(0, '127.0.0.1');
    context.after(() => { server.close(); });
    await new Promise<void>((resolve, reject) => {
      server.once('listening', resolve);
      server.once('error', reject);
    });
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    return 'http://127.0.0.1:' + addr.port;
  }
  const freshCommandCentre = (context: typeof t) => {
    const target = express();
    target.use(express.json({ verify(req, _, buf) { (req as AuthenticatedServiceRequest).rawBody = buf; } }));
    mountCommandCentre(target);
    return listen(target, context);
  };
  mountCommandCentre(app);
  const url = await listen(app, t);
  // Each fixture call owns its socket, including a revocation nested in verification.
  function send(endpoint: string, method: string, headers: Record<string, string>, body?: Buffer) {
    return new Promise<Response>((resolve, reject) => {
      const req = httpRequest(endpoint, {
        method, agent: false, headers: { 'Content-Type': 'application/json', ...headers },
        signal: AbortSignal.timeout(15_000),
      }, res => {
        const chunks: Buffer[] = [];
        res.on('data', chunk => chunks.push(chunk));
        res.once('error', reject);
        res.once('end', () => resolve(new Response(chunks.length ? Buffer.concat(chunks) : null,
          { status: res.statusCode, headers: res.headers as Record<string, string> })));
      });
      req.once('error', reject);
      req.end(body);
    });
  }
  const admin = (route: string, body: object, authorization = bearer) =>
    send(url + '/api/settings/service-integrations/white-hacker/' + route, 'POST',
      { authorization }, Buffer.from(JSON.stringify(body)));
  const pair = crypto.generateKeyPairSync('ed25519');
  const pem = (p: typeof pair) => p.publicKey.export({ format: 'pem', type: 'spki' }).toString();
  const keyId = 'key-current';
  const expiresAt = new Date(Date.now() + 3600000).toISOString();
  const scopes = ['brain:query', 'learning:read', 'devices:read'];
  const permissions = ['service:verify', 'service:status:read', ...scopes, 'owner:session:revoke'];
  const registration = { keyId, accountId, permissions, publicKeyPem: pem(pair), expiresAt };
  assert.equal((await admin('keys', registration, '')).status, 401);
  assert.equal((await admin('keys', { ...registration, accountId: other })).status, 400);
  assert.equal((await admin('keys', { ...registration, permissions: ['admin'] })).status, 400);
  const provision = await admin('keys', registration);
  assert.equal(provision.status, 201);
  assert.deepEqual((await provision.json()).service.permissions, permissions);
  const proof = crypto.generateKeyPairSync('ed25519');
  const c = await (await admin('challenge', { accountId, keyId, scopes, expiresAt, publicKeyPem: pem(proof) })).json();
  const deviceToken = crypto.randomBytes(32).toString('base64url');
  const tokenHash = crypto.createHash('sha256').update(deviceToken).digest('hex');
  const { deviceId, challenge } = c;
  const signature = crypto.sign(null, Buffer.from(JSON.stringify(['FX1-DEVICE-V1', challenge, accountId,
    deviceId, scopes, c.expiresAt, tokenHash])), proof.privateKey).toString('base64url');
  const enrollment = { keyId, accountId, challenge, signature, tokenHash };
  assert.equal((await admin('enroll', enrollment)).status, 201);
  assert.equal((await admin('enroll', enrollment)).status, 403);
  assert.equal(devices.get(deviceId)?.hash, tokenHash);
  const sessionRef = 'a'.repeat(24);
  // PR #19's local target is independent of the deployment UUID.
  const workstationId = '44444444-4444-4444-8444-444444444444';
  const grant = { accountId, keyId, scopes, deviceId, expiresAt, sessionRef, workstationId, rememberedDeviceId: null };
  const body = { accountId, deviceId, deviceToken, requestId: crypto.randomUUID(), prompt: 'local fixture' };
  const version = 'FX1-OWNER-SESSION-V1';
  function request(route: string, data?: object, scope?: string, changes = {}, bad = false, origin = url, signing = { keyId, pair }) {
    const { keyId, pair } = signing;
    const method = data ? 'POST' : 'GET';
    const originalUrl = base + route;
    const rawBody = data && Buffer.from(JSON.stringify(data));
    const { headers } = signedRequest({ method, originalUrl, rawBody, keyId, privateKey: pair.privateKey });
    if (scope) {
      const issuedAt = Math.floor(Date.now()/1000);
      const claims = { version, serviceId: 'white-hacker', keyId, sessionRef, accountId, deviceId, scopes: [scope],
        requestNonce: headers['x-fx1-nonce'], issuedAt, expiresAt: issuedAt + 60, jti: crypto.randomUUID().replaceAll('-', ''), ...changes };
      const canonical = Object.values(claims).map(v => String(v));
      headers['x-fx1-owner-assertion'] = Buffer.from(JSON.stringify(claims)).toString('base64url') + '.' +
        crypto.sign(null, Buffer.from(JSON.stringify(canonical)), bad ? proof.privateKey : pair.privateKey).toString('base64url');
    }
    return () => send(origin + originalUrl, method, headers, rawBody);
  }
  const brain = (changes = {}) => request('brain/query', body, 'brain:query', changes)();
  assert.equal((await brain()).status, 403);
  assert.equal((await admin('grant', grant)).status, 201);
  assert.equal((await request('auth/verify', undefined, 'brain:query')()).status, 200);
  assert.equal((await request('brain/query', body)()).status, 403);
  for (const changes of [{ accountId: other }, { serviceId: 'other' }, { audience: 'other' }, { sessionRef: 'b'.repeat(24) },
    { requestNonce: 'wrong' }, { issuedAt: 1, expiresAt: 61 }, { deviceId: crypto.randomUUID() }]) {
    assert.equal((await brain(changes)).status, 403);
  }
  assert.equal((await request('brain/query', body, 'brain:query', {}, true)()).status, 403);
  assert.equal((await request('brain/query', body, 'learning:write')()).status, 403);
  assert.equal((await request('learning/read', body, 'learning:read')()).status, 200);
  const status = (targetDeviceId: string) => request('devices/capabilities',
    { ...body, targetDeviceId }, 'devices:read')();
  assert.equal((await (await status(deviceId)).json()).status, 'not_configured');
  assert.equal((await (await status(crypto.randomUUID())).json()).status, 'requires_enrollment');
  assert.equal((await request('devices/capabilities', { ...body, accountId: other }, 'devices:read')()).status, 403);
  assert.equal((await request('devices/capabilities', body, 'brain:query')()).status, 403);

  // Opt in with an installed WHITE HACKER checkout; never substitute a local copy of its parsers.
  const peer = process.env.WHITE_HACKER_CHECKOUT;
  const peerTest = { skip: !peer && 'set WHITE_HACKER_CHECKOUT to run cross-repository verification' };
  const moduleUrl = (name: string) => pathToFileURL(path.resolve(peer!, 'lib', name)).href;
  const peerEnv = (id: string, token: string) => ({
    NODE_ENV: 'development', SHADOWCORE_ORIGIN: url, SHADOWCORE_ALLOW_INSECURE_LOCAL_DEV: 'true',
    SHADOWCORE_SERVICE_KEY_ID: keyId,
    SHADOWCORE_SERVICE_PRIVATE_KEY: pair.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
    FX1_ACCOUNT_ID: accountId, FX1_DEVICE_ID: id, FX1_DEVICE_TOKEN: token,
  });
  await t.test('WHITE HACKER parses both signed routes and rejects swapped responses',
    peerTest, async () => {
      const client = await import(moduleUrl('shadowcore-client.ts'));
      const { parseDeviceCapabilities } = await import(moduleUrl('shadowcore-device.ts'));
      const env = peerEnv(deviceId, deviceToken);
      const nonce = crypto.randomBytes(32).toString('base64url');
      const probe = () => client.fetchShadowcoreCapabilities({ env, nonceFactory: () => nonce });
      assert.equal((await probe()).state, 'verified');
      assert.equal((await probe()).state, 'authentication_failed');
      const engine = await client.fetchShadowcoreCapabilities({ env });
      assert.equal(engine.state, 'verified');
      assert.equal(engine.engine, 'SHADOWCORE');
      assert.equal(engine.apiVersion, 'v1');
      assert.deepEqual(engine.conversation, { endpoint: base + 'brain/query', streaming: false });
      assert.deepEqual(engine.providers, ['deterministic']);
      assert.ok(engine.reasoning.includes('deterministic-fallback'));
      assert.deepEqual(engine.memory, ['account-scoped-approved-knowledge']);
      assert.ok(engine.unavailable.includes('vision-api'));
      const device = await client.fetchShadowcoreDeviceCapabilities({ env,
        ownerSession: { sessionReference: sessionRef, accountId, deviceId } });
      assert.equal(device.state, 'response');
      assert.equal(device.payload.status, 'not_configured');
      const engineResponse = await request('capabilities')();
      assert.equal(engineResponse.status, 200);
      assert.equal(parseDeviceCapabilities(await engineResponse.json()), null);
      const deviceResponse = await status(deviceId);
      assert.equal(deviceResponse.status, 200);
      const swapped = await client.fetchShadowcoreCapabilities({ env, fetcher: async () => deviceResponse });
      assert.equal(swapped.state, 'rejected');
    });

  const read = 'command-centre/status';
  const run = 'command-centre/commands';
  const input = { version: 'FX1-COMMAND-CENTRE-V1', accountId, deviceId, deviceToken };
  const cmd = { ...input, commandId: crypto.randomUUID(), command: 'verify-device', targetDeviceId: workstationId };
  const probe = { ...input, requestId: crypto.randomUUID() };
  await t.test('Command Centre denies a device revoked during credential verification', async t => {
    const origin = await freshCommandCentre(t);
    const sessionRef = crypto.randomBytes(12).toString('hex');
    const targetDeviceId = crypto.randomUUID();
    assert.equal((await admin('grant', { ...grant, sessionRef, workstationId: targetDeviceId })).status, 201);
    const verify = () => request(run, { ...cmd, targetDeviceId }, 'devices:read', { sessionRef }, false, origin)();
    const before = await verify();
    assert.equal(before.status, 200);
    assert.equal((await before.json()).verified, true);

    // A failed nested transport is an infrastructure error, never proof of revocation.
    duringCredential = async () => { throw new Error('fixture transport interrupted'); };
    try {
      assert.equal((await verify()).status, 503);
    } finally {
      duringCredential = undefined;
    }
    let receipt: Response | undefined;
    const revokeDuringCredential = async () => {
      receipt = await request('owner/session/revocations', {
        version, accountId, sessionRef: null, subjectType: 'device', deviceId: targetDeviceId,
        idempotencyKey: 'device:' + targetDeviceId, reason: 'owner_session_revoked', revokedAt: new Date().toISOString(),
      })();
    };
    duringCredential = revokeDuringCredential;
    let status: number;
    try {
      status = (await verify()).status;
    } finally {
      duringCredential = undefined;
    }
    assert.ok(receipt, 'Expected the revocation request to complete during credential verification');
    assert.equal(receipt.status, 200, 'Expected HEART to persist the revocation');
    assert.equal((await receipt.json()).outcome, 'accepted');
    assert.equal(status, 403);
    assert.equal((await verify()).status, 403);
  });

  const realNow = Date.now;
  const realAppend = fs.appendFileSync;
  await t.test('Command Centre V1: strict envelopes, service limits, redaction and durable audit', async t => {
    const origin = await freshCommandCentre(t);
    const centreRequest = (route: string, data: object, scope?: string, changes = {}, bad = false) =>
      request(route, data, scope, changes, bad, origin);
    const verify = (changes = {}) => centreRequest(run, { ...cmd, ...changes }, 'devices:read')();
    const snapshot = (changes = {}) => centreRequest(read, { ...probe, ...changes }, 'devices:read')();
    let now = Date.now();
    t.mock.method(Date, 'now', () => now);
    const advance = () => { now += 61_000; };
    advance();
    assert.equal((await centreRequest(run, cmd)()).status, 403);
    assert.equal((await centreRequest(run, cmd, 'brain:query')()).status, 403);
    assert.equal((await centreRequest(run, cmd, 'devices:read', {}, true)()).status, 403);
    assert.equal((await centreRequest(run, cmd, 'devices:read', { issuedAt: 1, expiresAt: 30 })()).status, 403);
    assert.equal((await verify({ accountId: other })).status, 403);
    assert.equal((await verify()).status, 429);
    advance();
    for (const invalid of [{ command: 'other' }, { commandId: 'invalid' }, { extra: true },
      { targetDeviceId: 'invalid' }, { version: 'v2' }]) assert.equal((await verify(invalid)).status, 400);
    for (const invalid of [{ requestId: 'invalid' }, { commandId: cmd.commandId }, { version: 'v2' }])
      assert.equal((await snapshot(invalid)).status, 400);
    assert.equal((await snapshot({ accountId: other })).status, 403);
    advance();
    const target = await enroll('windows');
    const targetDeviceId = crypto.randomUUID();
    const check = async () => (await (await verify({ targetDeviceId })).json()).verified;
    assert.equal(await check(), false);
    assert.equal((await admin('grant', { ...grant, deviceId: target.deviceId, workstationId: targetDeviceId,
      sessionRef: crypto.randomBytes(12).toString('hex'), scopes: ['devices:read'] })).status, 201);
    assert.equal(await check(), true);
    devices.get(target.deviceId)!.revoked_at = new Date();
    assert.equal(await check(), false);
    const race = centreRequest(run, cmd, 'devices:read');
    assert.deepEqual((await Promise.all([race(), race()])).map(r => r.status).sort(), [200, 401]);
    advance();
    const once = centreRequest(run, cmd, 'devices:read');
    const success = await (await once()).json();
    assert.deepEqual(success, { version: input.version, commandId: cmd.commandId, command: cmd.command,
      outcome: 'verified', verified: true, reason: 'Workstation matches the active owner grant.',
      checkedAt: new Date(success.checkedAt).toISOString() });
    assert.equal((await once()).status, 401);
    assert.equal((await verify({ deviceToken: 'x'.repeat(43) })).status, 401);
    const row = devices.get(deviceId)!;
    row.revoked_at = new Date();
    assert.equal((await verify()).status, 401);
    row.revoked_at = null;
    const foreign = crypto.randomUUID();
    updateState(draft => {
      const heart = draft.serviceIntegrations[0].heart!;
      heart.grants.push({ ...heart.grants[0], accountId: other, workstationId: foreign, keyId: 'foreign' });
    });
    const denied = await (await verify({ targetDeviceId: foreign })).json();
    assert.equal(denied.outcome, 'rejected');
    assert.equal(denied.verified, false);
    advance(); // Start a fresh command-rate window before the next success assertion.
    for (let n = 0; n < 5; n++) assert.equal((await verify()).status, 200);
    assert.equal((await verify()).status, 429);
    await t.test('a fresh Command Centre instance has its own command budget', async t => {
      const isolated = await freshCommandCentre(t);
      const response = await request(run, cmd, 'devices:read', {}, false, isolated)();
      assert.equal(response.status, 200);
      assert.equal((await response.json()).verified, true);
      assert.equal((await verify()).status, 429);
    });
    const info = await (await snapshot()).json();
    assert.deepEqual(info, { version: input.version, requestId: probe.requestId, status: 'degraded',
      commands: ['verify-device'], checkedAt: new Date(info.checkedAt).toISOString() });
    for (let n = 2; n <= 30; n++) assert.equal((await snapshot()).status, 200);
    assert.equal((await snapshot()).status, 429);
    advance();
    updateState(draft => {
      const key = draft.serviceIntegrations[0].keys[0];
      key.permissions = key.permissions.filter(p => p !== 'service:status:read');
    });
    assert.equal((await snapshot()).status, 403);
    updateState(draft => { draft.serviceIntegrations[0].keys[0].permissions.splice(1, 0, 'service:status:read'); });
    const early = t.mock.method(fs, 'appendFileSync', () => { throw new Error('private storage failure'); });
    const unavailable = await verify();
    assert.equal(unavailable.status, 503);
    assert.ok(!(await unavailable.text()).includes('private storage failure'));
    early.mock.restore();
    const append = fs.appendFileSync;
    const fault = t.mock.method(fs, 'appendFileSync', (...args: Parameters<typeof append>) => {
      if (String(args[1]).includes('centre:')) throw new Error('private storage failure');
      append(...args);
    });
    for (const response of [await verify(), await snapshot(), await verify({ extra: true })]) {
      assert.equal(response.status, 503);
      assert.deepEqual(await response.json(), { error: 'Command Centre request rejected.' });
    }
    fault.mock.restore();
    const events = readAuditLogs(500).filter(e => e.action === 'centre:verify-device');
    assert.ok(events.some(e => e.outcome === 'success'));
    assert.ok(events.some(e => e.outcome === 'denied'));
    for (const value of [deviceToken, sessionRef, workstationId, 'private storage failure'])
      assert.ok(!JSON.stringify(events).includes(value));
  });

  assert.equal(Date.now, realNow, 'Command Centre must restore Date.now');
  assert.equal(fs.appendFileSync, realAppend, 'Command Centre must restore fs.appendFileSync');

  const centrePeer = process.env.WHITE_HACKER_COMMAND_CENTRE_CHECKOUT;
  await t.test('PR #19 adapter signs both calls and validates loopback handler echoes', {
    skip: !centrePeer && 'set WHITE_HACKER_COMMAND_CENTRE_CHECKOUT to test PR #19',
  }, async t => {
    const adapter = await import(pathToFileURL(path.resolve(centrePeer!, 'lib/shadowcore-command-centre.ts')).href);
    const env = { ...peerEnv(deviceId, deviceToken), SHADOWCORE_ORIGIN: await freshCommandCentre(t), SHADOWCORE_COMMAND_CENTRE_ENABLED: 'true' };
    const ownerSession = { accountId, deviceId, sessionReference: sessionRef };
    const info = await adapter.fetchCommandCentreStatus({ env, ownerSession });
    assert.equal(info.state, 'verified');
    assert.equal(info.status, 'degraded');
    assert.deepEqual(info.commands, ['verify-device']);
    const send = (targetDeviceId: string) => adapter.sendCommandCentreCommand(
      { command: 'verify-device', targetDeviceId, ownerSession }, { env });
    const ok = await send(workstationId);
    assert.equal(ok.state, 'accepted');
    assert.equal(ok.outcome, 'verified');
    assert.equal(ok.verified, true);
    const different = await send(deviceId);
    assert.equal(different.outcome, 'rejected');
    assert.equal(different.verified, false);
  });

  const current = process.env.WHITE_HACKER_CURRENT_CHECKOUT;
  await t.test('PR #19 c16b59a verifies the calling deployment only', {
    skip: !current && 'set WHITE_HACKER_CURRENT_CHECKOUT to test current adapter',
  }, async t => {
    const adapter = await import(pathToFileURL(path.resolve(current!, 'lib/shadowcore-command-centre.ts')).href);
    const env = { ...peerEnv(deviceId, deviceToken), SHADOWCORE_ORIGIN: await freshCommandCentre(t), SHADOWCORE_COMMAND_CENTRE_ENABLED: 'true' };
    const ownerSession = { accountId, deviceId, sessionReference: sessionRef };
    const info = await adapter.fetchCommandCentreStatus({ env, ownerSession });
    assert.equal(info.state, 'verified');
    assert.equal(info.overall, 'degraded');
    const result = await adapter.sendCommandCentreCommand(
      { command: 'verify-device', targetDeviceId: workstationId, ownerSession }, { env });
    assert.equal(result.state, 'accepted');
    assert.equal(result.verified, true);
  });

  async function enroll(platform: string, replaces?: string, options = {
    keyId, scopes: ['devices:read'], declared: ['camera', 'tv-control'],
  }) {
    const { keyId, scopes, declared } = options;
    const devicePair = crypto.generateKeyPairSync('ed25519');
    const profile = { platform, declared };
    const response = await admin('challenge', { accountId, keyId, profile, replaces, scopes,
      expiresAt, publicKeyPem: pem(devicePair) });
    assert.equal(response.status, 201);
    const c = await response.json();
    const token = crypto.randomBytes(32).toString('base64url');
    const hash = crypto.createHash('sha256').update(token).digest('hex');
    const payload = ['FX1-DEVICE-V2', c.challenge, accountId, c.deviceId, scopes, c.expiresAt,
      hash, platform, profile.declared, replaces ?? null];
    const signature = crypto.sign(null, Buffer.from(JSON.stringify(payload)), devicePair.privateKey).toString('base64url');
    const input = { keyId, accountId, challenge: c.challenge, signature, tokenHash: hash };
    assert.equal((await admin('enroll', { ...input, tokenHash: '0'.repeat(64) })).status, 403);
    assert.equal((await admin('enroll', input)).status, 201);
    return { deviceId: c.deviceId, deviceToken: token };
  }

  for (const platform of ['windows', 'kali-wsl2', 'iphone', 'itel-android', 'samsung-ue37d6500']) {
    await t.test(platform, async () => {
      const enrolled = await enroll(platform);
      const identity = { deviceId: enrolled.deviceId, sessionRef: crypto.randomBytes(12).toString('hex') };
      assert.equal((await (await status(enrolled.deviceId)).json()).status, 'requires_owner_approval');
      assert.equal((await admin('grant', { ...grant, ...identity })).status, 403);
      assert.equal((await admin('grant', { ...grant, ...identity, scopes: ['devices:read'] })).status, 201);
      const check = (overrides = {}) => request('devices/capabilities',
        { accountId, ...enrolled, ...overrides }, 'devices:read', identity)();
      assert.equal((await check({ deviceToken })).status, 401);
      assert.equal((await request('brain/query', { ...body, ...enrolled }, 'brain:query', identity)()).status, 403);
      const info = await (await check()).json();
      assert.equal(info.status, 'available');
      assert.equal(info.platform, platform);
      assert.ok(info.lastSeenAt);
      assert.equal(info.capabilities.camera, 'unsupported_hardware_or_api');
      assert.equal(info.capabilities.speaker, 'not_configured');
      assert.ok(!Object.values(info.capabilities).includes('available'));
      devices.get(enrolled.deviceId)!.last_seen_at = new Date(0);
      assert.equal((await (await status(enrolled.deviceId)).json()).status, 'unavailable');
      const replacement = await enroll(platform, enrolled.deviceId);
      assert.notEqual(replacement.deviceId, enrolled.deviceId);
      assert.ok(devices.get(enrolled.deviceId)!.revoked_at);
      assert.equal((await check()).status, 403);
      assert.equal((await (await status(replacement.deviceId)).json()).status, 'requires_owner_approval');
    });
  }
  assert.ok(readAuditLogs().some(e => e.action === 'device:capabilities' && e.outcome === 'success'));
  updateState(draft => { draft.serviceIntegrations[0].heart!.devices[0].expiresAt = Date.now() - 1; });
  assert.equal((await brain()).status, 403);
  updateState(draft => { draft.serviceIntegrations[0].heart!.devices[0].expiresAt = Date.parse(expiresAt); });
  const once = request('brain/query', body, 'brain:query');
  assert.equal((await once()).status, 200);
  assert.equal((await once()).status, 401);
  revoked = true;
  assert.equal((await brain()).status, 401);
  const record = { version, accountId, sessionRef, subjectType: 'owner_session', deviceId: null,
    idempotencyKey: 'owner-session:' + sessionRef, reason: 'owner_session_revoked', revokedAt: new Date().toISOString() };
  const deliver = (overrides = {}) => request('owner/session/revocations', { ...record, ...overrides })();
  assert.equal((await deliver({ accountId: other })).status, 403);
  assert.equal((await deliver({ sessionRef: null })).status, 400);
  const failWrite = t.mock.method(fs, 'fsyncSync', () => { throw new Error('fixture disk unavailable'); });
  assert.equal((await deliver()).status, 503);
  failWrite.mock.restore();
  assert.equal(loadState().serviceIntegrations[0].heart!.revocations.filter(r => r.record.subjectType === 'owner_session').length, 0);
  const accepted = await (await deliver()).json();
  assert.equal(accepted.outcome, 'accepted');
  assert.deepEqual(await (await deliver()).json(), { outcome: 'duplicate', acceptedAt: accepted.acceptedAt });
  assert.equal((await deliver({ reason: 'changed' })).status, 409);
  assert.equal(loadState().serviceIntegrations[0].heart!.revocations.filter(r => r.record.subjectType === 'owner_session').length, 1);
  assert.equal((await brain()).status, 403);
  assert.equal((await admin('grant', grant)).status, 403);
  const second = 'c'.repeat(24);
  assert.equal((await admin('grant', { ...grant, sessionRef: second })).status, 201);
  assert.equal((await request('auth/verify', undefined, 'brain:query', { sessionRef: second })()).status, 200);
  const pc = { subjectType: 'device', sessionRef: null, deviceId: workstationId, idempotencyKey: 'device:' + workstationId };
  revoked = false;
  const retry = () => request(run, cmd, 'devices:read', { sessionRef: second })();
  let deviceRevocation: Response | undefined;
  duringCredential = async () => { deviceRevocation = await deliver(pc); };
  const raced = await retry().finally(() => { duringCredential = undefined; });
  assert.ok(deviceRevocation, 'Expected the revocation request to complete during credential verification');
  assert.equal(deviceRevocation.status, 200, 'Expected HEART to persist the revocation');
  assert.equal((await deviceRevocation.json()).outcome, 'accepted');
  assert.equal(raced.status, 403);
  assert.equal((await retry()).status, 403);
  assert.ok(readAuditLogs().some(e => e.action === 'owner:session:revoke' && e.detail === 'device: accepted'));
  assert.equal((await request('auth/verify', undefined, 'brain:query', { sessionRef: second })()).status, 403);
  assert.equal(loadState().serviceIntegrations[0].heart!.devices[0].deviceId, deviceId);
  assert.equal(writes, 1);
  assert.ok(readAuditLogs().some(e => e.action === 'heart:brain:query' && e.outcome === 'denied'));
  assert.ok(!JSON.stringify([loadState(), readAuditLogs()]).includes(deviceToken));
  await t.test('WHITE HACKER V2 owner grant and revocation during BRAIN execution', peerTest, async () => {
    const client = await import(moduleUrl('shadowcore-client.ts'));
    const { signDeviceEnrollmentV2 } = await import(moduleUrl('shadowcore-device.ts'));
    const config = await import(moduleUrl('shadowcore-config.ts'));
    assert.deepEqual([...config.SHADOWCORE_MANDATORY_PERMISSIONS, ...config.DEFAULT_REQUESTED_PERMISSIONS], permissions);

    revoked = false;
    const keys = crypto.generateKeyPairSync('ed25519');
    const token = crypto.randomBytes(32).toString('base64url');
    const response = await admin('challenge', {
      accountId, keyId, scopes, expiresAt, publicKeyPem: pem(keys),
      profile: { platform: 'windows', declared: ['speaker', 'camera'] },
    });
    assert.equal(response.status, 201);
    const challenge = await response.json();
    const signed = signDeviceEnrollmentV2(challenge, {
      accountId, keyId, deviceKey: keys.privateKey, servicePublicKey: pair.publicKey, deviceToken: token,
    });
    assert.ok(signed);
    assert.equal((await admin('enroll', { ...signed, tokenHash: '0'.repeat(64) })).status, 403);
    assert.equal((await admin('enroll', signed)).status, 201);
    assert.equal((await admin('enroll', signed)).status, 403);

    const sessionReference = crypto.randomBytes(12).toString('hex');
    const ownerSession = { accountId, deviceId: challenge.deviceId, sessionReference };
    const env = peerEnv(challenge.deviceId, token);
    const options = { env, ownerSession };
    const checkDevice = () => client.fetchShadowcoreDeviceCapabilities(options);
    assert.equal((await checkDevice()).state, 'permission_denied');
    const approval = { ...grant, deviceId: challenge.deviceId, sessionRef: sessionReference, workstationId: 'peer' };
    assert.equal((await admin('grant', { ...approval, accountId: other })).status, 403);
    assert.equal((await admin('grant', approval)).status, 201);
    const verified = await client.verifyShadowcoreHeartAuthorization('brain:query', options);
    assert.equal(verified.state, 'verified');
    assert.deepEqual(verified.permissions, permissions);
    const health = await checkDevice();
    assert.equal(health.state, 'response');
    assert.equal(health.payload.status, 'available');
    assert.equal(health.payload.capabilities.camera, 'unsupported_hardware_or_api');

    const credential = { accountId, deviceId: challenge.deviceId, deviceToken: token };
    const read = await client.callShadowcoreLearning('learning/read', credential, options);
    assert.equal(read.state, 'response');
    const query = (id = accountId) => client.callShadowcoreLearning('brain/query',
      { ...credential, accountId: id, prompt: 'local check', requestId: crypto.randomUUID() }, options);
    const before = writes;
    assert.equal((await query(other)).state, 'permission_denied');
    assert.equal((await query()).state, 'response');
    assert.equal(writes, before + 1);

    const event = { ...record, sessionRef: sessionReference, idempotencyKey: 'owner-session:' + sessionReference,
      revokedAt: new Date().toISOString() };
    const send = (id = accountId) => client.callShadowcoreOwnerRevocation({ ...event, accountId: id }, { env });
    assert.equal((await send(other)).state, 'permission_denied');
    let receipt: { outcome: string; acceptedAt: string } | undefined;
    // Revoke over HTTP after the provider starts but before its answer is returned.
    duringInference = async () => {
      const result = await send();
      if (result.state === 'response') receipt = result.payload;
    };
    try {
      assert.equal((await query()).state, 'permission_denied');
    } finally {
      duringInference = undefined;
    }
    assert.equal(receipt?.outcome, 'accepted');
    assert.equal(writes, before + 1);
    const duplicate = await send();
    assert.equal(duplicate.state, 'response');
    assert.deepEqual(duplicate.payload, { outcome: 'duplicate', acceptedAt: receipt!.acceptedAt });
    assert.equal((await checkDevice()).state, 'permission_denied');
    const audit = readAuditLogs().filter(e => e.serviceKeyId === keyId);
    assert.ok(audit.some(e => e.action === 'heart:brain:query' && e.detail === 'Owner grant no longer valid.'));
    assert.ok(audit.some(e => e.action === 'owner:session:revoke' && e.detail === 'owner_session: duplicate'));
    assert.ok(!JSON.stringify(audit).includes(token));
  });

  await t.test('deletion requires explicit service, enrollment, owner grant and matching assertion', async () => {
    revoked = false;
    const signing = { keyId: 'delete-only', pair: crypto.generateKeyPairSync('ed25519') };
    const deletion = { keyId: signing.keyId, scopes: ['learning:delete', 'learning:review'], declared: [] };
    assert.equal((await admin('keys', { ...registration, keyId: signing.keyId,
      publicKeyPem: pem(signing.pair), permissions: ['service:verify', ...deletion.scopes] })).status, 201);
    const enrolled = await enroll('windows', undefined, deletion);
    const approve = async (scopes: string[]) => {
      const identity = { deviceId: enrolled.deviceId, sessionRef: crypto.randomBytes(12).toString('hex') };
      assert.equal((await admin('grant', { ...grant, ...identity, workstationId: crypto.randomUUID(),
        keyId: signing.keyId, scopes })).status, 201);
      return identity;
    };
    const check = (identity: object, scope = 'learning:delete') =>
      request('auth/verify', undefined, scope, identity, false, url, signing)();
    const review = await approve(['learning:review']);
    assert.equal((await check(review, 'learning:review')).status, 200);
    assert.equal((await check(review)).status, 403);
    const allowed = await approve(['learning:delete']);
    assert.equal((await check(allowed)).status, 200);
    assert.equal((await check(allowed, 'learning:review')).status, 403);
    assert.ok(revokeWhiteHackerKey(signing.keyId, actor));
    assert.equal((await check(allowed)).status, 401);
  });

  await t.test('image quality requires an explicit live grant and both audit writes', async () => {
    revoked = false;
    const signing = { keyId: 'eyes-only', pair: crypto.generateKeyPairSync('ed25519') };
    const options = { keyId: signing.keyId, scopes: ['eyes:process'], declared: [] };
    const provisioned = await admin('keys', { ...registration, keyId: signing.keyId,
      publicKeyPem: pem(signing.pair), permissions: ['service:verify', ...options.scopes] });
    assert.equal(provisioned.status, 201);
    const enrolled = await enroll('windows', undefined, options);
    const identity = { deviceId: enrolled.deviceId, sessionRef: crypto.randomBytes(12).toString('hex') };
    const image = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAAAAAA6fptVAAAACklEQVQIHWNgAAAAAgABz8g15QAAAABJRU5ErkJggg==', 'base64');
    const requestId = crypto.randomUUID();
    const digest = crypto.createHash('sha256').update(image).digest('hex');
    const send = (changes = {}) => request('media/eyes/process', {
      accountId, ...enrolled, requestId, mimeType: 'image/png', consent: true,
      contentSha256: digest, base64: image.toString('base64'), ...changes,
    }, 'eyes:process', identity, false, url, signing)();
    assert.equal((await send()).status, 403);
    assert.equal(eyesJobs, 0);
    assert.equal((await admin('grant', { ...grant, ...identity, workstationId: crypto.randomUUID(),
      keyId: signing.keyId, scopes: options.scopes })).status, 201);
    assert.equal((await send({ consent: false })).status, 400);
    assert.equal((await send({ contentSha256: '0'.repeat(64) })).status, 400);
    assert.equal((await send({ base64: 'A'.repeat(1_398_108) })).status, 413);
    assert.equal(eyesJobs, 0);

    const evidenceBefore = loadState().evidence.length;
    failAudit = 'Local image processing admitted.';
    try {
      assert.equal((await send()).status, 503);
      assert.equal(eyesJobs, 0);
    } finally { failAudit = undefined; }

    const ok = await send();
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get('cache-control'), 'no-store');
    const result = await ok.json();
    assert.equal(result.requestId, requestId);
    assert.equal(result.contentSha256, digest);
    assert.equal(result.width, 1);
    assert.equal(loadState().evidence.length, evidenceBefore);
    assert.ok(!JSON.stringify(result).includes(enrolled.deviceToken));

    failAudit = 'Local image quality measured.';
    try {
      const failure = await send();
      assert.equal(failure.status, 503);
      assert.deepEqual(await failure.json(), { error: 'Image processing unavailable.' });
    } finally { failAudit = undefined; }

    duringEyes = async () => { devices.get(enrolled.deviceId)!.revoked_at = new Date(); };
    try { assert.equal((await send()).status, 401); }
    finally {
      duringEyes = undefined;
      devices.get(enrolled.deviceId)!.revoked_at = null;
    }

    let resume!: () => void;
    const wait = new Promise<void>(resolve => { resume = resolve; });
    let started!: () => void;
    const entering = new Promise<void>(resolve => { started = resolve; });
    duringEyes = async () => { started(); await wait; };
    const pending = send();
    try {
      await Promise.race([entering, pending.then(() => { throw new Error("Worker did not start."); })]);
      assert.equal((await send()).status, 429);
      updateState(state => {
        const heart = state.serviceIntegrations[0].heart!;
        heart.grants = heart.grants.filter(g => g.sessionRef !== identity.sessionRef);
      });
    } finally { resume(); duringEyes = undefined; }
    assert.equal((await pending).status, 403);
  });

  await t.test('signed local media requires a separate grant, consent and live credential', async () => {
    revoked = false;
    const signing = { keyId: 'media-only', pair: crypto.generateKeyPairSync('ed25519') };
    const media = { keyId: signing.keyId, scopes: ['ears:inspect', 'eyes:inspect', 'mouth:playback'],
      declared: ['microphone', 'camera', 'speaker'] };
    assert.equal((await admin('keys', { ...registration, keyId: signing.keyId,
      publicKeyPem: pem(signing.pair), permissions: ['service:verify', ...media.scopes] })).status, 201);
    const enrolled = await enroll('iphone', undefined, media);
    const identity = { deviceId: enrolled.deviceId, sessionRef: crypto.randomBytes(12).toString('hex') };
    const sendMedia = (scope: string, bytes: Buffer, changes = {}) => {
      const contentSha256 = crypto.createHash('sha256').update(bytes).digest('hex');
      const data = { accountId, ...enrolled, requestId: crypto.randomUUID(), consent: true, contentSha256,
        ...(scope === 'mouth:playback' ? {} : { base64: bytes.toString('base64') }), ...changes };
      return request('media/' + scope.replace(':', '/'), data, scope, identity, false, url, signing);
    };
    const reply = Buffer.from('local playback');
    const playback = () => sendMedia('mouth:playback', reply)();
    assert.equal((await playback()).status, 403);
    assert.equal((await admin('grant', { ...grant, ...identity, workstationId: crypto.randomUUID(),
      keyId: signing.keyId, scopes: media.scopes })).status, 201);
    const wav = Buffer.from('524946462600000057415645666d74201000000001000100803e0000007d00000200100064617461020000000080', 'hex');
    const audio = sendMedia('ears:inspect', wav);
    assert.equal((await (await audio()).json()).peak, 32768);
    assert.equal((await audio()).status, 401);
    assert.equal((await sendMedia('ears:inspect', wav, { consent: false })()).status, 400);
    assert.equal((await sendMedia('ears:inspect', wav, { contentSha256: '0'.repeat(64) })()).status, 400);
    const png = Buffer.from('89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489', 'hex');
    const requestId = crypto.randomUUID();
    const image = await (await sendMedia('eyes:inspect', png, { requestId })()).json();
    assert.equal(image.requestId, requestId);
    assert.equal(image.width, 1);
    assert.equal((await (await playback()).json()).localPlaybackAuthorized, true);
    devices.get(enrolled.deviceId)!.revoked_at = new Date();
    assert.equal((await playback()).status, 401);
    assert.ok(readAuditLogs().some(e => e.action === 'mouth:playback' && e.outcome === 'denied'));
    assert.ok(!JSON.stringify(readAuditLogs()).includes(enrolled.deviceToken));
  });

  const rotated = crypto.generateKeyPairSync('ed25519');
  const rotation = { ...registration, keyId: 'replacement', permissions: ['service:verify'], publicKeyPem: pem(rotated) };
  assert.equal((await admin('keys', rotation)).status, 201);
  const signed = signedRequest({ keyId: rotation.keyId, privateKey: rotated.privateKey });
  assert.equal((await fetch(url + base + 'auth/verify', { headers: signed.headers })).status, 200);
  const route = base + 'owner/session/revocations';
  const rawBody = Buffer.from(JSON.stringify(record));
  const limited = signedRequest({ keyId: rotation.keyId, privateKey: rotated.privateKey, method: 'POST', originalUrl: route, rawBody });
  assert.equal((await fetch(url + route, { method: 'POST', headers: { ...limited.headers, 'Content-Type': 'application/json' }, body: rawBody })).status, 403);
  assert.ok(revokeWhiteHackerKey(keyId, actor));
  assert.equal((await deliver()).status, 401);
});
