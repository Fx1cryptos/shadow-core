import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import dns from 'node:dns/promises';
import { checkServerIdentity, type PeerCertificate } from 'node:tls';
import https from 'node:https';
import { EventEmitter, once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { signedRequest } from './testSupport/signedRequest.ts';

const directory = mkdtempSync(join(tmpdir(), 'phase8-boundary-'));
process.env.FX1_DATA_DIR = directory;
process.env.NODE_ENV = 'test';
after(() => rmSync(directory, { recursive: true, force: true }));
const { runHttpHeaderAudit, executeAssessmentAdapter } = await import('./scanners.ts');
const { registerAssessmentRoute } = await import('./assessmentRoute.ts');
const { createApplicationWork } = await import('./applicationWork.ts');
const { signSessionToken, revokeSessionToken } = await import('./security.ts');
const { loadState, updateState } = await import('./store.ts');

test('pin the first validated IP, retain TLS identity and never traverse Location', async t => {
  let address = '93.184.216.34';
  const lookup = t.mock.method(dns, 'lookup', async () => {
    const answer = address;
    address = '127.0.0.1';
    return [{ address: answer, family: 4 }];
  });
  const dial = t.mock.method(https, 'request', (options: https.RequestOptions, respond: Function) => {
    assert.equal(options.hostname, '93.184.216.34');
    assert.equal(options.agent, false);
    assert.equal(options.servername, 'audit.example');
    assert.equal(options.rejectUnauthorized, true);
    assert.deepEqual(options.headers, { Host: 'audit.example:8443', 'User-Agent': 'FX1-WhiteHacker-HeaderAudit/1.0' });
    return Object.assign(new EventEmitter(), { end() {
      respond({ statusCode: 302, headers: { location: 'http://127.0.0.1/' }, destroy() {} });
    } });
  });
  const result = await runHttpHeaderAudit('https://audit.example:8443/');
  assert.equal(result.rawOutput.status, 302);
  assert.equal(lookup.mock.callCount(), 1);
  await assert.rejects(runHttpHeaderAudit('audit.example'), /restricted/);
  assert.equal(dial.mock.callCount(), 1);
});

test('mixed, malformed, special-use and unavailable answers fail before dialing', async t => {
  const dial = t.mock.method(https, 'request', () => { throw Error('unexpected request'); });
  let answer = '';
  t.mock.method(dns, 'lookup', async () => {
    if (!answer) throw Error('DNS failure');
    return [{ address: '93.184.216.34', family: 4 }, { address: answer, family: answer.includes(':') ? 6 : 4 }];
  });
  for (answer of ['', '127.0.0.1', '0.0.0.0', '169.254.169.254', '192.168.0.1', '224.0.0.1',
    '198.18.1.1', '::ffff:7f00:1', 'fe90::1', 'ff02::1', '2001:db8::1', 'bad']) {
    await assert.rejects(runHttpHeaderAudit('audit.example'), /DNS failure|restricted/);
  }
  assert.equal(dial.mock.callCount(), 0);
});

test('IPv6 pin propagates TLS identity errors without retry', async t => {
  t.mock.method(dns, 'lookup', async () => [{ address: '2606:4700:4700::1111', family: 6 }]);
  const request = new EventEmitter();
  const dial = t.mock.method(https, 'request', (options: https.RequestOptions) => {
    assert.equal(options.family, 6);
    assert.equal(options.servername, 'audit.example');
    const mismatch = checkServerIdentity(options.servername, {
      subjectaltname: 'DNS:different.example',
    } as PeerCertificate);
    assert.ok(mismatch);
    return Object.assign(request, { end: () => request.emit('error', mismatch) });
  });
  await assert.rejects(runHttpHeaderAudit('audit.example'), { code: 'ERR_TLS_CERT_ALTNAME_INVALID' });
  assert.equal(dial.mock.callCount(), 1);
});

// Extra headroom covers Windows filesystem durability and child-process startup, not slower application semantics.
for (const stage of ['connectivity', 'dns', 'in-flight', 'persistence', 'allowed']) {
  test('online assessment route: ' + stage, { timeout: 15_000 }, async t => {
    const app = express();
    app.use(express.json());
    const user = { id: randomUUID(), username: stage, role: 'analyst' as const,
      createdAt: new Date().toISOString(), passwordHash: 'unused' };
    const scopeId = randomUUID();
    const target = 'audit.example';
    updateState(state => {
      state.operators.push(user);
      state.scopes.push({ id: scopeId, name: 'fixture', target, authorizationRef: 'fixture',
        ownerContact: 'fixture', approved: true, allowedModules: ['http_headers'], permittedPorts: [443],
        rateLimitPerMinute: 10, validUntil: '2099-01-01', createdAt: user.createdAt, createdBy: user.id });
    });
    const { token } = signSessionToken(user);
    const revoke = () => revokeSessionToken(token);
    const dial = t.mock.method(https, 'request', () => { throw Error('unexpected network'); });
    t.mock.method(dns, 'lookup', async () => {
      if (stage === 'dns') revoke();
      return [{ address: '93.184.216.34', family: 4 }];
    });
    let ran = false;
    let cancelled = false;
    registerAssessmentRoute(app, createApplicationWork().track, undefined, async () => {
      if (stage === 'connectivity') revoke();
      return true;
    }, async params => {
      ran = true;
      if (stage === 'dns') return executeAssessmentAdapter(params);
      if (stage === 'in-flight') {
        revoke();
        await once(params.signal!, 'abort');
        cancelled = true;
      }
      if (stage === 'persistence') updateState(s => { s.scopes.find(x => x.id === scopeId)!.approved = false; });
      return { id: scopeId, scopeId } as Awaited<ReturnType<typeof executeAssessmentAdapter>>;
    });
    const server = app.listen(0, '127.0.0.1');
    t.after(() => { server.close(); });
    await once(server, 'listening');
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const response = await fetch('http://127.0.0.1:' + addr.port + '/api/assessments/run', {
      method: 'POST', headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: JSON.stringify({ scopeId, target, moduleId: 'http_headers' }),
    });
    assert.equal(response.status, stage === 'allowed' ? 201 : 403);
    assert.equal(ran, stage !== 'connectivity');
    assert.equal(cancelled, stage === 'in-flight');
    assert.equal(dial.mock.callCount(), 0);
    assert.equal(loadState().assessments.some(x => x.scopeId === scopeId), stage === 'allowed');
  });
}

test('two same-account devices cannot see operator data across signed snapshot process restarts', async () => {
  const keys = generateKeyPairSync('ed25519');
  const { provisionWhiteHackerKey } = await import('./serviceAuth.ts');
  assert.ok(provisionWhiteHackerKey({
    keyId: 'key-current', publicKeyPem: keys.publicKey.export({ format: 'pem', type: 'spki' }).toString(),
    actor: { id: 'fixture', role: 'admin', username: 'fixture', createdAt: new Date().toISOString() },
    expiresAt: new Date(Date.now() + 3600000).toISOString(),
  }).ok);
  const originalUrl = '/api/integrations/white-hacker/v1/learning/read';
  const devices = ['alice', 'bob'].map(operator => ({
    operator, accountId: 'fx1_' + 'a'.repeat(64), deviceId: randomUUID(), deviceToken: 'T'.repeat(43),
  }));
  // Fresh process and persisted service key/replay state. Only device SQL is stubbed.
  for (let boot = 0; boot < 2; boot++) {
    const requests = devices.map(body => {
      const rawBody = Buffer.from(JSON.stringify(body));
      const { headers } = signedRequest({ originalUrl, method: 'POST', privateKey: keys.privateKey, rawBody });
      return { body, headers, originalUrl };
    });
    const result = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', `
      import { readFileSync } from 'node:fs';
      import assert from 'node:assert/strict';
      import { requireServiceAuth } from './server/serviceAuth.ts';
      import { loadLearningSnapshot } from './server/learning.ts';
      for (const req of JSON.parse(readFileSync(0, 'utf8'))) {
        req.method = 'POST';
        req.header = name => req.headers[name.toLowerCase()];
        req.rawBody = Buffer.from(JSON.stringify(req.body));
        let admitted = false;
        requireServiceAuth('learning:read')(req, {}, () => admitted = true);
        assert.ok(admitted);
        const snapshot = await loadLearningSnapshot(req.body, async (_, operation) => operation({
          query: async sql => {
            assert.match(sql, /^UPDATE fx1_devices/);
            return { rowCount: 1, rows: [{ label: req.body.operator }] };
          }
        }));
        assert.deepEqual(snapshot, { records: [], devices: [], events: [], feedback: [], interactions: [] });
      }
    `], { input: JSON.stringify(requests), timeout: 30_000 });
    assert.equal(result.status, 0);
  }
});
