import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import type { BrainMessage, QueuedTask } from '../src/types/fx1.ts';
import { productionFixture } from './testSupport/production.ts';
import { signedRequest } from './testSupport/signedRequest.ts';

const directory = await mkdtemp(path.join(os.tmpdir(), 'fx1-followup-'));
const original = process.env.FX1_DATA_DIR;
process.env.FX1_DATA_DIR = directory;
after(async () => {
  if (original === undefined) delete process.env.FX1_DATA_DIR;
  else process.env.FX1_DATA_DIR = original;
  await rm(directory, { recursive: true, force: true });
});
const { visibleBrainHistory } = await import('./brainHistory.ts');
const { hashPassword } = await import('./security.ts');

test('history requires exact operator and account ownership and all evidence still visible', () => {
  const mk = (id: string, ownerOperatorId?: string, ownerAccountId?: string, contextEvidenceIds: string[] = []): BrainMessage =>
    ({ id, ownerOperatorId, ownerAccountId, contextEvidenceIds, role: 'user', content: id, createdAt: '2026-01-01' });
  const records = [mk('own', 'alice', 'A'), mk('another-operator', 'bob', 'A'), mk('another-account', 'alice', 'B'),
    mk('legacy'), mk('lost-evidence', 'alice', 'A', ['restricted']), mk('own-evidence', 'alice', 'A', ['allowed'])];
  assert.deepEqual(visibleBrainHistory(records, 'alice', 'A', new Set(['allowed'])).map((message) => message.id),
    ['own', 'own-evidence']);
  assert.deepEqual(visibleBrainHistory(records, 'bob', 'A', new Set()).map((message) => message.id),
    ['another-operator']);
  assert.deepEqual(visibleBrainHistory(records, 'alice', 'B', new Set()).map((message) => message.id),
    ['another-account']);
  assert.deepEqual(visibleBrainHistory(records, 'alice', undefined, new Set()), []);
});

test('claim rejects revoked sessions, stale scope, unproven accounts and previously attempted work', async () => {
  const oldAccount = process.env.FX1_WORKSTATION_ACCOUNT_ID;
  delete process.env.FX1_WORKSTATION_ACCOUNT_ID;
  try {
    const store = await import('./store.ts');
    const { authorizeLocalQueuedAssessment } = await import('./queuedAuthorization.ts');
    store.updateState((state) => {
      state.scopes.push({ id: 'scope', name: 'synthetic', target: 'scope.example', approved: true,
        authorizationRef: 'review fixture', ownerContact: 'synthetic', allowedModules: ['nmap_import'],
        permittedPorts: [], rateLimitPerMinute: 8, createdAt: '2026-01-01', createdBy: 'alice', validUntil: '2099-01-01' });
      state.operators.push({ id: 'alice-id', username: 'alice', role: 'analyst', passwordHash: 'unused', createdAt: '2026-01-01' });
      state.sessions.push({ id: 'active-id', operatorId: 'alice-id', tokenHash: 'unused', expiresAt: '2099-01-01' });
    });
    const task: QueuedTask = { id: 'task', idempotencyKey: 'fixture', kind: 'assessment', title: 'synthetic',
      payload: { scopeId: 'scope', target: 'scope.example', moduleId: 'nmap_import' }, status: 'queued',
      attempts: 0, maxAttempts: 2, createdAt: '2026-01-01', updatedAt: '2026-01-01',
      authorization: { operatorId: 'alice-id', sessionId: 'active-id' } };
    assert.equal(authorizeLocalQueuedAssessment(task, true), true);
    assert.equal(authorizeLocalQueuedAssessment({ ...task, attempts: 1 }, true), false);
    assert.equal(authorizeLocalQueuedAssessment({ ...task, authorization: undefined }, true), false);
    store.updateState((state) => { state.scopes[0].approved = false; });
    assert.equal(authorizeLocalQueuedAssessment(task, false), false);
    store.updateState((state) => { state.scopes[0].approved = true; state.scopes[0].validUntil = '2000-01-01'; });
    assert.equal(authorizeLocalQueuedAssessment(task, true), false);
    store.updateState((state) => { state.scopes[0].validUntil = '2099-01-01'; state.scopes[0].accountId = 'fx1_' + 'a'.repeat(64); });
    assert.equal(authorizeLocalQueuedAssessment(task, true), false);
    store.updateState((state) => { delete state.scopes[0].accountId; state.operators[0].role = 'viewer'; });
    assert.equal(authorizeLocalQueuedAssessment(task, false), false);
    store.updateState((state) => { state.operators[0].role = 'analyst'; state.sessions = []; });
    assert.equal(authorizeLocalQueuedAssessment(task, true), false);
  } finally {
    if (oldAccount === undefined) delete process.env.FX1_WORKSTATION_ACCOUNT_ID;
    else process.env.FX1_WORKSTATION_ACCOUNT_ID = oldAccount;
  }
});

test('development operator surface denies concurrent signed enrollments and isolates operator histories across restart', {
  timeout: 60_000, skip: process.platform === 'win32' && 'requires graceful service-manager shutdown on Windows',
}, async (t) => {
  const fixture = await productionFixture(t, 'development');
  await writeFile(path.join(fixture.dir, 'state.json'), JSON.stringify({
    version: 1, settings: { airGapForced: true },
    operators: ['alice', 'bob'].map((username) => ({ id: username + '-id', username, role: 'analyst',
      createdAt: '2026-01-01', passwordHash: hashPassword(fixture.password) })),
  }));
  const proxy = { 'x-forwarded-proto': 'https' };
  const json = { ...proxy, 'content-type': 'application/json' };
  const login = async (username: string) => {
    const response = await fetch(fixture.url + '/api/auth/login', { method: 'POST', headers: json,
      body: JSON.stringify({ username, password: fixture.password }) });
    assert.equal(response.status, 200);
    return { ...json, authorization: 'Bearer ' + (await response.json()).token };
  };
  const first = fixture.start(undefined, true);
  await first.ready();
  const [alice, bob, admin] = await Promise.all([login('alice'), login('bob'), login('admin')]);
  for (const [method, path] of [['POST', 'register'], ['POST', 'fixture/rotate'], ['GET', 'script']]) {
    const result = await fetch(fixture.url + '/api/workers/' + path, { method, headers: admin });
    assert.equal(result.status, 403);
    assert.deepEqual(await result.json(), { error: 'Worker enrollment is closed.' });
  }
  const disabled = await fetch(fixture.url + '/api/brain/query', { method: 'POST', headers: alice,
    body: JSON.stringify({ prompt: 'private', preferredProvider: 'altare' }) });
  assert.equal(disabled.status, 503);
  assert.deepEqual(await disabled.json(), { error: 'Altare is unavailable.' });
  const query = (headers: HeadersInit, prompt: string, contextEvidenceIds: string[] = []) =>
    fetch(fixture.url + '/api/brain/query', {
      method: 'POST', headers, body: JSON.stringify({ prompt, preferredProvider: 'deterministic', contextEvidenceIds,
        ownerOperatorId: 'injected' }),
    });
  const [a, b, denied] = await Promise.all([query(alice, 'alice private prompt'), query(bob, 'bob private prompt'),
    query(alice, 'denied prompt', ['unavailable-evidence'])]);
  assert.equal(a.status, 200);
  assert.equal(b.status, 200);
  assert.equal(denied.status, 403);
  await Promise.all([a, b, denied].map((response) => response.arrayBuffer()));

  const keys = generateKeyPairSync('ed25519');
  const provision = await fetch(fixture.url + '/api/settings/service-integrations/white-hacker/keys', {
    method: 'POST', headers: admin, body: JSON.stringify({ keyId: 'key-current',
      publicKeyPem: keys.publicKey.export({ type: 'spki', format: 'pem' }),
      expiresAt: new Date(Date.now() + 600_000).toISOString() }),
  });
  assert.equal(provision.status, 201);
  await provision.arrayBuffer();
  const originalUrl = '/api/integrations/white-hacker/v1/learning/devices/register';
  const attempt = (label: string) => {
    const rawBody = Buffer.from(JSON.stringify({ accountId: 'fx1_' + label.repeat(64) }));
    const { headers } = signedRequest({ privateKey: keys.privateKey, originalUrl, method: 'POST', rawBody });
    return fetch(fixture.url + originalUrl, { method: 'POST', headers: { ...json, ...headers }, body: rawBody });
  };
  for (const response of await Promise.all([attempt('a'), attempt('b')])) {
    assert.equal(response.status, 403);
    assert.match((await response.json()).error, /independent account approval/);
  }
  first.child.kill('SIGTERM');
  assert.equal((await first.exited).code, 0);

  const restarted = fixture.start(undefined, true);
  await restarted.ready();
  for (const [headers, own, other] of [[alice, 'alice', 'bob'], [bob, 'bob', 'alice']] as const) {
    const history = await fetch(fixture.url + '/api/brain/messages', { headers });
    assert.equal(history.status, 200);
    assert.equal(history.headers.get('cache-control'), 'no-store');
    const { messages } = await history.json();
    assert.equal(messages.length, 2);
    assert.equal(messages[0].content, own + ' private prompt');
    assert.ok(!JSON.stringify(messages).includes(other + ' private prompt'));
  }
  const deniedAfterRestart = await attempt('a');
  assert.equal(deniedAfterRestart.status, 403);
  await deniedAfterRestart.arrayBuffer();
  restarted.child.kill('SIGTERM');
  assert.equal((await restarted.exited).code, 0);
});
