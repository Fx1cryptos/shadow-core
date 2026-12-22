import assert from 'node:assert/strict';
import https from 'node:https';
import dns from 'node:dns/promises';
import { test } from 'node:test';
import type { PoolClient } from 'pg';
import type { AssessmentRecord, QueuedTask } from '../src/types/fx1.ts';
import { loadLearningSnapshot, saveBrainInteraction, type AccountTransactionRunner } from './learning.ts';
import { addQueuedTask, claimQueuedTask, finishAssessmentClaim, MAX_QUEUE_RECORDS, QueueCapacityError } from './queueClaims.ts';
import { runEmailSecurity, runHttpHeaderAudit } from './scanners.ts';
import { resolveStartupConfig, RestoreAuthorizationHoldError } from './startupConfig.ts';

test('account-wide snapshot withholds metadata and private interactions from both devices', async () => {
  const accountId = 'fx1_' + 'a'.repeat(64);
  const devices = ['12345678-1234-4234-8234-123456789abc', '12345678-1234-4234-8234-123456789abd'];
  const owners = new Map<string, { prompt: string; answer: string }>();
  const run: AccountTransactionRunner = async (account, operation) => {
    assert.equal(account, accountId);
    return operation({
      query: async (sql: string, values: string[] = []) => {
        if (sql.startsWith('UPDATE fx1_devices')) {
          assert.ok(devices.includes(values[1]));
          return { rowCount: 1, rows: [{ device_id: values[1] }] };
        }
        if (sql.includes('INSERT INTO fx1_brain_interactions')) {
          owners.set(values[2], { prompt: values[3], answer: values[4] });
        } else if (sql.includes('FROM fx1_brain_interactions')) {
          assert.fail('snapshot must not query private interactions');
        }
        if (sql.includes('FROM fx1_devices')) return { rows: devices.map((id) => ({
          device_id: id, label: 'synthetic', created_at: new Date(0),
        })) };
        return { rows: [{}].filter(() => sql.includes('count(*)')) };
      },
    } as unknown as PoolClient);
  };
  const credentials = devices.map((deviceId) => ({ accountId, deviceId, deviceToken: 'T'.repeat(43) }));
  for (const [i, credential] of credentials.entries()) {
    await saveBrainInteraction(credential, { prompt: `private-prompt-${i}`, answer: `private-answer-${i}`,
      provider: 'synthetic', model: 'synthetic' }, run);
  }
  assert.equal(owners.size, 2);
  for (const credential of credentials) {
    const snapshot = await loadLearningSnapshot(credential, run);
    assert.deepEqual(snapshot.interactions, []);
    assert.deepEqual(snapshot, { records: [], devices: [], events: [], feedback: [], interactions: [] });
    assert.doesNotMatch(JSON.stringify(snapshot), /private-(?:prompt|answer)/);
  }
});

test('restore hold refuses boot before normal startup even with blank or false-like values', () => {
  for (const value of ['', 'false', 'reconciled']) {
    assert.throws(() => resolveStartupConfig(['--start-mode=development'], { FX1_AUTH_RESTORE_HOLD: value }),
      RestoreAuthorizationHoldError);
  }
  assert.equal(resolveStartupConfig(['--start-mode=development'], {}).host, '127.0.0.1');
});

test('authorization revoked while DNS is pending blocks the HTTP stage', async (t) => {
  const dnsEntered = Promise.withResolvers<void>();
  const dnsDone = Promise.withResolvers<Array<{ address: string; family: number }>>();
  t.mock.method(dns, 'lookup', () => {
    dnsEntered.resolve();
    return dnsDone.promise;
  });
  const network = t.mock.method(https, 'request', () => { throw new Error('unexpected outbound request'); });
  let authorized = true;
  const controller = new AbortController();
  const check = () => {
    if (!authorized) {
      controller.abort();
      throw new Error('authority revoked');
    }
  };
  const result = assert.rejects(runHttpHeaderAudit('synthetic.example', controller.signal, check), /authority revoked/);
  await dnsEntered.promise;
  authorized = false;
  dnsDone.resolve([{ address: '93.184.216.34', family: 4 }]);
  await result;
  assert.equal(network.mock.callCount(), 0);
  assert.equal(controller.signal.aborted, true);
});

test('cancellation while DNS is pending prevents the following HTTP request', async (t) => {
  const entered = Promise.withResolvers<void>();
  const resolved = Promise.withResolvers<Array<{ address: string; family: number }>>();
  t.mock.method(dns, 'lookup', () => { entered.resolve(); return resolved.promise; });
  const network = t.mock.method(https, 'request', () => { throw new Error('unexpected outbound request'); });
  const controller = new AbortController();
  const result = assert.rejects(runHttpHeaderAudit('synthetic.example', controller.signal), { name: 'AbortError' });
  await entered.promise;
  controller.abort();
  resolved.resolve([{ address: '93.184.216.34', family: 4 }]);
  await result;
  assert.equal(network.mock.callCount(), 0);
});

test('revocation between assessment DNS stages prevents any later resolution', async () => {
  const stage = Promise.withResolvers<string[][]>();
  let resolutions = 0;
  let authorized = true;
  const resolver = { resolveTxt: (_name: string) => {
    resolutions++;
    return stage.promise;
  } };
  const result = assert.rejects(runEmailSecurity('synthetic.example', resolver, undefined, () => {
    if (!authorized) throw new Error('stage denied');
  }), /stage denied/);
  assert.equal(resolutions, 1);
  authorized = false;
  stage.resolve([]);
  await result;
  assert.equal(resolutions, 1);
});

const at = Date.parse('2026-01-01T00:00:00Z');
const task = (id: string): QueuedTask => ({ id, idempotencyKey: id, kind: 'assessment', title: 'synthetic',
  payload: {}, status: 'queued', attempts: 0, maxAttempts: 1,
  createdAt: new Date(at).toISOString(), updatedAt: new Date(at).toISOString() });

test('capacity never replaces a running claim, and only one claimant can complete', async () => {
  const draft = { tasks: Array.from({ length: MAX_QUEUE_RECORDS }, (_, n) => task(String(n))),
    assessments: [] as AssessmentRecord[] };
  const claim = { id: 'first', expiresAt: at + 10 };
  const contender = { id: 'second', expiresAt: at + 10 };
  const attempts = await Promise.all([claim, contender].map((c) => Promise.resolve().then(() => claimQueuedTask(draft.tasks, '0', c, at))));
  assert.deepEqual(attempts, [true, false]);
  assert.throws(() => addQueuedTask(draft, task('overflow')), QueueCapacityError);
  assert.equal(draft.tasks.length, MAX_QUEUE_RECORDS);
  assert.equal(draft.tasks[0].claim?.id, 'first');

  const record = { id: 'synthetic' } as AssessmentRecord;
  assert.equal(finishAssessmentClaim(draft, 'missing', claim, record, at), false);
  assert.equal(finishAssessmentClaim(draft, '0', contender, record, at), false);
  assert.equal(finishAssessmentClaim(draft, '0', claim, record, claim.expiresAt), false);
  assert.equal(draft.assessments.length, 0);
  const writes = await Promise.all([1, 2].map(() => Promise.resolve().then(() =>
    finishAssessmentClaim(draft, '0', claim, record, at + 1))));
  assert.deepEqual(writes, [true, false]);
  assert.equal(draft.assessments.length, 1);
});

test('a full terminal-only queue preserves its records and rejects concurrent admission', async () => {
  const tasks = Array.from({ length: MAX_QUEUE_RECORDS }, (_, n) => ({ ...task(String(n)), status: 'completed' as const }));
  const originalIds = tasks.map((item) => item.id);
  const draft = { tasks };
  const admitted = await Promise.all([1, 2].map((n) => Promise.resolve().then(() => {
    try { addQueuedTask(draft, task(`new-${n}`)); return true; }
    catch (error) { assert.ok(error instanceof QueueCapacityError); return false; }
  })));
  assert.deepEqual(admitted, [false, false]);
  assert.deepEqual(draft.tasks.map((item) => item.id), originalIds);
  assert.equal(draft.tasks.length, MAX_QUEUE_RECORDS);
});

test('deleting or cancelling a claim prevents a delayed result from being persisted', () => {
  const claim = { id: 'claim', expiresAt: at + 100 };
  const draft = { tasks: [task('claimed')], assessments: [] as AssessmentRecord[] };
  assert.equal(claimQueuedTask(draft.tasks, 'claimed', claim, at), true);
  const record = { id: 'late-result' } as AssessmentRecord;
  draft.tasks[0].status = 'cancelled';
  assert.equal(finishAssessmentClaim(draft, 'claimed', claim, record, at + 1), false);
  draft.tasks.length = 0;
  assert.equal(finishAssessmentClaim(draft, 'claimed', claim, record, at + 1), false);
  assert.deepEqual(draft.assessments, []);
});
