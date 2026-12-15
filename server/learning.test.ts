import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import type { PoolClient } from 'pg';
import {
  deleteLearningRecord,
  enrollDevice,
  LearningRequestError,
  loadApprovedKnowledge,
  nextLearningVersion,
  revokeDevice,
  reviewLearningRecord,
  rotateDeviceToken,
  saveBrainInteraction,
} from './learning.ts';
import type { AccountTransactionRunner } from './learning.ts';

function fakeClient(previousRows: Array<Record<string, unknown>>, childRows: Array<Record<string, unknown>>) {
  const statements: string[] = [];
  const client = {
    async query(sql: string) {
      statements.push(sql);
      return { rows: sql.includes('FOR UPDATE') ? previousRows : childRows, rowCount: sql.includes('FOR UPDATE') ? previousRows.length : childRows.length };
    },
  } as unknown as PoolClient;
  return { client, statements };
}

test('learning revisions lock the approved predecessor and allocate only one child version', async () => {
  const { client, statements } = fakeClient([{ version: 4, status: 'approved' }], []);
  assert.equal(await nextLearningVersion(client, 'fx1_test', 'record-1'), 5);
  assert.match(statements[0], /FOR UPDATE/);
  assert.match(statements[1], /supersedes_id/);
});

test('learning revisions reject a second proposed or saved child deterministically', async () => {
  const { client } = fakeClient([{ version: 4, status: 'approved' }], [{ '?column?': 1 }]);
  await assert.rejects(
    nextLearningVersion(client, 'fx1_test', 'record-1'),
    (error: unknown) => error instanceof LearningRequestError && error.status === 409,
  );
});

test('learning revisions reject missing or unapproved predecessors', async () => {
  const missing = fakeClient([], []);
  await assert.rejects(nextLearningVersion(missing.client, 'fx1_test', 'missing'),
    (error: unknown) => error instanceof LearningRequestError && error.status === 409);
  const proposed = fakeClient([{ version: 1, status: 'proposed' }], []);
  await assert.rejects(nextLearningVersion(proposed.client, 'fx1_test', 'record-1'),
    (error: unknown) => error instanceof LearningRequestError && error.status === 409);
});

test('approved knowledge retrieval omits a predecessor only after its successor is approved', async () => {
  const statements: string[] = [];
  const runner = (async (_accountId, operation) => operation({
    query: async (sql: string) => {
      statements.push(sql);
      return sql.includes('UPDATE fx1_devices')
        ? { rowCount: 1, rows: [{ profile: 'windows_workstation' }] }
        : { rowCount: 0, rows: [] };
    },
  } as unknown as PoolClient)) as AccountTransactionRunner;
  await loadApprovedKnowledge({
    accountId: 'fx1_test',
    deviceId: '123e4567-e89b-42d3-a456-426614174000',
    deviceToken: 'A'.repeat(43),
  }, runner);
  const retrieval = statements.find((sql) => sql.includes('SELECT record_id, title, content')) ?? '';
  assert.match(retrieval, /account_id = \$1 AND status = 'approved'/);
  assert.match(retrieval, /NOT EXISTS[\s\S]*successor\.supersedes_id = fx1_learning_records\.record_id[\s\S]*successor\.status = 'approved'/);
});

test('learning deletion erases content, scopes by account, and records a content-free audit event', async () => {
  const statements: Array<{ sql: string; params: unknown[] }> = [];
  const runner = (async (_accountId, operation) => operation({
    query: async (sql: string, params: unknown[] = []) => {
      statements.push({ sql, params });
      if (sql.includes('UPDATE fx1_devices')) return { rowCount: 1, rows: [{ profile: 'windows_workstation' }] };
      if (sql.includes('UPDATE fx1_learning_records')) return { rowCount: 1, rows: [{ source_sha256: 'a'.repeat(64) }] };
      return { rowCount: 1, rows: [] };
    },
  } as unknown as PoolClient)) as AccountTransactionRunner;
  const credential = {
    accountId: `fx1_${'b'.repeat(64)}`,
    deviceId: '123e4567-e89b-42d3-a456-426614174000',
    deviceToken: 'A'.repeat(43),
  };
  await deleteLearningRecord(credential, '123e4567-e89b-42d3-a456-426614174001', runner);
  const deletion = statements.find(({ sql }) => sql.includes('UPDATE fx1_learning_records'))!;
  assert.match(deletion.sql, /WHERE account_id = \$1 AND record_id = \$2 AND deleted_at IS NULL/);
  assert.match(deletion.sql, /content = '\[deleted\]'/);
  const audit = statements.find(({ sql }) => sql.includes('INSERT INTO fx1_learning_events'))!;
  const detail = JSON.parse(String(audit.params[5])) as Record<string, unknown>;
  assert.equal(detail.recordId, '123e4567-e89b-42d3-a456-426614174001');
  assert.equal(detail.sourceSha256, 'a'.repeat(64));
  assert.equal('content' in detail, false);
});

test('administrator enrollment issues an account-bound token, stores only its hash, and audits the profile', async () => {
  const statements: Array<{ sql: string; params: unknown[] }> = [];
  const accountId = `fx1_${'a'.repeat(64)}`;
  const runner = (async (scope, operation) => {
    assert.equal(scope, accountId);
    return operation({
      query: async (sql: string, params: unknown[] = []) => {
        statements.push({ sql, params });
        if (sql.includes('INSERT INTO fx1_devices')) return {
          rowCount: 1,
          rows: [{
            device_id: params[1], label: params[2], profile: params[4], expires_at: params[5],
            created_at: new Date().toISOString(), last_seen_at: null, revoked_at: null,
          }],
        };
        return { rowCount: 1, rows: [] };
      },
    } as unknown as PoolClient);
  }) as AccountTransactionRunner;
  const enrollment = await enrollDevice({
    accountId,
    label: 'Synthetic Windows workstation',
    profile: 'windows_workstation',
    authorizedByOperatorId: 'synthetic-admin-id',
  }, runner);
  const insert = statements.find(({ sql }) => sql.includes('INSERT INTO fx1_devices'))!;
  assert.match(insert.sql, /account_id, device_id, label, credential_hash, profile, expires_at/);
  assert.equal(insert.params[0], accountId);
  assert.equal(insert.params[4], 'windows_workstation');
  assert.equal(insert.params[3], crypto.createHash('sha256').update(enrollment.deviceToken).digest('hex'));
  assert.notEqual(insert.params[3], enrollment.deviceToken);
  assert.equal(enrollment.device.profile, 'windows_workstation');
  assert.equal(enrollment.device.permissions.some((permission) => permission.startsWith('admin:')), false);
  const event = statements.find(({ sql }) => sql.includes('INSERT INTO fx1_learning_events'))!;
  assert.match(event.sql, /account_id/);
  const eventDetail = JSON.parse(String(event.params[5])) as Record<string, unknown>;
  assert.equal(event.params[4], 'device.enrolled');
  assert.equal(eventDetail.authorizedByOperatorId, 'synthetic-admin-id');
  assert.equal('deviceToken' in eventDetail, false);
});

test('invalid account identity cannot be used to enroll a device', async () => {
  let transactionCalled = false;
  const runner = (async () => { transactionCalled = true; throw new Error('must not open a transaction'); }) as unknown as AccountTransactionRunner;
  await assert.rejects(enrollDevice({
    accountId: 'fx1_unverified',
    label: 'Synthetic device',
    profile: 'iphone_mobile',
    authorizedByOperatorId: 'synthetic-admin-id',
  }, runner), (error: unknown) => error instanceof LearningRequestError && error.status === 400);
  assert.equal(transactionCalled, false);
});

test('device rotation replaces the token hash and renewal expiry without returning old credentials', async () => {
  const statements: Array<{ sql: string; params: unknown[] }> = [];
  const runner = (async (_accountId, operation) => operation({
    query: async (sql: string, params: unknown[] = []) => {
      statements.push({ sql, params });
      if (sql.includes('UPDATE fx1_devices')) return {
        rowCount: 1,
        rows: [{
          device_id: params[1], label: 'Synthetic iPhone', profile: 'iphone_mobile', expires_at: params[3],
          created_at: new Date().toISOString(), last_seen_at: null, revoked_at: null,
        }],
      };
      return { rowCount: 1, rows: [] };
    },
  } as unknown as PoolClient)) as AccountTransactionRunner;
  const rotated = await rotateDeviceToken({
    accountId: `fx1_${'b'.repeat(64)}`,
    deviceId: '123e4567-e89b-42d3-a456-426614174000',
    authorizedByOperatorId: 'synthetic-admin-id',
  }, runner);
  const update = statements.find(({ sql }) => sql.includes('UPDATE fx1_devices'))!;
  assert.match(update.sql, /credential_hash = \$3, expires_at = \$4/);
  assert.match(update.sql, /account_id = \$1 AND device_id = \$2 AND revoked_at IS NULL/);
  assert.equal(update.params[2], crypto.createHash('sha256').update(rotated.deviceToken).digest('hex'));
  assert.equal(rotated.device.profile, 'iphone_mobile');
  assert.ok(Date.parse(rotated.device.expiresAt) > Date.now());
  const event = statements.find(({ sql }) => sql.includes('INSERT INTO fx1_learning_events'))!;
  assert.equal(event.params[4], 'device.token_rotated');
  assert.equal(JSON.stringify(event.params).includes(rotated.deviceToken), false);
});

test('revocation is account-scoped and creates an administrator-attributed audit event', async () => {
  const statements: Array<{ sql: string; params: unknown[] }> = [];
  const runner = (async (_accountId, operation) => operation({
    query: async (sql: string, params: unknown[] = []) => {
      statements.push({ sql, params });
      return { rowCount: 1, rows: [{ device_id: params[1] }] };
    },
  } as unknown as PoolClient)) as AccountTransactionRunner;
  await revokeDevice({
    accountId: `fx1_${'c'.repeat(64)}`,
    deviceId: '123e4567-e89b-42d3-a456-426614174000',
    authorizedByOperatorId: 'synthetic-admin-id',
  }, runner);
  const revoke = statements.find(({ sql }) => sql.includes('UPDATE fx1_devices'))!;
  assert.match(revoke.sql, /WHERE account_id = \$1 AND device_id = \$2 AND revoked_at IS NULL/);
  const event = statements.find(({ sql }) => sql.includes('INSERT INTO fx1_learning_events'))!;
  assert.equal(event.params[4], 'device.revoked');
  assert.equal(JSON.parse(String(event.params[5])).authorizedByOperatorId, 'synthetic-admin-id');
});

test('expired or revoked credentials fail closed and low-privilege devices cannot approve knowledge', async () => {
  const baseCredential = {
    accountId: `fx1_${'d'.repeat(64)}`,
    deviceId: '123e4567-e89b-42d3-a456-426614174000',
    deviceToken: 'A'.repeat(43),
  };
  let authSql = '';
  const runner = (async (_accountId, operation) => operation({
    query: async (sql: string) => {
      authSql = sql;
      return { rowCount: 1, rows: [{ profile: 'kali_development' }] };
    },
  } as unknown as PoolClient)) as AccountTransactionRunner;
  await assert.rejects(reviewLearningRecord(baseCredential, '123e4567-e89b-42d3-a456-426614174001', 'approve', runner),
    (error: unknown) => error instanceof LearningRequestError && error.status === 403);
  assert.match(authSql, /expires_at > now\(\)/);
  assert.match(authSql, /account_id = \$1 AND device_id = \$2/);

  const revokedRunner = (async (_accountId, operation) => operation({
    query: async () => ({ rowCount: 0, rows: [] }),
  } as unknown as PoolClient)) as AccountTransactionRunner;
  await assert.rejects(loadApprovedKnowledge(baseCredential, revokedRunner),
    (error: unknown) => error instanceof LearningRequestError && error.status === 401);
  await assert.rejects(loadApprovedKnowledge({ ...baseCredential, deviceId: '' }, runner),
    (error: unknown) => error instanceof LearningRequestError && error.status === 401);
});

test('a device credential from account A cannot read account B memory or save account B Brain history', async () => {
  const accountA = `fx1_${'a'.repeat(64)}`;
  const accountB = `fx1_${'b'.repeat(64)}`;
  const token = 'A'.repeat(43);
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const attemptedScopes: string[] = [];
  const sqlAndParams: Array<{ sql: string; params: unknown[] }> = [];
  const runner = (async (scope, operation) => {
    attemptedScopes.push(scope);
    return operation({
      query: async (sql: string, params: unknown[] = []) => {
        sqlAndParams.push({ sql, params });
        if (sql.includes('UPDATE fx1_devices')) {
          const belongsToAccountA = params[0] === accountA && params[2] === tokenHash;
          return belongsToAccountA
            ? { rowCount: 1, rows: [{ profile: 'windows_workstation' }] }
            : { rowCount: 0, rows: [] };
        }
        return { rowCount: 0, rows: [] };
      },
    } as unknown as PoolClient);
  }) as AccountTransactionRunner;
  const credential = {
    accountId: accountB,
    deviceId: '123e4567-e89b-42d3-a456-426614174000',
    deviceToken: token,
  };

  await assert.rejects(loadApprovedKnowledge(credential, runner),
    (error: unknown) => error instanceof LearningRequestError && error.status === 401);
  await assert.rejects(saveBrainInteraction(credential, {
    prompt: 'synthetic private prompt', answer: 'synthetic private answer', provider: 'mock', model: 'mock-v1',
  }, runner), (error: unknown) => error instanceof LearningRequestError && error.status === 401);
  assert.deepEqual(attemptedScopes, [accountB, accountB]);
  assert.ok(sqlAndParams.every(({ sql, params }) => sql.includes('account_id = $1') && params[0] === accountB));
  assert.equal(sqlAndParams.some(({ sql }) => sql.includes('SELECT record_id, title, content')), false);
  assert.equal(sqlAndParams.some(({ sql }) => sql.includes('INSERT INTO fx1_brain_interactions')), false);
});
