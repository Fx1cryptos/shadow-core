import assert from 'node:assert/strict';
import test from 'node:test';
import type { PoolClient } from 'pg';
import type { AccountTransactionRunner } from './learning.ts';
import { saveBrainInteraction, createLearningRecord, deleteLearningRecord, loadApprovedKnowledge, LearningRequestError, nextLearningVersion } from './learning.ts';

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

test('approved instruction purpose survives correction revisions', async () => {
  const statements: Array<{ sql: string; params: unknown[] }> = [];
  const predecessorId = '123e4567-e89b-42d3-a456-426614174000';
  const recordId = '123e4567-e89b-42d3-a456-426614174001';
  const credential = {
    accountId: 'fx1_' + 'c'.repeat(64),
    deviceId: predecessorId,
    deviceToken: 'A'.repeat(43),
  };
  const runner = (async (_accountId, operation) => operation({
    query: async (sql: string, params: unknown[] = []) => {
      statements.push({ sql, params });
      if (sql.includes('UPDATE fx1_devices')) return { rowCount: 1, rows: [{ device_id: predecessorId }] };
      if (sql.includes('FOR UPDATE')) return { rowCount: 1, rows: [{ version: 1, status: 'approved' }] };
      if (sql.includes('WITH RECURSIVE descendants')) return { rowCount: 0, rows: [] };
      if (sql.includes('WITH RECURSIVE ancestors')) return { rowCount: 1, rows: [{ persistent_instruction: true }] };
      if (sql.includes('INSERT INTO fx1_learning_records')) return {
        rowCount: 1,
        rows: [{
          record_id: recordId, kind: params[2], status: 'proposed', title: params[3], content: params[4],
          source_type: params[5], source_name: params[6], source_sha256: params[7], confidence: params[8],
          version: params[9], supersedes_id: params[10], created_by_device_id: params[11],
          created_at: '2026-12-26T00:00:00.000Z', updated_at: '2026-12-26T00:00:00.000Z',
        }],
      };
      return { rowCount: 1, rows: [] };
    },
  } as unknown as PoolClient)) as AccountTransactionRunner;

  const revised = await createLearningRecord(credential, {
    kind: 'correction',
    title: 'Revised owner instruction',
    content: 'Keep the approved instruction purpose after correction.',
    sourceName: 'owner revision',
    confidence: 1,
    supersedesId: predecessorId,
  }, runner);
  const insert = statements.find(({ sql }) => sql.includes('INSERT INTO fx1_learning_records'))!;
  assert.equal(insert.params[2], 'instruction');
  assert.equal(insert.params[5], 'owner_instruction');
  const ancestry = statements.find(({ sql }) => sql.includes('WITH RECURSIVE ancestors'))!;
  assert.match(ancestry.sql, /JOIN ancestors child ON child\.supersedes_id = parent\.record_id/);
  assert.match(ancestry.sql, /kind = 'instruction'/);
  assert.equal(revised.kind, 'instruction');
  assert.equal(revised.status, 'proposed');
});

test('learning revisions lock the approved predecessor and allocate only one child version', async () => {
  const { client, statements } = fakeClient([{ version: 4, status: 'approved' }], []);
  assert.equal(await nextLearningVersion(client, 'fx1_test', 'record-1'), 5);
  assert.match(statements[0], /FOR UPDATE/);
  assert.match(statements[1], /supersedes_id/);
});

test('learning revisions allow a replacement after a deleted correction and inspect descendant lineage', async () => {
  const statements: string[] = [];
  const client = {
    async query(sql: string) {
      statements.push(sql);
      if (sql.includes('FOR UPDATE')) return { rows: [{ version: 4, status: 'approved' }], rowCount: 1 };
      return { rows: [], rowCount: 0 };
    },
  } as unknown as PoolClient;
  assert.equal(await nextLearningVersion(client, 'fx1_test', 'record-1'), 5);
  assert.match(statements[1], /WITH RECURSIVE descendants/);
  assert.match(statements[1], /to_jsonb\(child\)->>'deleted_at'/);
  assert.ok(statements[1].includes("deleted_at IS NULL AND status IN ('proposed', 'approved')"));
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

test('MIND rejects credential-like text and private paths before any transaction', async () => {
  for (const content of ['password: synthetic', 'file:///private/example', 'Bearer synthetic']) {
    await assert.rejects(createLearningRecord({ accountId: 'test', deviceId: 'test', deviceToken: 'test' },
      { kind: 'lesson', title: 'Test', content, confidence: 1, sourceName: 'fixture' }),
      (error: unknown) => error instanceof LearningRequestError && error.message === 'Sensitive learning material is not accepted.');
  }
});

test('revocation during persistence rejects the transaction before commit', async () => {
  let revoked = false;
  let committed = false;
  const credential = {
    accountId: 'fx1_' + 'a'.repeat(64), deviceId: '11111111-1111-4111-8111-111111111111',
    deviceToken: 'a'.repeat(43), recheck() { if (revoked) throw new LearningRequestError('Revoked.', 403); },
  };
  await assert.rejects(saveBrainInteraction(credential, {
    prompt: 'fixture', answer: 'fixture', provider: 'deterministic', model: 'fixture',
  }, async (_, operation) => {
    const result = await operation({ query: async (sql: string) => {
      if (sql.includes('INSERT INTO fx1_learning_events')) revoked = true;
      return { rowCount: 1 };
    } } as unknown as PoolClient);
    committed = true;
    return result;
  }), /Revoked/);
  assert.equal(committed, false);
});

test('approved knowledge retrieval omits a predecessor only after its successor is approved', async () => {
  const statements: string[] = [];
  const runner = (async (_accountId, operation) => operation({
    query: async (sql: string) => {
      statements.push(sql);
      return sql.includes('UPDATE fx1_devices')
        ? { rowCount: 1, rows: [{ device_id: '123e4567-e89b-42d3-a456-426614174000' }] }
        : { rowCount: 0, rows: [] };
    },
  } as unknown as PoolClient)) as AccountTransactionRunner;
  await loadApprovedKnowledge({
    accountId: 'fx1_test',
    deviceId: '123e4567-e89b-42d3-a456-426614174000',
    deviceToken: 'A'.repeat(43),
  }, runner);
  const retrieval = statements.find((sql) => sql.includes('WITH RECURSIVE approved_lineage') && sql.includes('reference_items')) ?? '';
  assert.match(retrieval, /account_id = \$1 AND status = 'approved'/);
  assert.match(retrieval, /JOIN approved_lineage parent ON child\.supersedes_id = parent\.record_id/);
  assert.match(retrieval, /status = 'approved' AND supersedes_id IS NULL/);
  assert.match(retrieval, /approved_lineage WHERE is_instruction[\s\S]*LIMIT 10/);
  assert.match(retrieval, /approved_lineage WHERE NOT is_instruction[\s\S]*LIMIT 20/);
  assert.equal((retrieval.match(/NOT EXISTS \(SELECT 1 FROM superseded WHERE superseded\.record_id = fx1_learning_records\.record_id\)/g) ?? []).length, 2);
  assert.match(retrieval, /deleted_at IS NULL/);
  assert.equal(statements.filter((sql) => sql.includes('reference_items')).length, 1);
  assert.match(retrieval, /ORDER BY retrieval_bucket, updated_at DESC, record_id/);
});

test('learning deletion erases content, scopes by account, and records a content-free audit event', async () => {
  const statements: Array<{ sql: string; params: unknown[] }> = [];
  const runner = (async (_accountId, operation) => operation({
    query: async (sql: string, params: unknown[] = []) => {
      statements.push({ sql, params });
      if (sql.includes('UPDATE fx1_devices')) return { rowCount: 1, rows: [{ device_id: '123e4567-e89b-42d3-a456-426614174000' }] };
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

test('revocation during the deletion audit prevents the transaction from committing', async () => {
  let revoked = false;
  let committed = false;
  const credential = {
    accountId: 'fx1_' + 'a'.repeat(64), deviceId: '11111111-1111-4111-8111-111111111111',
    deviceToken: 'a'.repeat(43),
    recheck() { if (revoked) throw new LearningRequestError('Revoked.', 403); },
  };
  await assert.rejects(deleteLearningRecord(credential, '22222222-2222-4222-8222-222222222222',
    async (_, operation) => {
      const result = await operation({ query: async (sql: string) => {
        if (sql.includes('INSERT INTO fx1_learning_events')) revoked = true;
        return { rowCount: 1, rows: [{ source_sha256: 'a'.repeat(64) }] };
      } } as unknown as PoolClient);
      committed = true;
      return result;
    }), /Revoked/);
  assert.equal(committed, false);
});

test('a failed learning event aborts the deletion transaction', async () => {
  const credential = {
    accountId: 'fx1_' + 'a'.repeat(64), deviceId: '11111111-1111-4111-8111-111111111111',
    deviceToken: 'a'.repeat(43),
  };
  await assert.rejects(deleteLearningRecord(credential, '22222222-2222-4222-8222-222222222222',
    async (accountId, operation) => {
      assert.equal(accountId, credential.accountId);
      return operation({ query: async (sql: string) => {
        if (sql.includes('INSERT INTO fx1_learning_events')) throw new Error('event unavailable');
        return { rowCount: 1, rows: [{ source_sha256: 'a'.repeat(64) }] };
      } } as unknown as PoolClient);
    }), /event unavailable/);
});
