import assert from 'node:assert/strict';
import test from 'node:test';
import type { PoolClient } from 'pg';
import { LearningRequestError, nextLearningVersion } from './learning.ts';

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
