import assert from 'node:assert/strict';
import test from 'node:test';
import type { PoolClient } from 'pg';
import { withMigrationTransaction } from './migrationRunner.ts';

test('migration transaction acquires a bounded transaction advisory lock before work', async () => {
  const calls: string[] = [];
  const client = {
    async query(sql: string) {
      calls.push(sql);
      return { rows: [], rowCount: 0 };
    },
  } as unknown as PoolClient;
  let executed = false;
  await withMigrationTransaction(client, async () => {
    executed = true;
    calls.push('MIGRATION');
  });
  assert.equal(executed, true);
  assert.deepEqual(calls, [
    'BEGIN',
    "SET LOCAL lock_timeout = '10s'",
    'SELECT pg_advisory_xact_lock($1, $2)',
    'MIGRATION',
    'COMMIT',
  ]);
});

test('migration transaction rolls back errors and releases its transaction lock', async () => {
  const calls: string[] = [];
  const client = {
    async query(sql: string) {
      calls.push(sql);
      return { rows: [], rowCount: 0 };
    },
  } as unknown as PoolClient;
  await assert.rejects(
    withMigrationTransaction(client, async () => { throw new Error('synthetic migration failure'); }),
    /synthetic migration failure/,
  );
  assert.equal(calls.at(-1), 'ROLLBACK');
});

test('migration transaction reports rollback failure without hiding the original error', async () => {
  const original = new Error('synthetic migration failure');
  const rollback = new Error('synthetic rollback failure');
  const client = {
    async query(sql: string) {
      if (sql === 'ROLLBACK') throw rollback;
      return { rows: [], rowCount: 0 };
    },
  } as unknown as PoolClient;
  await assert.rejects(
    withMigrationTransaction(client, async () => { throw original; }),
    (error: unknown) => error instanceof AggregateError && error.errors.includes(original) && error.errors.includes(rollback),
  );
});
