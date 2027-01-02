import assert from 'node:assert/strict';
import test from 'node:test';
import {
  withDeadline,
  withMigrationJobLock,
  withMigrationTransaction,
  type MigrationClient,
} from './migrationRunner.ts';
import { MigrationSafetyError } from './migrationTarget.ts';

function fakeClient(options: { failQuery?: (text: string) => boolean } = {}): MigrationClient & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    async query(text: string) {
      calls.push(text);
      if (options.failQuery?.(text)) {
        throw new MigrationSafetyError('MIGRATION_LOCK_CONTENTION', 'Migration lock could not be acquired.');
      }
      return { rows: [] };
    },
  };
}

test('migration transaction serializes on an advisory lock and commits in order', async () => {
  const client = fakeClient();
  const result = await withMigrationTransaction(client, async () => 'done', {
    lockTimeoutMs: 2500,
    statementTimeoutMs: 15000,
  });
  assert.equal(result, 'done');
  assert.deepEqual(client.calls, [
    'BEGIN',
    "SET LOCAL lock_timeout = '2500ms'",
    "SET LOCAL statement_timeout = '15000ms'",
    'SELECT pg_advisory_xact_lock($1, $2)',
    'COMMIT',
  ]);
});

test('failed lock acquisition rolls back and preserves the sanitized error', async () => {
  const client = fakeClient({ failQuery: (text) => text.includes('pg_advisory_xact_lock') });
  await assert.rejects(
    withMigrationTransaction(client, async () => undefined),
    (error: unknown) => error instanceof MigrationSafetyError && error.code === 'MIGRATION_LOCK_CONTENTION',
  );
  assert.ok(client.calls.includes('ROLLBACK'));
  assert.ok(!client.calls.includes('COMMIT'));
});

test('failed rollback cannot be reported as a successful or cleanly failed migration', async () => {
  const client = fakeClient({ failQuery: (text) => text === 'ROLLBACK' });
  let operationFailed = false;
  await assert.rejects(
    withMigrationTransaction(client, async () => {
      operationFailed = true;
      throw new Error('secret-bearing driver detail');
    }),
    (error: unknown) => error instanceof MigrationSafetyError && error.code === 'MIGRATION_ROLLBACK_UNCONFIRMED',
  );
  assert.equal(operationFailed, true);
});

test('bounded deadline rejects slow operations with a generic message', async () => {
  await assert.rejects(
    withDeadline(() => new Promise<never>(() => {}), 10),
    (error: unknown) => error instanceof MigrationSafetyError &&
      error.code === 'MIGRATION_DEADLINE_EXCEEDED' &&
      !/secret/i.test(error.message),
  );
});

function lockClient(acquired: boolean, failUnlock = false): MigrationClient & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    async query(text: string) {
      calls.push(text);
      if (text.includes('pg_try_advisory_lock')) {
        return { rows: [{ pg_try_advisory_lock: acquired }] };
      }
      if (failUnlock && text.includes('pg_advisory_unlock')) {
        throw new Error('unlock failure detail');
      }
      return { rows: [] };
    },
  };
}

test('session job lock is held across the operation and always released', async () => {
  const client = lockClient(true);
  const result = await withMigrationJobLock(client, async () => 'applied');
  assert.equal(result, 'applied');
  assert.equal(client.calls[0], 'SELECT pg_try_advisory_lock($1, $2)');
  assert.equal(client.calls[client.calls.length - 1], 'SELECT pg_advisory_unlock($1, $2)');
});

test('a second concurrent migration job fails closed without running', async () => {
  const client = lockClient(false);
  let operationRan = false;
  await assert.rejects(
    withMigrationJobLock(client, async () => {
      operationRan = true;
    }),
    (error: unknown) => error instanceof MigrationSafetyError && error.code === 'MIGRATION_JOB_ALREADY_RUNNING',
  );
  assert.equal(operationRan, false);
  assert.ok(!client.calls.some((call) => call.includes('pg_advisory_unlock')));
});

test('an unconfirmed job lock release cannot report a clean apply', async () => {
  const client = lockClient(true, true);
  await assert.rejects(
    withMigrationJobLock(client, async () => undefined),
    (error: unknown) => error instanceof MigrationSafetyError && error.code === 'MIGRATION_JOB_LOCK_UNCONFIRMED',
  );
});

test('migration transaction acquires a bounded transaction advisory lock before work', async () => {
  const calls: string[] = [];
  const client = {
    async query(sql: string) {
      calls.push(sql);
      return { rows: [], rowCount: 0 };
    },
  };
  let executed = false;
  await withMigrationTransaction(client, async () => {
    executed = true;
    calls.push('MIGRATION');
  });
  assert.equal(executed, true);
  assert.deepEqual(calls, [
    'BEGIN',
    "SET LOCAL lock_timeout = '5000ms'",
    "SET LOCAL statement_timeout = '30000ms'",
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
  };
  await assert.rejects(
    withMigrationTransaction(client, async () => { throw new Error('synthetic migration failure'); }),
    (error: unknown) => error instanceof MigrationSafetyError &&
      error.code === 'MIGRATION_TRANSACTION_FAILED' && !error.message.includes('synthetic'),
  );
  assert.equal(calls.at(-1), 'ROLLBACK');
});

test('migration transaction reports rollback failure without exposing either database error', async () => {
  const original = new Error('synthetic migration failure');
  const rollback = new Error('synthetic rollback failure');
  const client = {
    async query(sql: string) {
      if (sql === 'ROLLBACK') throw rollback;
      return { rows: [], rowCount: 0 };
    },
  };
  await assert.rejects(
    withMigrationTransaction(client, async () => { throw original; }),
    (error: unknown) => error instanceof MigrationSafetyError && error.code === 'MIGRATION_ROLLBACK_UNCONFIRMED' &&
      !error.message.includes('synthetic'),
  );
});
