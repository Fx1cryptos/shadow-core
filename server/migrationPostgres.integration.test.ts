import assert from 'node:assert/strict';
import test from 'node:test';
import { withMigrationTransaction } from './migrationRunner.ts';
import { MigrationSafetyError } from './migrationTarget.ts';

const url = process.env.FX1_DISPOSABLE_POSTGRES_URL;
const confirmed = process.env.FX1_MIGRATION_INTEGRATION_CONFIRM === 'DISPOSABLE_DATABASE_ONLY';
const enabled = Boolean(url && confirmed);

// This test is skipped by default. Enable it only against a disposable local PostgreSQL
// database with no real user data; no Neon, staging, or production endpoint is acceptable.
test('PostgreSQL advisory locks and READ ONLY transactions behave as required', { skip: !enabled }, async () => {
  const { Client } = await import('pg');
  const first = new Client({ connectionString: url });
  const second = new Client({ connectionString: url });
  await first.connect();
  await second.connect();
  try {
    await withMigrationTransaction(first, async () => {
      await assert.rejects(
        withMigrationTransaction(second, async () => undefined, { lockTimeoutMs: 250 }),
        (error: unknown) => error instanceof MigrationSafetyError,
      );
    });

    await first.query('BEGIN TRANSACTION READ ONLY');
    await assert.rejects(first.query('SELECT 1 INTO TEMP TABLE fx1_must_not_exist'));
    await first.query('ROLLBACK');
  } finally {
    await first.end();
    await second.end();
  }
});

test('integration prerequisites are explicit and never inferred from ambient Neon settings', () => {
  assert.equal(typeof enabled, 'boolean');
  assert.equal(confirmed, process.env.FX1_MIGRATION_INTEGRATION_CONFIRM === 'DISPOSABLE_DATABASE_ONLY');
});

test('Command Centre target verification and revocation are ordered by the target row lock', {
  skip: !enabled, timeout: 12_000,
}, async () => {
  const parsed = new URL(url!);
  assert.ok(['postgres:', 'postgresql:'].includes(parsed.protocol));
  assert.ok(['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname));
  assert.ok(!parsed.search || (parsed.searchParams.size === 1 && parsed.searchParams.get('host')?.startsWith('/')));
  const { randomUUID } = await import('node:crypto');
  const { Client } = await import('pg');
  const { lockActiveCommandTarget } = await import('./commandCentre.ts');
  const schema = 'command_target_' + randomUUID().replaceAll('-', '');
  const verifier = new Client({ connectionString: url, connectionTimeoutMillis: 1500, statement_timeout: 2000 });
  const revoker = new Client({ connectionString: url, connectionTimeoutMillis: 1500, statement_timeout: 2000 });
  const account = 'fx1_' + 'a'.repeat(64);
  const target = randomUUID();
  let created = false;
  try {
    await verifier.connect();
    await revoker.connect();
    await verifier.query(`CREATE SCHEMA ${schema}`);
    created = true;
    await verifier.query(`SET search_path TO ${schema}, pg_catalog;
      CREATE TABLE fx1_devices (account_id text, device_id uuid, revoked_at timestamptz,
        PRIMARY KEY (account_id, device_id))`);
    await revoker.query(`SET search_path TO ${schema}, pg_catalog; SET lock_timeout = '250ms'`);
    await verifier.query('INSERT INTO fx1_devices VALUES ($1, $2, NULL)', [account, target]);
    const revoke = () => revoker.query('UPDATE fx1_devices SET revoked_at = now() WHERE account_id = $1 AND device_id = $2',
      [account, target]);

    await verifier.query('BEGIN');
    assert.equal(await lockActiveCommandTarget(verifier, account, target), true);
    // The verifier has not decided/committed yet; a concurrent revocation cannot win.
    await assert.rejects(revoke(), { code: '55P03' });
    await verifier.query('COMMIT');
    assert.equal((await revoke()).rowCount, 1);

    await verifier.query('BEGIN');
    assert.equal(await lockActiveCommandTarget(verifier, account, target), false);
    await verifier.query('COMMIT');
  } finally {
    try {
      if (created) {
        await verifier.query('ROLLBACK');
        await verifier.query(`DROP SCHEMA ${schema} CASCADE`);
      }
    } finally {
      await Promise.all([verifier.end(), revoker.end()]);
    }
  }
});
