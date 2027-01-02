import assert from 'node:assert/strict';
import test from 'node:test';
import { MIGRATIONS } from './migrationManifest.ts';
import {
  analyzePreflightSnapshot,
  readOnlyPreflightStatements,
  runReadOnlyPreflight,
  TENANT_TABLES,
  type MigrationPreflightClient,
  type PreflightSnapshot,
} from './migrationPreflight.ts';

const OPTIONS = { expectedDatabaseName: 'fx1_staging', runtimeRole: 'fx1_runtime' };

function validSnapshot(): PreflightSnapshot {
  return {
    databaseName: 'fx1_staging',
    currentRole: 'fx1_migrator',
    roles: [
      { name: 'fx1_migrator', hasSuperuser: false, hasBypassRls: false, canLogin: true },
      { name: 'fx1_runtime', hasSuperuser: false, hasBypassRls: false, canLogin: true },
    ],
    relations: TENANT_TABLES.map((tableName) => ({
      schemaName: 'public', tableName, rlsEnabled: true, rlsForced: true, ownerName: 'fx1_owner',
    })),
    policies: TENANT_TABLES.map((tableName) => ({
      schemaName: 'public',
      tableName,
      policyName: 'fx1_account_isolation',
      permissive: true,
      command: 'ALL',
      usingExpression: "(account_id = current_setting('app.fx1_account_id', true))",
      checkExpression: "(account_id = current_setting('app.fx1_account_id', true))",
    })),
    columns: [
      { tableName: 'fx1_accounts', columnName: 'heart_owner_id', dataType: 'text', isNullable: 'YES', columnDefault: null },
      { tableName: 'fx1_devices', columnName: 'platform', dataType: 'text', isNullable: 'YES', columnDefault: null },
      { tableName: 'fx1_devices', columnName: 'enrollment_expires_at', dataType: 'timestamp with time zone', isNullable: 'YES', columnDefault: null },
      { tableName: 'fx1_learning_records', columnName: 'status', dataType: 'text', isNullable: 'NO', columnDefault: null },
      { tableName: 'fx1_learning_records', columnName: 'category', dataType: 'text', isNullable: 'NO', columnDefault: "'general'::text" },
      { tableName: 'fx1_learning_records', columnName: 'deleted_at', dataType: 'timestamp with time zone', isNullable: 'YES', columnDefault: null },
    ],
    constraints: [
      { tableName: 'fx1_accounts', constraintName: 'fx1_heart_owner_check', definition: 'CHECK (...)' },
      { tableName: 'fx1_devices', constraintName: 'fx1_device_platform_check', definition: 'CHECK (...)' },
      {
        tableName: 'fx1_learning_records',
        constraintName: 'fx1_learning_records_category_check',
        definition: 'CHECK ((category ~ ...))',
      },
    ],
    indexes: [
      { tableName: 'fx1_devices', indexName: 'fx1_device_activity_idx', definition: 'CREATE INDEX ...', isUnique: false },
      { tableName: 'fx1_learning_events', indexName: 'fx1_heart_event_idx', definition: 'CREATE INDEX ...', isUnique: false },
      { tableName: 'fx1_learning_records', indexName: 'fx1_learning_owner_status_idx', definition: 'CREATE INDEX ...', isUnique: false },
      { tableName: 'fx1_learning_records', indexName: 'fx1_learning_active_owner_category_idx', definition: 'CREATE INDEX ...', isUnique: false },
    ],
    grants: [],
    effectiveAccess: TENANT_TABLES.map((tableName) => ({
      roleName: 'fx1_runtime', tableName, canSelect: true, canInsert: true, canUpdate: true, canDelete: true,
    })),
    ledger: {
      exists: true,
      columns: ['version', 'applied_at', 'checksum'],
      rows: MIGRATIONS.map((migration, index) => ({
        version: migration.version,
        checksum: migration.checksum,
        appliedAt: `2026-12-17T00:00:0${index}.000Z`,
      })),
    },
  };
}

function codes(result: ReturnType<typeof analyzePreflightSnapshot>): string[] {
  return result.findings.map((entry) => entry.code);
}

function mockPreflightClient(snapshot: PreflightSnapshot, failOn = ''): MigrationPreflightClient & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    async query(text: string) {
      calls.push(text);
      if (failOn && text.includes(failOn)) throw new Error('synthetic failure');
      if (text.includes('-- fx1-preflight:identity')) {
        return { rows: [{ database_name: snapshot.databaseName, role_name: snapshot.currentRole }] };
      }
      if (text.includes('-- fx1-preflight:roles')) {
        return { rows: snapshot.roles.map((role) => ({
          rolname: role.name,
          has_superuser: role.hasSuperuser,
          has_bypassrls: role.hasBypassRls,
          can_login: role.canLogin,
        })) };
      }
      if (text.includes('-- fx1-preflight:relations')) {
        return { rows: snapshot.relations.map((row) => ({
          schema_name: row.schemaName,
          table_name: row.tableName,
          rls_enabled: row.rlsEnabled,
          rls_forced: row.rlsForced,
          owner_name: row.ownerName,
        })) };
      }
      if (text.includes('-- fx1-preflight:policies')) {
        return { rows: snapshot.policies.map((row) => ({
          schema_name: row.schemaName,
          table_name: row.tableName,
          policy_name: row.policyName,
          permissive: row.permissive,
          command: row.command,
          using_expression: row.usingExpression,
          check_expression: row.checkExpression,
        })) };
      }
      if (text.includes('-- fx1-preflight:columns')) {
        return { rows: snapshot.columns.map((row) => ({
          table_name: row.tableName,
          column_name: row.columnName,
          data_type: row.dataType,
          is_nullable: row.isNullable,
          column_default: row.columnDefault,
        })) };
      }
      if (text.includes('-- fx1-preflight:constraints')) {
        return { rows: snapshot.constraints.map((row) => ({
          table_name: row.tableName,
          constraint_name: row.constraintName,
          definition: row.definition,
        })) };
      }
      if (text.includes('-- fx1-preflight:indexes')) {
        return { rows: snapshot.indexes.map((row) => ({
          table_name: row.tableName,
          index_name: row.indexName,
          definition: row.definition,
          is_unique: row.isUnique,
        })) };
      }
      if (text.includes('-- fx1-preflight:grants')) {
        return { rows: snapshot.grants.map((row) => ({
          table_name: row.tableName,
          grantee: row.grantee,
          privilege_type: row.privilege,
        })) };
      }
      if (text.includes('-- fx1-preflight:access')) {
        return { rows: snapshot.effectiveAccess.map((row) => ({
          role_name: row.roleName,
          table_name: row.tableName,
          can_select: row.canSelect,
          can_insert: row.canInsert,
          can_update: row.canUpdate,
          can_delete: row.canDelete,
        })) };
      }
      if (text.includes('-- fx1-preflight:ledger-table')) {
        return { rows: [{ ledger_table: snapshot.ledger.exists ? 'public.fx1_schema_migrations' : null }] };
      }
      if (text.includes('-- fx1-preflight:ledger-columns')) {
        return { rows: snapshot.ledger.columns.map((column_name) => ({ column_name })) };
      }
      if (text.includes('-- fx1-preflight:ledger-rows')) {
        return { rows: snapshot.ledger.rows.map((row) => ({
          version: row.version, checksum: row.checksum, applied_at: row.appliedAt,
        })) };
      }
      return { rows: [] };
    },
  };
}

test('a compliant staging snapshot passes with only compatibility advisories', () => {
  const result = analyzePreflightSnapshot(validSnapshot(), OPTIONS);
  assert.equal(result.ok, true);
  assert.deepEqual(result.appliedVersions, MIGRATIONS.map((entry) => entry.version));
  assert.equal(result.nextVersion, null);
  assert.ok(codes(result).includes('MIGRATION_002_SOFT_DELETE_VISIBILITY'));
  assert.ok(result.findings.every((entry) => entry.severity !== 'blocking'));
});

test('003 requires an intact 002 baseline, and partial or unrecorded upgrades block inspection', () => {
  const before = validSnapshot();
  before.ledger.rows = before.ledger.rows.filter(r => r.version !== '003_owner_devices');
  assert.ok(codes(analyzePreflightSnapshot(before, OPTIONS)).includes('SCHEMA_HISTORY_MISMATCH'));
  before.columns = before.columns.filter(c => c.tableName === 'fx1_learning_records');
  before.constraints = before.constraints.filter(c => c.tableName === 'fx1_learning_records');
  before.indexes = before.indexes.filter(i => i.tableName === 'fx1_learning_records');
  const result = analyzePreflightSnapshot(before, OPTIONS);
  assert.equal(result.ok, true);
  assert.equal(result.nextVersion, '003_owner_devices');
  const partial = validSnapshot();
  partial.columns = partial.columns.filter(c => c.columnName !== 'heart_owner_id');
  assert.ok(codes(analyzePreflightSnapshot(partial, OPTIONS)).includes('SCHEMA_HISTORY_MISMATCH'));
});

test('database mismatch and overprivileged migration and runtime roles are blocking', () => {
  const snapshot = validSnapshot();
  snapshot.databaseName = 'other_database';
  snapshot.roles[0].hasSuperuser = true;
  snapshot.roles[1].hasBypassRls = true;
  snapshot.roles[1].canLogin = false;
  snapshot.effectiveAccess[0].canInsert = false;
  const result = codes(analyzePreflightSnapshot(snapshot, OPTIONS));
  assert.ok(result.includes('DATABASE_IDENTITY_MISMATCH'));
  assert.ok(result.includes('MIGRATION_ROLE_SUPERUSER'));
  assert.ok(result.includes('RUNTIME_ROLE_BYPASSRLS'));
  assert.ok(result.includes('RUNTIME_ROLE_CANNOT_LOGIN'));
  assert.ok(result.includes('RUNTIME_TABLE_PRIVILEGE_MISSING'));
});

test('missing or incorrect RLS, FORCE RLS, policies, and public write grants are detected', () => {
  const snapshot = validSnapshot();
  snapshot.relations[0].rlsEnabled = false;
  snapshot.relations[1].rlsForced = false;
  snapshot.policies[2].policyName = 'other_policy';
  snapshot.policies[3].checkExpression = 'true';
  snapshot.grants.push({ tableName: 'fx1_learning_records', grantee: 'public', privilege: 'DELETE' });
  const result = codes(analyzePreflightSnapshot(snapshot, OPTIONS));
  assert.ok(result.includes('RLS_NOT_ENABLED'));
  assert.ok(result.includes('FORCE_RLS_MISSING'));
  assert.ok(result.includes('RLS_POLICY_MISSING'));
  assert.ok(result.includes('RLS_POLICY_INCORRECT'));
  assert.ok(result.includes('PUBLIC_WRITE_GRANT'));
});

test('inconsistent, duplicate, unknown, and checksum-mismatched history is blocking', () => {
  const missing = validSnapshot();
  missing.ledger.exists = false;
  assert.ok(codes(analyzePreflightSnapshot(missing, OPTIONS)).includes('LEDGER_MISSING_WITH_SCHEMA'));

  const mismatch = validSnapshot();
  mismatch.ledger.rows[0].checksum = 'f'.repeat(64);
  mismatch.ledger.rows.push({ ...mismatch.ledger.rows[0], appliedAt: '2026-12-17T00:00:09.000Z' });
  mismatch.ledger.rows.push({
    version: '999_unknown', checksum: MIGRATIONS[0].checksum, appliedAt: '2026-12-17T00:00:10.000Z',
  });
  const result = codes(analyzePreflightSnapshot(mismatch, OPTIONS));
  assert.ok(result.includes('LEDGER_CHECKSUM_MISMATCH'));
  assert.ok(result.includes('LEDGER_DUPLICATE_VERSION'));
  assert.ok(result.includes('LEDGER_UNKNOWN_VERSION'));
});

test('schema/history mismatches are detected for recorded and unrecorded objects', () => {
  const missingColumn = validSnapshot();
  missingColumn.columns = missingColumn.columns.filter((entry) => entry.columnName !== 'category');
  assert.ok(codes(analyzePreflightSnapshot(missingColumn, OPTIONS)).includes('SCHEMA_HISTORY_MISMATCH'));

  const unrecorded = validSnapshot();
  unrecorded.ledger.rows = unrecorded.ledger.rows.filter((row) => row.version !== '002_memory_governance');
  assert.ok(codes(analyzePreflightSnapshot(unrecorded, OPTIONS)).includes('SCHEMA_HISTORY_MISMATCH'));
});

test('preflight statements use a read-only transaction and issue no writes', () => {
  const statements = readOnlyPreflightStatements().join('\n');
  assert.match(statements, /BEGIN TRANSACTION READ ONLY/);
  assert.match(statements, /COMMIT/);
  assert.doesNotMatch(statements, /^\s*(INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|GRANT|REVOKE|TRUNCATE)\b/im);
});

test('runReadOnlyPreflight builds a snapshot from catalog queries and commits a read-only transaction', async () => {
  const snapshot = validSnapshot();
  const client = mockPreflightClient(snapshot);
  const result = await runReadOnlyPreflight(client, { roles: ['fx1_migrator', 'fx1_runtime'] });
  assert.equal(result.databaseName, snapshot.databaseName);
  assert.equal(result.roles.length, 2);
  assert.equal(result.relations.length, TENANT_TABLES.length);
  assert.equal(result.ledger.rows.length, MIGRATIONS.length);
  assert.equal(client.calls[0], 'BEGIN TRANSACTION READ ONLY');
  assert.equal(client.calls[client.calls.length - 1], 'COMMIT');
  assert.ok(client.calls.some((call) => call.includes('-- fx1-preflight:access')));
  assert.ok(!client.calls.some((call) => /^\s*(INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|TRUNCATE)\b/im.test(call)));
});

test('runReadOnlyPreflight rolls back and propagates failures without claiming success', async () => {
  const client = mockPreflightClient(validSnapshot(), '-- fx1-preflight:ledger-rows');
  await assert.rejects(runReadOnlyPreflight(client, { roles: ['fx1_migrator'] }), /synthetic failure/);
  assert.ok(client.calls.includes('ROLLBACK'));
  assert.ok(!client.calls.includes('COMMIT'));
});

test('failed PostgreSQL authentication produces no preflight result and no commit', async () => {
  const client = mockPreflightClient(validSnapshot(), '-- fx1-preflight:identity');
  await assert.rejects(
    runReadOnlyPreflight(client, { roles: ['fx1_migrator'] }),
    (error: unknown) => error instanceof Error && !/connection string|password|secret/i.test(error.message),
  );
  assert.ok(client.calls.includes('ROLLBACK'));
  assert.ok(!client.calls.includes('COMMIT'));
});
