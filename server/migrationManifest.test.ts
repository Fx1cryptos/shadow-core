import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import {
  analyzeMigration002Compatibility,
  defaultMigrationsDirectory,
  MIGRATIONS,
  sqlChecksum,
  validateLedger,
  validateMigrationFiles,
  type LedgerRow,
} from './migrationManifest.ts';

function row(version: string, checksum: string | null, appliedAt: string): LedgerRow {
  return { version, checksum, appliedAt };
}

test('pinned migration files match their source checksums in order', async () => {
  const result = await validateMigrationFiles();
  assert.deepEqual(result.findings, []);
  assert.deepEqual(result.definitions.map((entry) => entry.version), MIGRATIONS.map((entry) => entry.version));
  for (const definition of result.definitions) {
    assert.match(definition.checksum, /^[a-f0-9]{64}$/);
  }
});

test('sqlChecksum is stable for identical source and changes for edits', () => {
  const source = 'SELECT 1;\n';
  assert.equal(sqlChecksum(source), sqlChecksum(source));
  assert.equal(sqlChecksum(source), sqlChecksum('SELECT 1;\r\n'));
  assert.notEqual(sqlChecksum(source), sqlChecksum('SELECT 2;\n'));
});

test('ledger validation detects missing, duplicate, unknown, out-of-order, and checksum failures', () => {
  const findings = validateLedger([
    row('002_memory_governance', MIGRATIONS[1].checksum, '2026-12-17T00:00:01.000Z'),
    row('001_learning', MIGRATIONS[0].checksum, '2026-12-17T00:00:02.000Z'),
    row('001_learning', MIGRATIONS[0].checksum, '2026-12-17T00:00:03.000Z'),
    row('999_unknown', MIGRATIONS[0].checksum, '2026-12-17T00:00:04.000Z'),
    row('002_memory_governance', 'f'.repeat(64), '2026-12-17T00:00:05.000Z'),
  ]).findings;
  const codes = findings.map((entry) => entry.code);
  assert.ok(codes.includes('LEDGER_OUT_OF_ORDER'));
  assert.ok(codes.includes('LEDGER_DUPLICATE_VERSION'));
  assert.ok(codes.includes('LEDGER_UNKNOWN_VERSION'));
  assert.ok(codes.includes('LEDGER_CHECKSUM_MISMATCH'));
  assert.ok(findings.every((entry) => entry.severity === 'blocking'));
});

test('ledger checksum bootstrap is explicit and never silently accepted', () => {
  const rows = [row('001_learning', null, '2026-12-17T00:00:00.000Z')];
  const strict = validateLedger(rows).findings.map((entry) => entry.code);
  assert.ok(strict.includes('LEDGER_CHECKSUM_MISSING'));
  const bootstrapped = validateLedger(rows, { allowChecksumBootstrap: true }).findings.map((entry) => entry.code);
  assert.ok(!bootstrapped.includes('LEDGER_CHECKSUM_MISSING'));
});

test('migration 002 compatibility analysis covers soft deletion, stale readers, and rollback', () => {
  const applied = analyzeMigration002Compatibility(['001_learning', '002_memory_governance']).map((entry) => entry.code);
  assert.ok(applied.includes('MIGRATION_002_SOFT_DELETE_VISIBILITY'));
  assert.ok(applied.includes('MIGRATION_002_NO_DOWN_MIGRATION'));
  const pending = analyzeMigration002Compatibility(['001_learning']).map((entry) => entry.code);
  assert.ok(pending.includes('MIGRATION_002_PENDING_COMPATIBILITY'));
  assert.ok(!pending.includes('MIGRATION_002_SOFT_DELETE_VISIBILITY'));
});

test('migration 003 stores conversations separately with account-forced RLS', async () => {
  const definition = MIGRATIONS.find((entry) => entry.version === '003_conversations');
  assert.ok(definition);
  const sql = await fs.readFile(path.join(defaultMigrationsDirectory(), '003_conversations.sql'), 'utf8');
  assert.match(sql, /CREATE TABLE IF NOT EXISTS fx1_conversations/);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS fx1_conversation_requests/);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS fx1_conversation_messages/);
  assert.match(sql, /UNIQUE \(account_id, request_id, role\)/);
  assert.match(sql, /ALTER TABLE %I FORCE ROW LEVEL SECURITY/);
  assert.match(sql, /current_setting\(''app\.fx1_account_id'', true\)/);
});
