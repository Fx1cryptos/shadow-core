import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  validateMigrationFiles,
  manifestFingerprint,
  MIGRATIONS,
  type MigrationFinding,
} from '../server/migrationManifest.ts';
import { withMigrationJobLock, withMigrationTransaction, withDeadline } from '../server/migrationRunner.ts';
import {
  analyzePreflightSnapshot,
  runReadOnlyPreflight,
  type PreflightSnapshot,
} from '../server/migrationPreflight.ts';
import {
  createMigrationReceipt,
  parseMigrationReceipt,
  validateMigrationReceipt,
} from '../server/migrationReceipt.ts';
import {
  APPLY_APPROVAL_PHRASE,
  MigrationSafetyError,
  resolveMigrationTarget,
  sanitizeMigrationError,
  targetFingerprint,
  verifyMigrationTarget,
  type ResolvedMigrationTarget,
} from '../server/migrationTarget.ts';

type Command = 'dry-run' | 'inspect' | 'apply';

const APPLY_DEADLINE_MS = 120_000;

function abort(findings: readonly MigrationFinding[]): never {
  const blocking = findings.find((entry) => entry.severity === 'blocking') || findings[0];
  throw new MigrationSafetyError(blocking.code, blocking.message);
}

function connectedDatabaseUsername(env: NodeJS.ProcessEnv): string {
  try {
    return decodeURIComponent(new URL(env.FX1_NEON_DATABASE_URL || '').username);
  } catch {
    return '';
  }
}

function optionValue(args: readonly string[], name: string): string | undefined {
  const prefix = `--${name}=`;
  const prefixed = args.find((arg) => arg.startsWith(prefix));
  if (prefixed) return prefixed.slice(prefix.length);
  const index = args.indexOf(`--${name}`);
  return index >= 0 ? args[index + 1] : undefined;
}

async function verifiedTarget(env: NodeJS.ProcessEnv): Promise<ResolvedMigrationTarget> {
  const resolution = resolveMigrationTarget(env);
  if (!resolution.ok || !resolution.target) abort(resolution.findings);
  const verification = await verifyMigrationTarget(resolution.target, env.FX1_NEON_API_KEY || '');
  if (!verification.verified) abort(verification.findings);
  return resolution.target;
}

async function validatedFiles(): Promise<void> {
  const result = await validateMigrationFiles();
  if (result.findings.some((entry) => entry.severity === 'blocking')) abort(result.findings);
}

async function readOnlySnapshot(
  env: NodeJS.ProcessEnv,
  target: ResolvedMigrationTarget,
  allowChecksumBootstrap: boolean,
): Promise<PreflightSnapshot> {
  const connectionString = env.FX1_NEON_DATABASE_URL;
  if (!connectionString) {
    abort([{ code: 'DATABASE_URL_MISSING', message: 'A read-only database connection is required.', severity: 'blocking' }]);
  }
  const { Pool } = await import('pg');
  const pool = new Pool({
    connectionString,
    ssl: { rejectUnauthorized: true },
    max: 1,
    connectionTimeoutMillis: 3_000,
    application_name: 'fx1-shadowcore-preflight-readonly',
    options: '-c default_transaction_read_only=on',
  });
  try {
    const client = await pool.connect();
    try {
      const roles = [...new Set([
        connectedDatabaseUsername(env),
        env.FX1_MIGRATION_RUNTIME_ROLE || connectedDatabaseUsername(env),
      ].filter(Boolean))];
      return await runReadOnlyPreflight(client, { roles });
    } finally {
      client.release();
    }
  } finally {
    await pool.end();
  }
}

function evaluateSnapshot(
  snapshot: PreflightSnapshot,
  target: ResolvedMigrationTarget,
  env: NodeJS.ProcessEnv,
  allowChecksumBootstrap: boolean,
) {
  const result = analyzePreflightSnapshot(snapshot, {
    expectedDatabaseName: target.databaseName,
    runtimeRole: env.FX1_MIGRATION_RUNTIME_ROLE || connectedDatabaseUsername(env),
    allowChecksumBootstrap,
  });
  if (!result.ok) abort(result.findings);
  return result;
}

async function runDryRun(env: NodeJS.ProcessEnv): Promise<void> {
  const target = await verifiedTarget(env);
  console.log(`DRY_RUN_TARGET_IDENTITY_VERIFIED mode=${target.mode}`);
  console.log('This API-only check is not database readiness. Run the inspect command before any apply.');
}

async function runInspect(env: NodeJS.ProcessEnv, args: readonly string[]): Promise<void> {
  const target = await verifiedTarget(env);
  await validatedFiles();
  const snapshot = await readOnlySnapshot(env, target, false);
  const result = evaluateSnapshot(snapshot, target, env, false);

  const receipt = createMigrationReceipt(
    targetFingerprint(target),
    manifestFingerprint(),
    result.findings,
  );
  const receiptPath = optionValue(args, 'receipt-file');
  if (receiptPath) {
    await fs.writeFile(path.resolve(receiptPath), `${JSON.stringify(receipt, null, 2)}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    console.log(`PREFLIGHT_PASSED receipt_written=true id=${receipt.id}`);
  } else {
    console.log(`PREFLIGHT_PASSED receipt_written=false id=${receipt.id}`);
  }
  for (const entry of result.findings) console.log(`NOTE ${entry.code}: ${entry.message}`);
  console.log(`TARGET_MODE ${target.mode} apply_allowed=${target.applyAllowed}`);
  console.log(`APPLIED_VERSIONS ${result.appliedVersions.join(',') || 'none'}`);
}

async function runApply(env: NodeJS.ProcessEnv, args: readonly string[]): Promise<void> {
  if (env.FX1_MIGRATION_APPLY_APPROVAL !== APPLY_APPROVAL_PHRASE) {
    abort([{ code: 'APPLY_APPROVAL_REQUIRED', message: 'A separate staging apply approval is required.', severity: 'blocking' }]);
  }
  const receiptPath = optionValue(args, 'receipt-file');
  if (!receiptPath) {
    abort([{ code: 'PREFLIGHT_RECEIPT_REQUIRED', message: 'A fresh preflight receipt is required.', severity: 'blocking' }]);
  }

  const target = await verifiedTarget(env);
  if (!target.applyAllowed) abort([{ code: 'APPLY_TARGET_NOT_ALLOWED', message: 'Only an approved staging target can be migrated.', severity: 'blocking' }]);
  await validatedFiles();

  const expected = {
    targetFingerprint: targetFingerprint(target),
    manifestFingerprint: manifestFingerprint(),
  };
  let receiptText: string;
  try {
    receiptText = await fs.readFile(path.resolve(receiptPath), 'utf8');
  } catch {
    abort([{ code: 'PREFLIGHT_RECEIPT_UNAVAILABLE', message: 'The preflight receipt could not be read.', severity: 'blocking' }]);
  }
  const receipt = parseMigrationReceipt(receiptText);
  if (!receipt) abort([{ code: 'PREFLIGHT_RECEIPT_INVALID', message: 'The preflight receipt is invalid.', severity: 'blocking' }]);
  const receiptCheck = validateMigrationReceipt(receipt, expected);
  if (!receiptCheck.ok) abort([{ code: receiptCheck.code || 'PREFLIGHT_RECEIPT_INVALID', message: 'The preflight receipt is not valid for this target.', severity: 'blocking' }]);

  const allowChecksumBootstrap = env.FX1_MIGRATION_CHECKSUM_BOOTSTRAP === 'BOOTSTRAP_FROM_PINNED_SOURCE';
  const snapshot = await readOnlySnapshot(env, target, allowChecksumBootstrap);
  const result = evaluateSnapshot(snapshot, target, env, allowChecksumBootstrap);

  const connectionString = env.FX1_NEON_DATABASE_URL;
  if (!connectionString) {
    abort([{ code: 'DATABASE_URL_MISSING', message: 'A migration database connection is required.', severity: 'blocking' }]);
  }
  const { Pool } = await import('pg');
  const pool = new Pool({
    connectionString,
    ssl: { rejectUnauthorized: true },
    max: 1,
    connectionTimeoutMillis: 3_000,
    application_name: 'fx1-shadowcore-migration-apply',
    statement_timeout: 30_000,
  });

  const client = await pool.connect();
  try {
    await withMigrationJobLock(client, () => withDeadline(async () => {
      await withMigrationTransaction(client, async () => {
        await client.query(`
          CREATE TABLE IF NOT EXISTS fx1_schema_migrations (
            version text PRIMARY KEY,
            applied_at timestamptz NOT NULL DEFAULT now(),
            checksum text
          )
        `);
        await client.query('ALTER TABLE fx1_schema_migrations ADD COLUMN IF NOT EXISTS checksum text');
        for (const row of snapshot.ledger.rows) {
          const migration = MIGRATIONS.find((entry) => entry.version === row.version);
          if (!migration || row.checksum !== null) continue;
          await client.query(
            'UPDATE fx1_schema_migrations SET checksum = $1 WHERE version = $2 AND checksum IS NULL',
            [migration.checksum, migration.version],
          );
        }
      });

      for (const migration of MIGRATIONS) {
        if (result.appliedVersions.includes(migration.version)) continue;
        const appliedNow = await withMigrationTransaction(client, async () => {
          const existing = await client.query(
            'SELECT version FROM fx1_schema_migrations WHERE version = $1',
            [migration.version],
          );
          if (existing.rows.length > 0) return false;
          const sql = await fs.readFile(
            path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'server', 'migrations', `${migration.version}.sql`),
            'utf8',
          );
          await client.query(sql);
          await client.query(
            'INSERT INTO fx1_schema_migrations (version, checksum) VALUES ($1, $2)',
            [migration.version, migration.checksum],
          );
          return true;
        });
        console.log(appliedNow
          ? `APPLIED ${migration.version}`
          : `ALREADY_APPLIED ${migration.version}`);
      }
    }, APPLY_DEADLINE_MS));
  } finally {
    client.release();
    await pool.end();
  }
}

async function main(): Promise<void> {
  const [command, ...args] = process.argv.slice(2);
  const env = process.env;
  switch (command as Command) {
    case 'dry-run':
      await runDryRun(env);
      return;
    case 'inspect':
      await runInspect(env, args);
      return;
    case 'apply':
      await runApply(env, args);
      return;
    default:
      console.error('Usage: migrate.ts <dry-run|inspect|apply> [--receipt-file <path>]');
      process.exitCode = 1;
  }
}

main().catch((error: unknown) => {
  const finding = sanitizeMigrationError(error, 'MIGRATION_OPERATION_FAILED');
  console.error(`[${finding.code}] ${finding.message}`);
  process.exitCode = 1;
});
