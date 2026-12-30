import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export type MigrationFindingSeverity = 'blocking' | 'advisory';

export interface MigrationFinding {
  code: string;
  message: string;
  severity: MigrationFindingSeverity;
}

export interface MigrationDefinition {
  version: string;
  checksum: string;
  description: string;
}

export interface LedgerRow {
  version: string;
  checksum: string | null;
  appliedAt: string | null;
}

export interface LedgerValidationOptions {
  allowChecksumBootstrap?: boolean;
}

export interface LedgerValidation {
  appliedVersions: string[];
  nextVersion: string | null;
  findings: MigrationFinding[];
}

export interface MigrationFileValidation {
  definitions: MigrationDefinition[];
  findings: MigrationFinding[];
}

/**
 * Frozen, source-pinned migration order and SQL checksums.
 * A change to any migration file requires an explicit reviewed update here.
 */
export const MIGRATIONS: readonly MigrationDefinition[] = [
  {
    version: '001_learning',
    checksum: 'f17a2a98b3a9ba44463900109cc177e505e646db2080a8b4e5304f600a298d12',
    description: 'Initial account-scoped learning, device, feedback, event, and Brain tables with forced RLS.',
  },
  {
    version: '002_memory_governance',
    checksum: 'ae2ed531f70f65a36fc59f5e0b72daeefa4f3fb52aaf46e41a307d6ad0a7d380',
    description: 'Adds instruction kinds/sources, category labels, soft deletion, and an active-category index.',
  },
  {
    version: '003_conversations',
    checksum: 'd34643fbcc219a5281f790ecac8cd9bf988eb3ef1824f56c94bdab0a8f960563',
    description: 'Adds account-isolated conversations, ordered messages, and durable Brain request idempotency.',
  },
] as const;

export const MIGRATION_VERSIONS: readonly string[] = MIGRATIONS.map((entry) => entry.version);

export function sqlChecksum(sql: string): string {
  // Git may check these files out with CRLF on Windows; SQL semantics are unchanged.
  return createHash('sha256').update(sql.replace(/\r\n?/g, '\n'), 'utf8').digest('hex');
}

export function manifestFingerprint(): string {
  return createHash('sha256').update(JSON.stringify(
    MIGRATIONS.map((entry) => ({ version: entry.version, checksum: entry.checksum })),
  )).digest('hex');
}

export function defaultMigrationsDirectory(): string {
  return path.join(path.dirname(fileURLToPath(import.meta.url)), 'migrations');
}

export async function validateMigrationFiles(
  directory: string = defaultMigrationsDirectory(),
): Promise<MigrationFileValidation> {
  const findings: MigrationFinding[] = [];
  const definitions: MigrationDefinition[] = [];

  for (const expected of MIGRATIONS) {
    try {
      const sql = await fs.readFile(path.join(directory, `${expected.version}.sql`), 'utf8');
      const actual = sqlChecksum(sql);
      if (actual !== expected.checksum) {
        findings.push({
          code: 'MIGRATION_FILE_CHECKSUM_MISMATCH',
          message: `Migration file ${expected.version} does not match its pinned checksum.`,
          severity: 'blocking',
        });
      }
      definitions.push({ ...expected, checksum: actual });
    } catch {
      findings.push({
        code: 'MIGRATION_FILE_MISSING',
        message: `Migration file ${expected.version} is missing.`,
        severity: 'blocking',
      });
    }
  }

  try {
    const entries = await fs.readdir(directory);
    const unexpected = entries
      .filter((entry) => entry.endsWith('.sql'))
      .map((entry) => entry.slice(0, -4))
      .filter((version) => !MIGRATION_VERSIONS.includes(version));
    for (const version of unexpected) {
      findings.push({
        code: 'MIGRATION_FILE_UNKNOWN',
        message: `Unexpected migration file ${version} is not in the pinned manifest.`,
        severity: 'blocking',
      });
    }
  } catch {
    findings.push({
      code: 'MIGRATION_DIRECTORY_UNAVAILABLE',
      message: 'Migration directory could not be inspected.',
      severity: 'blocking',
    });
  }

  return { definitions, findings };
}

export function validateLedger(
  rows: readonly LedgerRow[],
  options: LedgerValidationOptions = {},
): LedgerValidation {
  const findings: MigrationFinding[] = [];
  const seen = new Map<string, LedgerRow[]>();
  for (const row of rows) {
    const bucket = seen.get(row.version) || [];
    bucket.push(row);
    seen.set(row.version, bucket);
  }

  for (const [version, bucket] of seen) {
    if (bucket.length > 1) {
      findings.push({
        code: 'LEDGER_DUPLICATE_VERSION',
        message: `Migration ledger contains ${bucket.length} entries for ${version}.`,
        severity: 'blocking',
      });
    }
    if (!MIGRATION_VERSIONS.includes(version)) {
      findings.push({
        code: 'LEDGER_UNKNOWN_VERSION',
        message: `Migration ledger contains an unknown version.`,
        severity: 'blocking',
      });
    }
  }

  const ordered = [...rows].sort((a, b) => {
    const byTime = (a.appliedAt || '').localeCompare(b.appliedAt || '');
    return byTime !== 0 ? byTime : MIGRATION_VERSIONS.indexOf(a.version) - MIGRATION_VERSIONS.indexOf(b.version);
  });
  const uniqueVersions = [...new Set(ordered.map((row) => row.version))];
  const indexes = uniqueVersions.map((version) => MIGRATION_VERSIONS.indexOf(version));
  const expectedPrefix = indexes.map((_, index) => index);
  if (indexes.some((index, position) => index < 0 || index !== expectedPrefix[position])) {
    findings.push({
      code: 'LEDGER_OUT_OF_ORDER',
      message: 'Applied migration versions are missing, duplicated, or out of order.',
      severity: 'blocking',
    });
  }

  for (const row of rows) {
    const expected = MIGRATIONS.find((entry) => entry.version === row.version);
    if (!expected) continue;
    if (row.checksum === null) {
      if (!options.allowChecksumBootstrap) {
        findings.push({
          code: 'LEDGER_CHECKSUM_MISSING',
          message: `Ledger entry ${row.version} has no recorded checksum.`,
          severity: 'blocking',
        });
      }
    } else if (row.checksum !== expected.checksum) {
      findings.push({
        code: 'LEDGER_CHECKSUM_MISMATCH',
        message: `Ledger entry ${row.version} has a checksum that does not match the pinned source.`,
        severity: 'blocking',
      });
    }
  }

  const appliedVersions = uniqueVersions.filter((version) => MIGRATION_VERSIONS.includes(version));
  return {
    appliedVersions,
    nextVersion: MIGRATION_VERSIONS.find((version) => !appliedVersions.includes(version)) || null,
    findings,
  };
}

export function analyzeMigration002Compatibility(appliedVersions: readonly string[]): MigrationFinding[] {
  const findings: MigrationFinding[] = [{
    code: 'MIGRATION_002_NO_DOWN_MIGRATION',
    message: 'Migration 002 must be rolled back by restoring a verified snapshot, not by dropping columns.',
    severity: 'advisory',
  }];

  if (appliedVersions.includes('002_memory_governance')) {
    findings.push({
      code: 'MIGRATION_002_SOFT_DELETE_VISIBILITY',
      message: 'Older application versions can still recall soft-deleted rows until they are upgraded or fenced from the database.',
      severity: 'advisory',
    });
  } else {
    findings.push({
      code: 'MIGRATION_002_PENDING_COMPATIBILITY',
      message: 'Migration 002 is pending; keep older application versions away from any database where soft deletion is enabled.',
      severity: 'advisory',
    });
  }

  return findings;
}
