import 'dotenv/config';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectNeonConfiguration, neonMigrationTarget, verifyNeonTarget } from '../server/neonStore.ts';

const MIGRATION_VERSIONS = ['001_learning', '002_memory_governance'] as const;
const APPLY_FLAG = '--apply';
const RECOVERY_BRANCH_ID = 'br-weathered-firefly-bbpvp4pl';

async function main(): Promise<void> {
  if (!process.argv.includes(APPLY_FLAG)) {
    if (!inspectNeonConfiguration().configured) {
      console.log(`No database changes made. ${MIGRATION_VERSIONS.join(', ')} are not configured for the expected Neon target.`);
      return;
    }
    const target = await verifyNeonTarget();
    console.log(target === 'verified'
      ? `Target verified; no database changes made. Pass ${APPLY_FLAG} only after staging approval to apply ${MIGRATION_VERSIONS.join(' then ')}.`
      : `Target verification ${target}; no database changes made.`);
    return;
  }
  const isRecoveryBranch = process.env.FX1_NEON_ALLOW_RECOVERY_MIGRATION === 'true';
  const expectedBranchId = isRecoveryBranch ? RECOVERY_BRANCH_ID : neonMigrationTarget.branchId;
  if (process.env.FX1_NEON_PROJECT_ID !== neonMigrationTarget.projectId ||
      process.env.FX1_NEON_BRANCH_ID !== expectedBranchId) {
    throw new Error('Configured Neon project or branch does not match the approved target.');
  }
  if (!inspectNeonConfiguration().configured) {
    throw new Error('Neon connection configuration is missing or does not target Neon.');
  }
  const verifiedTarget = await verifyNeonTarget();
  if (verifiedTarget !== 'verified') {
    throw new Error('Neon project, branch, and connection host could not be independently verified.');
  }

  const directory = path.dirname(fileURLToPath(import.meta.url));
  const { Pool } = await import('pg');
  const connectionString = process.env.FX1_NEON_DATABASE_URL;
  if (!connectionString) throw new Error('FX1_NEON_DATABASE_URL is not configured.');
  const pool = new Pool({
    connectionString,
    ssl: { rejectUnauthorized: true },
    max: 1,
    connectionTimeoutMillis: 3_000,
    application_name: 'fx1-shadowcore-migration',
  });
  try {
    const client = await pool.connect();
    try {
      await client.query(`
        CREATE TABLE IF NOT EXISTS fx1_schema_migrations (
          version text PRIMARY KEY,
          applied_at timestamptz NOT NULL DEFAULT now()
        )
      `);
      for (const version of MIGRATION_VERSIONS) {
        const migration = await fs.readFile(path.join(directory, '..', 'server', 'migrations', `${version}.sql`), 'utf8');
        await client.query('BEGIN');
        const applied = await client.query(
          'SELECT version FROM fx1_schema_migrations WHERE version = $1',
          [version],
        );
        if (applied.rowCount) {
          await client.query('ROLLBACK');
          console.log(`${version} is already applied; no changes made.`);
          continue;
        }
        await client.query(migration);
        await client.query('INSERT INTO fx1_schema_migrations (version) VALUES ($1)', [version]);
        await client.query('COMMIT');
        console.log(`${version} applied to the configured Neon target.`);
      }
    } catch (error) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        throw new AggregateError([error, rollbackError], 'Migration failed and rollback could not be confirmed.');
      }
      throw error;
    } finally {
      client.release();
    }
  } finally {
    await pool.end();
  }
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : 'Neon migration failed; details withheld.');
  process.exitCode = 1;
});
