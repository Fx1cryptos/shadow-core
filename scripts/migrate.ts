import 'dotenv/config';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectNeonConfiguration, neonMigrationTarget } from '../server/neonStore.ts';

const MIGRATION_VERSION = '001_learning';
const APPLY_FLAG = '--apply';

async function main(): Promise<void> {
  if (!process.argv.includes(APPLY_FLAG)) {
    console.log(`No database changes made. Pass ${APPLY_FLAG} to apply ${MIGRATION_VERSION}.`);
    return;
  }
  if (process.env.FX1_NEON_PROJECT_ID !== neonMigrationTarget.projectId ||
      process.env.FX1_NEON_BRANCH_ID !== neonMigrationTarget.branchId) {
    throw new Error('Configured Neon project or branch does not match the approved target.');
  }
  if (!inspectNeonConfiguration().configured) {
    throw new Error('Neon connection configuration is missing or does not target Neon.');
  }

  const directory = path.dirname(fileURLToPath(import.meta.url));
  const migration = await fs.readFile(path.join(directory, '..', 'server', 'migrations', `${MIGRATION_VERSION}.sql`), 'utf8');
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
      await client.query('BEGIN');
      await client.query(`
        CREATE TABLE IF NOT EXISTS fx1_schema_migrations (
          version text PRIMARY KEY,
          applied_at timestamptz NOT NULL DEFAULT now()
        )
      `);
      const applied = await client.query(
        'SELECT version FROM fx1_schema_migrations WHERE version = $1',
        [MIGRATION_VERSION],
      );
      if (applied.rowCount) {
        await client.query('ROLLBACK');
        console.log(`${MIGRATION_VERSION} is already applied; no changes made.`);
        return;
      }
      await client.query(migration);
      await client.query('INSERT INTO fx1_schema_migrations (version) VALUES ($1)', [MIGRATION_VERSION]);
      await client.query('COMMIT');
      console.log(`${MIGRATION_VERSION} applied to the configured Neon target.`);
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
