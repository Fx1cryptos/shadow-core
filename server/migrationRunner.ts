import type { PoolClient } from 'pg';

export type MigrationClient = Pick<PoolClient, 'query'>;

const MIGRATION_LOCK_KEYS = [4_616_241, 1_296_650_066] as const;

export async function withMigrationTransaction<T>(
  client: MigrationClient,
  operation: () => Promise<T>,
): Promise<T> {
  await client.query('BEGIN');
  try {
    await client.query("SET LOCAL lock_timeout = '10s'");
    await client.query('SELECT pg_advisory_xact_lock($1, $2)', [...MIGRATION_LOCK_KEYS]);
    const result = await operation();
    await client.query('COMMIT');
    return result;
  } catch (error) {
    try {
      await client.query('ROLLBACK');
    } catch (rollbackError) {
      throw new AggregateError([error, rollbackError], 'Migration transaction failed and rollback could not be confirmed.');
    }
    throw error;
  }
}
