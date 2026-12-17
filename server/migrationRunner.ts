import { MigrationSafetyError } from './migrationTarget.ts';

export interface MigrationClient {
  query(text: string, params?: readonly unknown[]): Promise<{ rows: any[]; rowCount?: number | null }>;
}

export interface MigrationTransactionOptions {
  lockTimeoutMs?: number;
  statementTimeoutMs?: number;
}

const ADVISORY_LOCK_KEYS = [4_616_241, 1_296_650_066] as const;
const JOB_LOCK_KEYS = [4_616_241, 1_296_650_067] as const;

function positiveInteger(value: number | undefined, fallback: number): number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0 ? value : fallback;
}

export async function withDeadline<T>(operation: () => Promise<T>, deadlineMs: number): Promise<T> {
  const bounded = positiveInteger(deadlineMs, 30_000);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new MigrationSafetyError(
      'MIGRATION_DEADLINE_EXCEEDED',
      'Migration execution deadline was exceeded; no migration result was confirmed.',
    )), bounded);
  });
  try {
    return await Promise.race([operation(), deadline]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Holds a session-scoped advisory lock for the whole apply operation so two jobs cannot
 * interleave migration transactions. Failure to acquire the lock fails closed immediately.
 */
export async function withMigrationJobLock<T>(
  client: MigrationClient,
  operation: () => Promise<T>,
): Promise<T> {
  let acquired = false;
  try {
    const result = await client.query('SELECT pg_try_advisory_lock($1, $2)', [...JOB_LOCK_KEYS]);
    const value = result.rows[0]?.pg_try_advisory_lock;
    if (value !== true && value !== 't') {
      throw new MigrationSafetyError(
        'MIGRATION_JOB_ALREADY_RUNNING',
        'Another migration job holds the advisory lock; no changes were made.',
      );
    }
    acquired = true;
    return await operation();
  } finally {
    if (acquired) {
      try {
        await client.query('SELECT pg_advisory_unlock($1, $2)', [...JOB_LOCK_KEYS]);
      } catch {
        throw new MigrationSafetyError(
          'MIGRATION_JOB_LOCK_UNCONFIRMED',
          'Migration job lock release could not be confirmed.',
        );
      }
    }
  }
}

export async function withMigrationTransaction<T>(
  client: MigrationClient,
  operation: () => Promise<T>,
  options: MigrationTransactionOptions = {},
): Promise<T> {
  const lockTimeoutMs = positiveInteger(options.lockTimeoutMs, 5_000);
  const statementTimeoutMs = positiveInteger(options.statementTimeoutMs, 30_000);
  await client.query('BEGIN');
  try {
    await client.query(`SET LOCAL lock_timeout = '${lockTimeoutMs}ms'`);
    await client.query(`SET LOCAL statement_timeout = '${statementTimeoutMs}ms'`);
    await client.query('SELECT pg_advisory_xact_lock($1, $2)', [...ADVISORY_LOCK_KEYS]);
    const result = await operation();
    await client.query('COMMIT');
    return result;
  } catch (error) {
    try {
      await client.query('ROLLBACK');
    } catch {
      throw new MigrationSafetyError(
        'MIGRATION_ROLLBACK_UNCONFIRMED',
        'Migration failed and rollback could not be confirmed.',
      );
    }
    if (error instanceof MigrationSafetyError) throw error;
    throw new MigrationSafetyError(
      'MIGRATION_TRANSACTION_FAILED',
      'Migration transaction failed; sensitive database details were withheld.',
    );
  }
}
