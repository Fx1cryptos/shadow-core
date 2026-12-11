import { Pool, type PoolClient } from 'pg';

const EXPECTED_PROJECT_ID = 'polished-silence-80760517';
const EXPECTED_BRANCH_ID = 'br-super-forest-bbnh7sgr';
const ACCOUNT_ID_PATTERN = /^fx1_[a-f0-9]{64}$/;

export class NeonStoreUnavailableError extends Error {
  constructor() {
    super('Neon learning storage is not configured or unavailable.');
    this.name = 'NeonStoreUnavailableError';
  }
}

export interface NeonConfiguration {
  configured: boolean;
  projectMatches: boolean;
  branchMatches: boolean;
  neonHost: boolean;
}

export function inspectNeonConfiguration(
  env: NodeJS.ProcessEnv = process.env,
): NeonConfiguration {
  const projectMatches = env.FX1_NEON_PROJECT_ID === EXPECTED_PROJECT_ID;
  const branchMatches = env.FX1_NEON_BRANCH_ID === EXPECTED_BRANCH_ID;
  let neonHost = false;
  try {
    const url = new URL(env.FX1_NEON_DATABASE_URL || '');
    neonHost = (url.protocol === 'postgres:' || url.protocol === 'postgresql:') &&
      url.hostname.toLowerCase().endsWith('.neon.tech') &&
      Boolean(url.username && url.password);
  } catch {
    neonHost = false;
  }
  return {
    configured: projectMatches && branchMatches && neonHost,
    projectMatches,
    branchMatches,
    neonHost,
  };
}

let pool: Pool | undefined;

function getPool(): Pool {
  if (pool) return pool;
  const config = inspectNeonConfiguration();
  if (!config.configured) throw new NeonStoreUnavailableError();

  pool = new Pool({
    connectionString: process.env.FX1_NEON_DATABASE_URL,
    ssl: { rejectUnauthorized: true },
    max: 5,
    connectionTimeoutMillis: 3_000,
    statement_timeout: 3_000,
    idleTimeoutMillis: 30_000,
    application_name: 'fx1-shadowcore',
  });
  pool.on('error', () => {
    console.error('SHADOWCORE Neon idle connection failed; connection details withheld.');
  });
  return pool;
}

export async function withAccountTransaction<T>(
  accountId: string,
  operation: (client: PoolClient) => Promise<T>,
): Promise<T> {
  if (!ACCOUNT_ID_PATTERN.test(accountId)) throw new TypeError('Invalid FX1 account identifier.');
  const client = await getPool().connect();
  let transactionOpen = false;
  try {
    await client.query('BEGIN');
    transactionOpen = true;
    await client.query("SELECT set_config('app.fx1_account_id', $1, true)", [accountId]);
    await client.query(
      'INSERT INTO fx1_accounts (account_id) VALUES ($1) ON CONFLICT (account_id) DO NOTHING',
      [accountId],
    );
    const result = await operation(client);
    await client.query('COMMIT');
    transactionOpen = false;
    return result;
  } catch (error) {
    if (transactionOpen) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackError) {
        throw new AggregateError(
          [error, rollbackError],
          'Neon transaction failed and could not be rolled back.',
        );
      }
    }
    throw error;
  } finally {
    client.release();
  }
}

export async function checkNeonConnection(): Promise<{
  state: 'not_configured' | 'available' | 'unavailable';
}> {
  if (!inspectNeonConfiguration().configured) return { state: 'not_configured' };
  try {
    const client = await getPool().connect();
    try {
      await client.query('SELECT 1');
    } finally {
      client.release();
    }
    return { state: 'available' };
  } catch {
    return { state: 'unavailable' };
  }
}

export async function closeNeonPool(): Promise<void> {
  const currentPool = pool;
  pool = undefined;
  await currentPool?.end();
}

export const neonMigrationTarget = {
  projectId: EXPECTED_PROJECT_ID,
  branchId: EXPECTED_BRANCH_ID,
};
