import { TENANT_TABLES } from './migrationPreflight.ts';
import { createHash } from 'node:crypto';
import { Pool, type PoolClient } from 'pg';

const EXPECTED_PROJECT_ID = 'polished-silence-80760517';
const EXPECTED_BRANCH_ID = 'br-super-forest-bbnh7sgr';
const RECOVERY_BRANCH_ID = 'br-weathered-firefly-bbpvp4pl';
const ACCOUNT_ID_PATTERN = /^fx1_[a-f0-9]{64}$/;

export function assertValidFx1AccountId(accountId: string): void {
  if (!ACCOUNT_ID_PATTERN.test(accountId)) throw new TypeError('Invalid FX1 account identifier.');
}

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

export type NeonTargetVerification = 'not_configured' | 'mismatch' | 'unavailable' | 'verified';

type NeonTargetEnvironment = NodeJS.ProcessEnv & {
  FX1_NEON_API_KEY?: string;
};

type NeonEndpoint = {
  host?: unknown;
  project_id?: unknown;
  branch_id?: unknown;
};

export async function verifyNeonTarget(
  env: NeonTargetEnvironment = process.env,
  fetcher: typeof fetch = globalThis.fetch,
): Promise<NeonTargetVerification> {
  const config = inspectNeonConfiguration(env);
  const apiKey = env.FX1_NEON_API_KEY?.trim();
  if (!config.configured || !apiKey) return 'not_configured';

  let connectionHost: string;
  try {
    connectionHost = new URL(env.FX1_NEON_DATABASE_URL || '').hostname.toLowerCase().replace('.pooler.', '.');
  } catch {
    return 'mismatch';
  }

  try {
    const url = `https://console.neon.tech/api/v2/projects/${encodeURIComponent(EXPECTED_PROJECT_ID)}/branches/${encodeURIComponent(env.FX1_NEON_BRANCH_ID || '')}/endpoints`;
    const response = await fetcher(url, {
      method: 'GET',
      headers: { Accept: 'application/json', Authorization: `Bearer ${apiKey}` },
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(5_000),
    });
    if (!response.ok) return response.status === 401 || response.status === 403 || response.status === 404
      ? 'mismatch'
      : 'unavailable';
    const payload: unknown = await response.json();
    if (typeof payload !== 'object' || payload === null || !('endpoints' in payload) || !Array.isArray(payload.endpoints)) {
      return 'unavailable';
    }
    const matchesTarget = payload.endpoints.some((value: unknown) => {
      if (typeof value !== 'object' || value === null) return false;
      const endpoint = value as NeonEndpoint;
      return endpoint.project_id === EXPECTED_PROJECT_ID &&
        endpoint.branch_id === env.FX1_NEON_BRANCH_ID &&
        typeof endpoint.host === 'string' && endpoint.host.toLowerCase().replace('.pooler.', '.') === connectionHost;
    });
    return matchesTarget ? 'verified' : 'mismatch';
  } catch {
    return 'unavailable';
  }
}

export function inspectNeonConfiguration(
  env: NodeJS.ProcessEnv = process.env,
): NeonConfiguration {
  const projectMatches = env.FX1_NEON_PROJECT_ID === EXPECTED_PROJECT_ID;
  const branchMatches = env.FX1_NEON_BRANCH_ID === EXPECTED_BRANCH_ID ||
    (env.FX1_NEON_ALLOW_RECOVERY_MIGRATION === 'true' &&
      env.FX1_NEON_BRANCH_ID === RECOVERY_BRANCH_ID);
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
let draining = false;

export function beginNeonDrain(): void {
  draining = true;
}

function assertAcquisitionAllowed(): void {
  if (draining) throw new NeonStoreUnavailableError();
}

async function acquireClient(): Promise<PoolClient> {
  // Verification and a queued pool checkout can each straddle the drain boundary.
  assertAcquisitionAllowed();
  const client = await getPool().connect();
  if (draining) {
    client.release();
    throw new NeonStoreUnavailableError();
  }
  return client;
}
let verifiedTargetCache: { key: string; state: NeonTargetVerification; expiresAt: number } | undefined;

function targetCacheKey(): string {
  const env = process.env;
  return createHash('sha256').update([
    env.FX1_NEON_PROJECT_ID || '',
    env.FX1_NEON_BRANCH_ID || '',
    env.FX1_NEON_DATABASE_URL || '',
    env.FX1_NEON_API_KEY || '',
    env.FX1_NEON_ALLOW_RECOVERY_MIGRATION || '',
  ].join('\0')).digest('hex');
}

async function verifiedRuntimeTarget(): Promise<NeonTargetVerification> {
  const key = targetCacheKey();
  const now = Date.now();
  if (verifiedTargetCache?.key === key && verifiedTargetCache.expiresAt > now) {
    return verifiedTargetCache.state;
  }
  const state = await verifyNeonTarget();
  verifiedTargetCache = { key, state, expiresAt: now + 60_000 };
  return state;
}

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

// Require the effective runtime role to be subject to forced RLS on every tenant table.
// Schema names are supplied by the server, never by a request.
export async function runtimeIsolation(client: PoolClient, schema = 'public') {
  const result = await client.query(
    `SELECT count(*)::int AS present,
            bool_and(c.relrowsecurity AND c.relforcerowsecurity AND pg_catalog.row_security_active(c.oid)) AS isolated
       FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = $1 AND c.relname = ANY($2::text[]) AND c.relkind = 'r'`,
    [schema, TENANT_TABLES]);
  const row = result.rows[0];
  if (row?.present !== TENANT_TABLES.length) return 'schema_missing';
  return row.isolated === true ? 'available' : 'unavailable';
}

export async function withAccountTransaction<T>(
  accountId: string,
  operation: (client: PoolClient) => Promise<T>,
): Promise<T> {
  assertValidFx1AccountId(accountId);
  assertAcquisitionAllowed();
  if (await verifiedRuntimeTarget() !== 'verified') throw new NeonStoreUnavailableError();
  const client = await acquireClient();
  // A failed BEGIN acknowledgment can leave the connection in an unknown state.
  let discardClient = false;
  try {
    await client.query('BEGIN');
    await client.query('SET LOCAL search_path = pg_catalog, public, pg_temp');
    if (await runtimeIsolation(client) !== 'available') throw new NeonStoreUnavailableError();
    await client.query("SELECT set_config('app.fx1_account_id', $1, true)", [accountId]);
    await client.query(
      'INSERT INTO fx1_accounts (account_id) VALUES ($1) ON CONFLICT (account_id) DO NOTHING',
      [accountId],
    );
    const result = await operation(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    try {
      await client.query('ROLLBACK');
    } catch (rollbackError) {
      discardClient = true;
      throw new AggregateError(
        [error, rollbackError],
        'Neon transaction failed and could not be rolled back.',
      );
    }
    throw error;
  } finally {
    client.release(discardClient);
  }
}

export async function checkNeonConnection(): Promise<{
  state: 'not_configured' | 'target_mismatch' | 'target_unverified' | 'available' | 'schema_missing' | 'unavailable';
}> {
  if (draining) return { state: 'unavailable' };
  const target = await verifiedRuntimeTarget();
  if (target === 'not_configured') return { state: 'not_configured' };
  if (target === 'mismatch') return { state: 'target_mismatch' };
  if (target === 'unavailable') return { state: 'target_unverified' };
  try {
    const client = await acquireClient();
    try {
      return { state: await runtimeIsolation(client) };
    } finally {
      client.release();
    }
  } catch {
    return { state: 'unavailable' };
  }
}

export async function closeNeonPool(): Promise<void> {
  beginNeonDrain();
  const currentPool = pool;
  pool = undefined;
  await currentPool?.end();
}

export const neonMigrationTarget = {
  projectId: EXPECTED_PROJECT_ID,
  branchId: EXPECTED_BRANCH_ID,
};
