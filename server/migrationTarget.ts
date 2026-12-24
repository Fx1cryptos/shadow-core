import { createHash } from 'node:crypto';
import type { MigrationFinding } from './migrationManifest.ts';

export type MigrationTargetMode = 'staging' | 'recovery' | 'default' | 'production';
export type MigrationTargetClassification = 'staging' | 'recovery';

export interface ApprovedStagingTarget {
  projectId: string;
  branchId: string;
  parentBranchId: string;
  databaseName: string;
  endpointHost: string;
  classification: 'staging';
}

/**
 * Empty by design. A dedicated staging branch must be reviewed and added here with its
 * parent, database name, and endpoint before SHADOWCORE will select it.
 */
export const APPROVED_STAGING_TARGETS: readonly ApprovedStagingTarget[] = [];

export const DEFAULT_PROJECT_ID = 'polished-silence-80760517';
export const DEFAULT_BRANCH_ID = 'br-super-forest-bbnh7sgr';
export const RECOVERY_BRANCH_ID = 'br-weathered-firefly-bbpvp4pl';
export const STAGING_NONPROD_CONFIRM = 'I_HAVE_VERIFIED_NON_PRODUCTION';
export const APPLY_APPROVAL_PHRASE = 'APPLY_TO_VERIFIED_STAGING';

export interface ResolvedMigrationTarget {
  mode: 'staging' | 'recovery';
  classification: MigrationTargetClassification;
  projectId: string;
  branchId: string;
  parentBranchId: string;
  databaseName: string;
  endpointHost: string;
  applyAllowed: boolean;
}

export interface MigrationTargetResolution {
  ok: boolean;
  target?: ResolvedMigrationTarget;
  findings: MigrationFinding[];
}

export interface ControlPlaneBranchSnapshot {
  id?: unknown;
  parent_id?: unknown;
  primary?: unknown;
  name?: unknown;
}

export interface ControlPlaneEndpointSnapshot {
  project_id?: unknown;
  branch_id?: unknown;
  host?: unknown;
}

export interface ControlPlaneTargetSnapshot {
  branch: ControlPlaneBranchSnapshot;
  endpoints: ControlPlaneEndpointSnapshot[];
}

export interface MigrationTargetVerification {
  verified: boolean;
  findings: MigrationFinding[];
  snapshot?: ControlPlaneTargetSnapshot;
}

export class MigrationSafetyError extends Error {
  readonly code: string;
  readonly publicMessage: string;

  constructor(code: string, publicMessage: string) {
    super(publicMessage);
    this.name = 'MigrationSafetyError';
    this.code = code;
    this.publicMessage = publicMessage;
  }
}

function blocking(code: string, message: string): MigrationFinding {
  return { code, message, severity: 'blocking' };
}

export function targetFingerprint(target: ResolvedMigrationTarget): string {
  return createHash('sha256').update(JSON.stringify({
    mode: target.mode,
    classification: target.classification,
    projectId: target.projectId,
    branchId: target.branchId,
    parentBranchId: target.parentBranchId,
    databaseName: target.databaseName,
    endpointHost: target.endpointHost,
  })).digest('hex');
}

function parseDatabaseIdentity(url: string | undefined): { databaseName: string; hostname: string; usable: boolean } {
  if (!url) return { databaseName: '', hostname: '', usable: false };
  try {
    const parsed = new URL(url);
    const protocol = parsed.protocol.toLowerCase();
    const databaseName = decodeURIComponent(parsed.pathname.replace(/^\//, ''));
    return {
      databaseName,
      hostname: parsed.hostname.toLowerCase(),
      usable: (protocol === 'postgres:' || protocol === 'postgresql:') && Boolean(databaseName),
    };
  } catch {
    return { databaseName: '', hostname: '', usable: false };
  }
}

export function resolveMigrationTarget(
  env: NodeJS.ProcessEnv = process.env,
  approvedTargets: readonly ApprovedStagingTarget[] = APPROVED_STAGING_TARGETS,
): MigrationTargetResolution {
  const findings: MigrationFinding[] = [];
  const mode = env.FX1_MIGRATION_TARGET_MODE?.trim() || '';

  if (!mode) {
    return {
      ok: false,
      findings: [blocking('MIGRATION_MODE_REQUIRED', 'An explicit migration target mode is required.')],
    };
  }

  if (mode === 'default' || mode === 'production') {
    return {
      ok: false,
      findings: [blocking(
        mode === 'default' ? 'DEFAULT_TARGET_NOT_ALLOWED' : 'PRODUCTION_TARGET_NOT_ALLOWED',
        'Default and production database targets are not eligible for SHADOWCORE migrations.',
      )],
    };
  }

  if (mode === 'recovery') {
    if (env.FX1_MIGRATION_RECOVERY_AUTHORIZATION !== 'RECOVERY_INSPECTION_ONLY') {
      return {
        ok: false,
        findings: [blocking('RECOVERY_TARGET_NOT_AUTHORIZED', 'Recovery targets require separate inspection-only authorization.')],
      };
    }
    const connection = parseDatabaseIdentity(env.FX1_NEON_DATABASE_URL);
    if (!connection.usable) {
      findings.push(blocking('DATABASE_URL_INVALID', 'The configured PostgreSQL connection identity could not be validated.'));
    }
    const target: ResolvedMigrationTarget = {
      mode: 'recovery',
      classification: 'recovery',
      projectId: DEFAULT_PROJECT_ID,
      branchId: RECOVERY_BRANCH_ID,
      parentBranchId: '',
      databaseName: connection.databaseName,
      endpointHost: connection.hostname,
      applyAllowed: false,
    };
    if (env.FX1_NEON_PROJECT_ID !== target.projectId || env.FX1_NEON_BRANCH_ID !== target.branchId) {
      findings.push(blocking('RECOVERY_TARGET_IDENTITY_MISMATCH', 'Configured recovery project or branch identity does not match the pinned recovery target.'));
    }
    return { ok: findings.length === 0, target, findings };
  }

  if (mode !== 'staging') {
    return {
      ok: false,
      findings: [blocking('UNKNOWN_TARGET_MODE', 'Unknown migration target mode.')],
    };
  }

  if (env.FX1_MIGRATION_ENVIRONMENT !== 'staging') {
    findings.push(blocking('STAGING_ENVIRONMENT_REQUIRED', 'Staging migration operations require an explicit staging environment.'));
  }
  if (env.FX1_MIGRATION_NONPROD_CONFIRM !== STAGING_NONPROD_CONFIRM) {
    findings.push(blocking('NONPRODUCTION_CONFIRMATION_REQUIRED', 'A verified non-production confirmation is required.'));
  }
  if (env.FX1_NEON_ALLOW_RECOVERY_MIGRATION === 'true') {
    findings.push(blocking('RECOVERY_FLAG_ON_STAGING_TARGET', 'Recovery migration authorization cannot be combined with a staging target.'));
  }

  const branchId = env.FX1_MIGRATION_STAGING_BRANCH_ID?.trim() || '';
  const approved = approvedTargets.find((entry) => entry.branchId === branchId);
  if (!approved) {
    findings.push(blocking('STAGING_TARGET_NOT_APPROVED', 'The selected staging branch is not in the reviewed target allowlist.'));
    return { ok: false, findings };
  }

  const connection = parseDatabaseIdentity(env.FX1_NEON_DATABASE_URL);
  if (!connection.usable) {
    findings.push(blocking('DATABASE_URL_INVALID', 'The configured PostgreSQL connection identity could not be validated.'));
  }
  if (env.FX1_NEON_PROJECT_ID !== approved.projectId) {
    findings.push(blocking('STAGING_PROJECT_MISMATCH', 'The configured Neon project does not match the approved staging target.'));
  }
  if (env.FX1_NEON_BRANCH_ID !== approved.branchId) {
    findings.push(blocking('STAGING_BRANCH_MISMATCH', 'The configured Neon branch does not match the approved staging target.'));
  }
  if (connection.databaseName !== approved.databaseName) {
    findings.push(blocking('STAGING_DATABASE_MISMATCH', 'The connection database does not match the approved staging target.'));
  }
  if (connection.hostname.replace('.pooler.', '.') !== approved.endpointHost.replace('.pooler.', '.')) {
    findings.push(blocking('STAGING_ENDPOINT_MISMATCH', 'The connection endpoint does not match the approved staging target.'));
  }

  const target: ResolvedMigrationTarget = {
    mode: 'staging',
    classification: 'staging',
    projectId: approved.projectId,
    branchId: approved.branchId,
    parentBranchId: approved.parentBranchId,
    databaseName: approved.databaseName,
    endpointHost: approved.endpointHost,
    applyAllowed: true,
  };
  return { ok: findings.length === 0, target, findings };
}

export async function verifyMigrationTarget(
  target: ResolvedMigrationTarget,
  apiKey: string,
  fetcher: typeof fetch = globalThis.fetch,
): Promise<MigrationTargetVerification> {
  if (!apiKey.trim()) {
    return {
      verified: false,
      findings: [blocking('CONTROL_PLANE_CREDENTIAL_MISSING', 'Neon control-plane verification credentials are missing.')],
    };
  }

  const findings: MigrationFinding[] = [];
  const base = `https://console.neon.tech/api/v2/projects/${encodeURIComponent(target.projectId)}`;
  const headers = { Accept: 'application/json', Authorization: `Bearer ${apiKey}` };
  const requestInit: RequestInit = { method: 'GET', headers, cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(5_000) };

  let branch: ControlPlaneBranchSnapshot = {};
  let endpoints: ControlPlaneEndpointSnapshot[] = [];
  try {
    const branchResponse = await fetcher(`${base}/branches/${encodeURIComponent(target.branchId)}`, requestInit);
    if (!branchResponse.ok) {
      return {
        verified: false,
        findings: [blocking(
          branchResponse.status === 404 ? 'STAGING_BRANCH_NOT_FOUND' : 'CONTROL_PLANE_UNAVAILABLE',
          'Neon control-plane branch verification failed.',
        )],
      };
    }
    const payload: unknown = await branchResponse.json();
    if (!payload || typeof payload !== 'object') throw new Error('invalid branch response');
    branch = payload as ControlPlaneBranchSnapshot;
  } catch {
    return {
      verified: false,
      findings: [blocking('CONTROL_PLANE_UNAVAILABLE', 'Neon control-plane branch verification could not be completed.')],
    };
  }

  try {
    const endpointResponse = await fetcher(`${base}/branches/${encodeURIComponent(target.branchId)}/endpoints`, requestInit);
    if (!endpointResponse.ok) {
      return {
        verified: false,
        findings: [blocking('CONTROL_PLANE_UNAVAILABLE', 'Neon control-plane endpoint verification failed.')],
      };
    }
    const payload: unknown = await endpointResponse.json();
    if (!payload || typeof payload !== 'object' || !('endpoints' in payload) || !Array.isArray(payload.endpoints)) {
      return {
        verified: false,
        findings: [blocking('CONTROL_PLANE_RESPONSE_INVALID', 'Neon control-plane endpoint response was invalid.')],
      };
    }
    endpoints = payload.endpoints as ControlPlaneEndpointSnapshot[];
  } catch {
    return {
      verified: false,
      findings: [blocking('CONTROL_PLANE_UNAVAILABLE', 'Neon control-plane endpoint verification could not be completed.')],
    };
  }

  if (branch.id !== target.branchId) {
    findings.push(blocking('BRANCH_IDENTITY_MISMATCH', 'Neon returned a branch identity that does not match the approved target.'));
  }
  if (target.mode === 'staging' && target.parentBranchId && branch.parent_id !== target.parentBranchId) {
    findings.push(blocking('BRANCH_PARENT_MISMATCH', 'Neon returned a branch parent that does not match the approved staging lineage.'));
  }
  if (branch.primary !== false) {
    findings.push(blocking('BRANCH_IS_PRIMARY', 'The target branch is primary and cannot be treated as a non-production branch.'));
  }
  if (typeof branch.name === 'string' && /(prod|production)/i.test(branch.name)) {
    findings.push(blocking('PRODUCTION_BRANCH_LABEL', 'The target branch is labelled production and must not be inspected or migrated as non-production.'));
  }
  if (target.classification !== 'staging' && target.classification !== 'recovery') {
    findings.push(blocking('UNCLASSIFIED_MIGRATION_TARGET', 'Only classified staging or authorized recovery targets can pass verification.'));
  }

  const endpointMatches = endpoints.some((endpoint) => endpoint.project_id === target.projectId &&
    endpoint.branch_id === target.branchId &&
    typeof endpoint.host === 'string' &&
    endpoint.host.toLowerCase().replace('.pooler.', '.') === target.endpointHost.replace('.pooler.', '.'));
  if (!endpointMatches) {
    findings.push(blocking('ENDPOINT_IDENTITY_MISMATCH', 'Neon returned no endpoint matching the approved project, branch, and host.'));
  }

  return {
    verified: findings.length === 0,
    findings,
    snapshot: { branch, endpoints },
  };
}

export function sanitizeMigrationError(error: unknown, fallbackCode: string): MigrationFinding {
  if (error instanceof MigrationSafetyError) {
    return { code: error.code, message: error.publicMessage, severity: 'blocking' };
  }
  return {
    code: fallbackCode,
    message: 'Migration operation failed; sensitive details were withheld.',
    severity: 'blocking',
  };
}
