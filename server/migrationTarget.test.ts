import assert from 'node:assert/strict';
import test from 'node:test';
import {
  APPLY_APPROVAL_PHRASE,
  APPROVED_STAGING_TARGETS,
  DEFAULT_BRANCH_ID,
  DEFAULT_PROJECT_ID,
  RECOVERY_BRANCH_ID,
  sanitizeMigrationError,
  STAGING_NONPROD_CONFIRM,
  resolveMigrationTarget,
  targetFingerprint,
  verifyMigrationTarget,
  type ApprovedStagingTarget,
} from './migrationTarget.ts';

const approved: ApprovedStagingTarget = {
  projectId: DEFAULT_PROJECT_ID,
  branchId: 'br-approved-staging',
  parentBranchId: 'br-approved-parent',
  databaseName: 'fx1_staging',
  endpointHost: 'ep-staging.neon.tech',
  classification: 'staging',
};

function stagingEnv(overrides: Record<string, string> = {}): NodeJS.ProcessEnv {
  return {
    FX1_MIGRATION_TARGET_MODE: 'staging',
    FX1_MIGRATION_ENVIRONMENT: 'staging',
    FX1_MIGRATION_NONPROD_CONFIRM: STAGING_NONPROD_CONFIRM,
    FX1_MIGRATION_STAGING_BRANCH_ID: approved.branchId,
    FX1_NEON_PROJECT_ID: approved.projectId,
    FX1_NEON_BRANCH_ID: approved.branchId,
    FX1_NEON_DATABASE_URL: 'postgresql://synthetic_user@ep-staging.neon.tech/fx1_staging',
    ...overrides,
  };
}

function codes(findings: readonly { code: string }[]): string[] {
  return findings.map((entry) => entry.code);
}

test('migration target mode is explicit and rejects production, default, and unknown modes', () => {
  assert.ok(codes(resolveMigrationTarget({}).findings).includes('MIGRATION_MODE_REQUIRED'));
  assert.ok(codes(resolveMigrationTarget({ FX1_MIGRATION_TARGET_MODE: 'default' }).findings).includes('DEFAULT_TARGET_NOT_ALLOWED'));
  assert.ok(codes(resolveMigrationTarget({ FX1_MIGRATION_TARGET_MODE: 'production' }).findings).includes('PRODUCTION_TARGET_NOT_ALLOWED'));
  assert.ok(codes(resolveMigrationTarget({ FX1_MIGRATION_TARGET_MODE: 'local' }).findings).includes('UNKNOWN_TARGET_MODE'));
  assert.deepEqual(APPROVED_STAGING_TARGETS, []);
});

test('staging mode requires reviewed allowlisting, confirmation, and exact project, branch, database, and endpoint', () => {
  const unapproved = resolveMigrationTarget(stagingEnv());
  assert.equal(unapproved.ok, false);
  assert.ok(codes(unapproved.findings).includes('STAGING_TARGET_NOT_APPROVED'));

  const valid = resolveMigrationTarget(stagingEnv(), [approved]);
  assert.equal(valid.ok, true);
  assert.equal(valid.target?.applyAllowed, true);
  assert.equal(valid.target?.parentBranchId, approved.parentBranchId);

  const wrongProject = resolveMigrationTarget(stagingEnv({ FX1_NEON_PROJECT_ID: 'other-project' }), [approved]);
  assert.ok(codes(wrongProject.findings).includes('STAGING_PROJECT_MISMATCH'));
  const wrongBranch = resolveMigrationTarget(stagingEnv({ FX1_NEON_BRANCH_ID: 'br-unknown' }), [approved]);
  assert.ok(codes(wrongBranch.findings).includes('STAGING_BRANCH_MISMATCH'));
  const wrongDatabase = resolveMigrationTarget(stagingEnv({ FX1_NEON_DATABASE_URL: 'postgresql://synthetic_user@ep-staging.neon.tech/otherdb' }), [approved]);
  assert.ok(codes(wrongDatabase.findings).includes('STAGING_DATABASE_MISMATCH'));
  const wrongEndpoint = resolveMigrationTarget(stagingEnv({ FX1_NEON_DATABASE_URL: 'postgresql://synthetic_user@ep-other.neon.tech/fx1_staging' }), [approved]);
  assert.ok(codes(wrongEndpoint.findings).includes('STAGING_ENDPOINT_MISMATCH'));
  const missingConfirm = resolveMigrationTarget(stagingEnv({ FX1_MIGRATION_NONPROD_CONFIRM: '' }), [approved]);
  assert.ok(codes(missingConfirm.findings).includes('NONPRODUCTION_CONFIRMATION_REQUIRED'));
  const recoveryFlag = resolveMigrationTarget(stagingEnv({ FX1_NEON_ALLOW_RECOVERY_MIGRATION: 'true' }), [approved]);
  assert.ok(codes(recoveryFlag.findings).includes('RECOVERY_FLAG_ON_STAGING_TARGET'));
});

test('recovery target is inspection-only and needs separate authorization', async () => {
  const unauthorized = resolveMigrationTarget({
    FX1_MIGRATION_TARGET_MODE: 'recovery',
    FX1_NEON_PROJECT_ID: DEFAULT_PROJECT_ID,
    FX1_NEON_BRANCH_ID: RECOVERY_BRANCH_ID,
  });
  assert.ok(codes(unauthorized.findings).includes('RECOVERY_TARGET_NOT_AUTHORIZED'));

  const env = {
    FX1_MIGRATION_TARGET_MODE: 'recovery',
    FX1_MIGRATION_RECOVERY_AUTHORIZATION: 'RECOVERY_INSPECTION_ONLY',
    FX1_NEON_PROJECT_ID: DEFAULT_PROJECT_ID,
    FX1_NEON_BRANCH_ID: RECOVERY_BRANCH_ID,
    FX1_NEON_DATABASE_URL: 'postgresql://synthetic_user@ep-recovery.neon.tech/fx1_recovery',
  };
  const authorized = resolveMigrationTarget(env);
  assert.equal(authorized.ok, true);
  assert.equal(authorized.target?.applyAllowed, false);
  assert.equal(authorized.target?.databaseName, 'fx1_recovery');
  assert.equal(authorized.target?.endpointHost, 'ep-recovery.neon.tech');

  const fetcher: typeof fetch = async (input) => {
    if (String(input).endsWith('/endpoints')) {
      return new Response(JSON.stringify({
        endpoints: [{
          project_id: DEFAULT_PROJECT_ID,
          branch_id: RECOVERY_BRANCH_ID,
          host: 'ep-recovery.neon.tech',
        }],
      }), { status: 200 });
    }
    return new Response(JSON.stringify({
      id: RECOVERY_BRANCH_ID,
      primary: false,
      name: 'recovery-inspection',
    }), { status: 200 });
  };
  const verification = await verifyMigrationTarget(authorized.target!, 'synthetic-key', fetcher);
  assert.equal(verification.verified, true, JSON.stringify(verification.findings));
});

test('control-plane verification checks parentage, primary status, classification, and endpoint', async () => {
  const target = resolveMigrationTarget(stagingEnv(), [approved]).target!;
  const branch = { id: approved.branchId, parent_id: approved.parentBranchId, primary: false, name: 'fx1-staging' };
  const endpoints = [{ project_id: approved.projectId, branch_id: approved.branchId, host: approved.endpointHost }];
  const endpointsResponse = (): Promise<Response> => Promise.resolve(
    new Response(JSON.stringify({ endpoints }), { status: 200 }),
  );
  const branchFetcher: typeof fetch = async (input) => {
    if (String(input).endsWith('/endpoints')) return endpointsResponse();
    return new Response(JSON.stringify(branch), { status: 200 });
  };
  assert.equal((await verifyMigrationTarget(target, 'synthetic-key', branchFetcher)).verified, true);

  const wrongParent: typeof fetch = async (input) => String(input).endsWith('/endpoints')
    ? endpointsResponse()
    : new Response(JSON.stringify({ ...branch, parent_id: 'br-production' }), { status: 200 });
  assert.ok(codes((await verifyMigrationTarget(target, 'synthetic-key', wrongParent)).findings).includes('BRANCH_PARENT_MISMATCH'));

  const primary: typeof fetch = async (input) => String(input).endsWith('/endpoints')
    ? endpointsResponse()
    : new Response(JSON.stringify({ ...branch, primary: true }), { status: 200 });
  assert.ok(codes((await verifyMigrationTarget(target, 'synthetic-key', primary)).findings).includes('BRANCH_IS_PRIMARY'));

  const productionLabel: typeof fetch = async (input) => String(input).endsWith('/endpoints')
    ? endpointsResponse()
    : new Response(JSON.stringify({ ...branch, name: 'production' }), { status: 200 });
  assert.ok(codes((await verifyMigrationTarget(target, 'synthetic-key', productionLabel)).findings).includes('PRODUCTION_BRANCH_LABEL'));

  const wrongEndpoint: typeof fetch = async (input) => String(input).endsWith('/endpoints')
    ? new Response(JSON.stringify({ endpoints: [{ ...endpoints[0], host: 'ep-other.neon.tech' }] }), { status: 200 })
    : new Response(JSON.stringify(branch), { status: 200 });
  assert.ok(codes((await verifyMigrationTarget(target, 'synthetic-key', wrongEndpoint)).findings).includes('ENDPOINT_IDENTITY_MISMATCH'));

  const failedControlPlane: typeof fetch = async () => new Response('unavailable', { status: 503 });
  assert.ok(codes((await verifyMigrationTarget(target, 'synthetic-key', failedControlPlane)).findings).includes('CONTROL_PLANE_UNAVAILABLE'));
  assert.ok(codes((await verifyMigrationTarget(target, '', branchFetcher)).findings).includes('CONTROL_PLANE_CREDENTIAL_MISSING'));
});

test('target fingerprint is stable and excludes credentials', () => {
  const target = resolveMigrationTarget(stagingEnv(), [approved]).target!;
  assert.equal(targetFingerprint(target), targetFingerprint(target));
  assert.doesNotMatch(targetFingerprint(target), /synthetic|neon|postgresql/i);
  assert.equal(APPLY_APPROVAL_PHRASE, 'APPLY_TO_VERIFIED_STAGING');
});

test('sanitized errors never repeat attacker-supplied secret text', () => {
  const finding = sanitizeMigrationError(new Error('token=super-secret-value'), 'MIGRATION_OPERATION_FAILED');
  assert.equal(finding.code, 'MIGRATION_OPERATION_FAILED');
  assert.doesNotMatch(finding.message, /super-secret-value|token=/i);
});
