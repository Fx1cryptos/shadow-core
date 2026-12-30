import {
  analyzeMigration002Compatibility,
  validateLedger,
  type LedgerRow,
  type MigrationFinding,
} from './migrationManifest.ts';
import type { ResolvedMigrationTarget } from './migrationTarget.ts';

export interface MigrationPreflightClient {
  query(text: string, params?: readonly unknown[]): Promise<{ rows: any[]; rowCount?: number | null }>;
}

export interface RoleSnapshot {
  name: string;
  hasSuperuser: boolean;
  hasBypassRls: boolean;
  canLogin: boolean;
}

export interface RelationSnapshot {
  schemaName: string;
  tableName: string;
  rlsEnabled: boolean;
  rlsForced: boolean;
  ownerName: string;
}

export interface PolicySnapshot {
  schemaName: string;
  tableName: string;
  policyName: string;
  permissive: boolean;
  command: string;
  usingExpression: string | null;
  checkExpression: string | null;
}

export interface ColumnSnapshot {
  tableName: string;
  columnName: string;
  dataType: string;
  isNullable: string;
  columnDefault: string | null;
}

export interface ConstraintSnapshot {
  tableName: string;
  constraintName: string;
  definition: string;
}

export interface IndexSnapshot {
  tableName: string;
  indexName: string;
  definition: string;
  isUnique: boolean;
}

export interface GrantSnapshot {
  tableName: string;
  grantee: string;
  privilege: string;
}

export interface EffectiveAccessSnapshot {
  roleName: string;
  tableName: string;
  canSelect: boolean;
  canInsert: boolean;
  canUpdate: boolean;
  canDelete: boolean;
}

export interface PreflightSnapshot {
  databaseName: string;
  currentRole: string;
  roles: RoleSnapshot[];
  relations: RelationSnapshot[];
  policies: PolicySnapshot[];
  columns: ColumnSnapshot[];
  constraints: ConstraintSnapshot[];
  indexes: IndexSnapshot[];
  grants: GrantSnapshot[];
  effectiveAccess: EffectiveAccessSnapshot[];
  ledger: {
    exists: boolean;
    columns: string[];
    rows: LedgerRow[];
  };
}

export interface MigrationPreflightOptions {
  expectedDatabaseName: string;
  runtimeRole: string;
  allowChecksumBootstrap?: boolean;
}

export interface MigrationPreflightResult {
  ok: boolean;
  findings: MigrationFinding[];
  appliedVersions: string[];
  nextVersion: string | null;
  databaseName: string;
}

export const TENANT_TABLES: readonly string[] = [
  'fx1_accounts',
  'fx1_devices',
  'fx1_learning_records',
  'fx1_learning_feedback',
  'fx1_learning_events',
  'fx1_brain_interactions',
];

export const VERSIONED_TENANT_TABLES: readonly { version: string; table: string }[] = [
  { version: '003_conversations', table: 'fx1_conversations' },
  { version: '003_conversations', table: 'fx1_conversation_requests' },
  { version: '003_conversations', table: 'fx1_conversation_messages' },
];

export const ALL_TENANT_TABLES: readonly string[] = [
  ...TENANT_TABLES,
  ...VERSIONED_TENANT_TABLES.map((entry) => entry.table),
];

interface RequiredObject {
  version: string;
  kind: 'table' | 'column' | 'constraint' | 'index';
  table: string;
  name: string;
}

export const REQUIRED_OBJECTS: readonly RequiredObject[] = [
  ...TENANT_TABLES.map((table) => ({ version: '001_learning', kind: 'table' as const, table, name: table })),
  ...VERSIONED_TENANT_TABLES.map(({ version, table }) => ({ version, kind: 'table' as const, table, name: table })),
  { version: '001_learning', kind: 'column', table: 'fx1_learning_records', name: 'status' },
  { version: '001_learning', kind: 'index', table: 'fx1_learning_records', name: 'fx1_learning_owner_status_idx' },
  { version: '002_memory_governance', kind: 'column', table: 'fx1_learning_records', name: 'category' },
  { version: '002_memory_governance', kind: 'column', table: 'fx1_learning_records', name: 'deleted_at' },
  { version: '002_memory_governance', kind: 'constraint', table: 'fx1_learning_records', name: 'fx1_learning_records_category_check' },
  { version: '002_memory_governance', kind: 'index', table: 'fx1_learning_records', name: 'fx1_learning_active_owner_category_idx' },
];

function finding(code: string, message: string, severity: MigrationFinding['severity'] = 'blocking'): MigrationFinding {
  return { code, message, severity };
}

function asBoolean(value: unknown): boolean {
  return value === true || value === 't' || value === 'true' || value === 1;
}

function asString(value: unknown): string {
  return typeof value === 'string' ? value : value == null ? '' : String(value);
}

const IDENTITY_SQL = `-- fx1-preflight:identity
SELECT current_database() AS database_name, current_user AS role_name, session_user AS session_name`;

const ROLES_SQL = `-- fx1-preflight:roles
WITH RECURSIVE inherited AS (
  SELECT r.oid, r.rolname, r.rolsuper, r.rolbypassrls, r.rolcanlogin AS can_login, 0 AS depth
  FROM pg_roles r WHERE r.rolname = ANY($1::text[])
  UNION ALL
  SELECT p.oid, p.rolname, p.rolsuper, p.rolbypassrls, false AS can_login, i.depth + 1
  FROM pg_auth_members m
  JOIN inherited i ON m.member = i.oid
  JOIN pg_roles p ON p.oid = m.roleid
  WHERE i.depth < 10
)
SELECT rolname,
       bool_or(rolsuper) AS has_superuser,
       bool_or(rolbypassrls) AS has_bypassrls,
       bool_or(can_login) AS can_login
FROM inherited GROUP BY rolname`;
// Inherited superuser/BYPASSRLS membership is privileged, but login ability is not inherited.

const RELATIONS_SQL = `-- fx1-preflight:relations
SELECT n.nspname AS schema_name,
       c.relname AS table_name,
       c.relrowsecurity AS rls_enabled,
       c.relforcerowsecurity AS rls_forced,
       pg_get_userbyid(c.relowner) AS owner_name
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relname = ANY($1::text[]) AND c.relkind IN ('r', 'p')`;

const POLICIES_SQL = `-- fx1-preflight:policies
SELECT n.nspname AS schema_name,
       c.relname AS table_name,
       p.polname AS policy_name,
       p.polpermissive AS permissive,
       p.polcmd AS command,
       pg_get_expr(p.polqual, p.polrelid) AS using_expression,
       pg_get_expr(p.polwithcheck, p.polrelid) AS check_expression
FROM pg_policy p
JOIN pg_class c ON c.oid = p.polrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relname = ANY($1::text[])`;

const COLUMNS_SQL = `-- fx1-preflight:columns
SELECT table_name, column_name, data_type, is_nullable, column_default
FROM information_schema.columns
WHERE table_schema = 'public' AND table_name = ANY($1::text[])`;

const CONSTRAINTS_SQL = `-- fx1-preflight:constraints
SELECT c.relname AS table_name, con.conname AS constraint_name, pg_get_constraintdef(con.oid) AS definition
FROM pg_constraint con
JOIN pg_class c ON c.oid = con.conrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relname = ANY($1::text[]) AND con.convalidated`;

const INDEXES_SQL = `-- fx1-preflight:indexes
SELECT t.relname AS table_name,
       i.relname AS index_name,
       pg_get_indexdef(idx.indexrelid) AS definition,
       idx.indisunique AS is_unique
FROM pg_index idx
JOIN pg_class t ON t.oid = idx.indrelid
JOIN pg_class i ON i.oid = idx.indexrelid
JOIN pg_namespace n ON n.oid = t.relnamespace
WHERE n.nspname = 'public' AND t.relname = ANY($1::text[]) AND idx.indisvalid`;

const GRANTS_SQL = `-- fx1-preflight:grants
SELECT table_name, grantee, privilege_type
FROM information_schema.role_table_grants
WHERE table_schema = 'public' AND table_name = ANY($1::text[])`;

const EFFECTIVE_ACCESS_SQL = `-- fx1-preflight:access
SELECT r.rolname AS role_name,
       t.relname AS table_name,
       has_table_privilege(r.oid, t.oid, 'SELECT') AS can_select,
       has_table_privilege(r.oid, t.oid, 'INSERT') AS can_insert,
       has_table_privilege(r.oid, t.oid, 'UPDATE') AS can_update,
       has_table_privilege(r.oid, t.oid, 'DELETE') AS can_delete
FROM pg_roles r
CROSS JOIN pg_class t
JOIN pg_namespace n ON n.oid = t.relnamespace
WHERE r.rolname = ANY($1::text[])
  AND t.relname = ANY($2::text[])
  AND n.nspname = 'public'
  AND t.relkind IN ('r', 'p')`;

const LEDGER_TABLE_SQL = `-- fx1-preflight:ledger-table
SELECT to_regclass('public.fx1_schema_migrations')::text AS ledger_table`;

const LEDGER_COLUMNS_SQL = `-- fx1-preflight:ledger-columns
SELECT column_name FROM information_schema.columns
WHERE table_schema = 'public' AND table_name = 'fx1_schema_migrations'`;

const LEDGER_ROWS_WITH_CHECKSUM_SQL = `-- fx1-preflight:ledger-rows
SELECT version, checksum, applied_at::text AS applied_at
FROM public.fx1_schema_migrations
ORDER BY applied_at, version`;

const LEDGER_ROWS_WITHOUT_CHECKSUM_SQL = `-- fx1-preflight:ledger-rows
SELECT version, NULL::text AS checksum, applied_at::text AS applied_at
FROM public.fx1_schema_migrations
ORDER BY applied_at, version`;

export function readOnlyPreflightStatements(): readonly string[] {
  return [
    'BEGIN TRANSACTION READ ONLY',
    "SET LOCAL statement_timeout = '5s'",
    "SET LOCAL lock_timeout = '2s'",
    IDENTITY_SQL,
    ROLES_SQL,
    RELATIONS_SQL,
    POLICIES_SQL,
    COLUMNS_SQL,
    CONSTRAINTS_SQL,
    INDEXES_SQL,
    GRANTS_SQL,
    EFFECTIVE_ACCESS_SQL,
    LEDGER_TABLE_SQL,
    LEDGER_COLUMNS_SQL,
    LEDGER_ROWS_WITH_CHECKSUM_SQL,
    'COMMIT',
  ];
}

export async function runReadOnlyPreflight(
  client: MigrationPreflightClient,
  options: { roles: readonly string[] },
): Promise<PreflightSnapshot> {
  let transactionOpen = false;
  try {
    await client.query('BEGIN TRANSACTION READ ONLY');
    transactionOpen = true;
    await client.query("SET LOCAL statement_timeout = '5s'");
    await client.query("SET LOCAL lock_timeout = '2s'");

    const identity = await client.query(IDENTITY_SQL);
    const rolesResult = await client.query(ROLES_SQL, [...options.roles]);
    const relationsResult = await client.query(RELATIONS_SQL, [...ALL_TENANT_TABLES]);
    const policiesResult = await client.query(POLICIES_SQL, [...ALL_TENANT_TABLES]);
    const columnsResult = await client.query(COLUMNS_SQL, [...ALL_TENANT_TABLES]);
    const constraintsResult = await client.query(CONSTRAINTS_SQL, [...ALL_TENANT_TABLES]);
    const indexesResult = await client.query(INDEXES_SQL, [...ALL_TENANT_TABLES]);
    const grantsResult = await client.query(GRANTS_SQL, [...ALL_TENANT_TABLES]);
    const accessResult = await client.query(EFFECTIVE_ACCESS_SQL, [...options.roles, ...ALL_TENANT_TABLES]);
    const ledgerTable = await client.query(LEDGER_TABLE_SQL);
    const ledgerExists = Boolean(ledgerTable.rows[0]?.ledger_table);
    const ledgerColumns = ledgerExists
      ? (await client.query(LEDGER_COLUMNS_SQL)).rows.map((row) => asString(row.column_name))
      : [];
    const ledgerRows = ledgerExists
      ? (await client.query(ledgerColumns.includes('checksum')
        ? LEDGER_ROWS_WITH_CHECKSUM_SQL
        : LEDGER_ROWS_WITHOUT_CHECKSUM_SQL)).rows.map((row) => ({
        version: asString(row.version),
        checksum: row.checksum == null ? null : asString(row.checksum),
        appliedAt: row.applied_at == null ? null : asString(row.applied_at),
      }))
      : [];

    await client.query('COMMIT');
    transactionOpen = false;

    return {
      databaseName: asString(identity.rows[0]?.database_name),
      currentRole: asString(identity.rows[0]?.role_name),
      roles: rolesResult.rows.map((row) => ({
        name: asString(row.rolname),
        hasSuperuser: asBoolean(row.has_superuser),
        hasBypassRls: asBoolean(row.has_bypassrls),
        canLogin: asBoolean(row.can_login),
      })),
      relations: relationsResult.rows.map((row) => ({
        schemaName: asString(row.schema_name),
        tableName: asString(row.table_name),
        rlsEnabled: asBoolean(row.rls_enabled),
        rlsForced: asBoolean(row.rls_forced),
        ownerName: asString(row.owner_name),
      })),
      policies: policiesResult.rows.map((row) => ({
        schemaName: asString(row.schema_name),
        tableName: asString(row.table_name),
        policyName: asString(row.policy_name),
        permissive: asBoolean(row.permissive),
        command: asString(row.command),
        usingExpression: row.using_expression == null ? null : asString(row.using_expression),
        checkExpression: row.check_expression == null ? null : asString(row.check_expression),
      })),
      columns: columnsResult.rows.map((row) => ({
        tableName: asString(row.table_name),
        columnName: asString(row.column_name),
        dataType: asString(row.data_type),
        isNullable: asString(row.is_nullable),
        columnDefault: row.column_default == null ? null : asString(row.column_default),
      })),
      constraints: constraintsResult.rows.map((row) => ({
        tableName: asString(row.table_name),
        constraintName: asString(row.constraint_name),
        definition: asString(row.definition),
      })),
      indexes: indexesResult.rows.map((row) => ({
        tableName: asString(row.table_name),
        indexName: asString(row.index_name),
        definition: asString(row.definition),
        isUnique: asBoolean(row.is_unique),
      })),
      grants: grantsResult.rows.map((row) => ({
        tableName: asString(row.table_name),
        grantee: asString(row.grantee),
        privilege: asString(row.privilege_type),
      })),
      effectiveAccess: accessResult.rows.map((row) => ({
        roleName: asString(row.role_name),
        tableName: asString(row.table_name),
        canSelect: asBoolean(row.can_select),
        canInsert: asBoolean(row.can_insert),
        canUpdate: asBoolean(row.can_update),
        canDelete: asBoolean(row.can_delete),
      })),
      ledger: { exists: ledgerExists, columns: ledgerColumns, rows: ledgerRows },
    };
  } catch (error) {
    if (transactionOpen) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Rollback details are deliberately withheld from callers and logs.
      }
    }
    throw error;
  }
}

function hasObject(snapshot: PreflightSnapshot, object: RequiredObject): boolean {
  switch (object.kind) {
    case 'table':
      return snapshot.relations.some((row) => row.tableName === object.table);
    case 'column':
      return snapshot.columns.some((row) => row.tableName === object.table && row.columnName === object.name);
    case 'constraint':
      return snapshot.constraints.some((row) => row.tableName === object.table && row.constraintName === object.name);
    case 'index':
      return snapshot.indexes.some((row) => row.tableName === object.table && row.indexName === object.name);
  }
}

function policyExpressionValid(expression: string | null): boolean {
  if (!expression) return false;
  const normalized = expression.toLowerCase().replace(/\s+/g, '');
  return normalized.includes('account_id') && normalized.includes("current_setting('app.fx1_account_id'");
}

export function analyzePreflightSnapshot(
  snapshot: PreflightSnapshot,
  options: MigrationPreflightOptions,
): MigrationPreflightResult {
  const findings: MigrationFinding[] = [];

  if (snapshot.databaseName !== options.expectedDatabaseName) {
    findings.push(finding('DATABASE_IDENTITY_MISMATCH', 'The connected database does not match the approved staging database.'));
  }

  const migrationRole = snapshot.roles.find((role) => role.name === snapshot.currentRole);
  const runtimeRole = snapshot.roles.find((role) => role.name === options.runtimeRole);
  if (!migrationRole) {
    findings.push(finding('MIGRATION_ROLE_UNAVAILABLE', 'The migration role privileges could not be inspected.'));
  } else {
    if (migrationRole.hasSuperuser) findings.push(finding('MIGRATION_ROLE_SUPERUSER', 'The migration role is a superuser.'));
    if (migrationRole.hasBypassRls) findings.push(finding('MIGRATION_ROLE_BYPASSRLS', 'The migration role bypasses row-level security.'));
    if (!migrationRole.canLogin) findings.push(finding('MIGRATION_ROLE_CANNOT_LOGIN', 'The migration role cannot log in.'));
  }
  if (!runtimeRole) {
    findings.push(finding('RUNTIME_ROLE_UNAVAILABLE', 'The runtime role privileges could not be inspected.'));
  } else {
    if (runtimeRole.hasSuperuser) findings.push(finding('RUNTIME_ROLE_SUPERUSER', 'The runtime role is a superuser.'));
    if (runtimeRole.hasBypassRls) findings.push(finding('RUNTIME_ROLE_BYPASSRLS', 'The runtime role bypasses row-level security.'));
    if (!runtimeRole.canLogin) findings.push(finding('RUNTIME_ROLE_CANNOT_LOGIN', 'The runtime role cannot log in.'));
  }

  for (const grant of snapshot.grants) {
    if (grant.grantee === 'public' && ['INSERT', 'UPDATE', 'DELETE'].includes(grant.privilege.toUpperCase())) {
      findings.push(finding('PUBLIC_WRITE_GRANT', `Public write privilege exists on ${grant.tableName}.`));
    }
  }

  let appliedVersions: string[] = [];
  let nextVersion: string | null = null;
  if (!snapshot.ledger.exists) {
    if (snapshot.relations.length > 0) {
      findings.push(finding('LEDGER_MISSING_WITH_SCHEMA', 'Schema objects exist without a migration ledger.'));
    } else {
      findings.push(finding('LEDGER_ABSENT_FRESH_DATABASE', 'No migration ledger exists on this database.', 'advisory'));
    }
  } else {
    if (!snapshot.ledger.columns.includes('version') || !snapshot.ledger.columns.includes('applied_at')) {
      findings.push(finding('LEDGER_COLUMNS_INVALID', 'The migration ledger does not have the required version columns.'));
    } else {
      const ledger = validateLedger(snapshot.ledger.rows, {
        allowChecksumBootstrap: options.allowChecksumBootstrap === true,
      });
      findings.push(...ledger.findings);
      appliedVersions = ledger.appliedVersions;
      nextVersion = ledger.nextVersion;
    }
  }

  for (const object of REQUIRED_OBJECTS) {
    const present = hasObject(snapshot, object);
    const applied = appliedVersions.includes(object.version);
    if (applied && !present) {
      findings.push(finding('SCHEMA_HISTORY_MISMATCH', `Migration ${object.version} is recorded but ${object.name} is absent.`));
    }
    if (!applied && present && snapshot.ledger.exists) {
      findings.push(finding('SCHEMA_HISTORY_MISMATCH', `Schema object ${object.name} exists without its migration being recorded.`));
    }
  }

  const requiredTenantTables = [
    ...TENANT_TABLES,
    ...VERSIONED_TENANT_TABLES.filter((entry) => appliedVersions.includes(entry.version)).map((entry) => entry.table),
  ];
  const privilegedOwners = new Set(snapshot.roles.filter((role) => role.hasSuperuser || role.hasBypassRls).map((role) => role.name));
  for (const table of requiredTenantTables) {
    const relation = snapshot.relations.find((row) => row.tableName === table);
    if (!relation) {
      findings.push(finding('TENANT_TABLE_MISSING', `Required account-scoped table ${table} is missing.`));
      continue;
    }
    if (!relation.rlsEnabled) findings.push(finding('RLS_NOT_ENABLED', `Row-level security is not enabled on ${table}.`));
    if (!relation.rlsForced) findings.push(finding('FORCE_RLS_MISSING', `FORCE ROW LEVEL SECURITY is not active on ${table}.`));
    if (privilegedOwners.has(relation.ownerName)) {
      findings.push(finding('TABLE_OWNER_OVERPRIVILEGED', `Table ${table} is owned by a role that bypasses RLS.`));
    }

    const policy = snapshot.policies.find((row) => row.tableName === table && row.policyName === 'fx1_account_isolation');
    if (!policy) {
      findings.push(finding('RLS_POLICY_MISSING', `Account-isolation policy is missing on ${table}.`));
    } else if (
      !policy.permissive ||
      !(policy.command === 'ALL' || policy.command === '*') ||
      !policyExpressionValid(policy.usingExpression) ||
      !policyExpressionValid(policy.checkExpression)
    ) {
      findings.push(finding('RLS_POLICY_INCORRECT', `Account-isolation policy on ${table} is not correctly scoped.`));
    }

    const access = snapshot.effectiveAccess.find((row) => row.roleName === options.runtimeRole && row.tableName === table);
    if (!access || !access.canSelect || !access.canInsert || !access.canUpdate || !access.canDelete) {
      findings.push(finding('RUNTIME_TABLE_PRIVILEGE_MISSING', `Runtime role lacks required access to ${table}.`));
    }
  }

  findings.push(...analyzeMigration002Compatibility(appliedVersions));

  return {
    ok: !findings.some((entry) => entry.severity === 'blocking'),
    findings,
    appliedVersions,
    nextVersion,
    databaseName: snapshot.databaseName,
  };
}

export function preflightForTarget(
  snapshot: PreflightSnapshot,
  target: ResolvedMigrationTarget,
  options: { runtimeRole: string; allowChecksumBootstrap?: boolean },
): MigrationPreflightResult {
  return analyzePreflightSnapshot(snapshot, {
    expectedDatabaseName: target.databaseName,
    runtimeRole: options.runtimeRole,
    allowChecksumBootstrap: options.allowChecksumBootstrap,
  });
}
