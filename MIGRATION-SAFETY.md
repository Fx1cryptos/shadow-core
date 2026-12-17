# SHADOWCORE migration safety

This document describes the source-only Phase 5 migration safeguards. No migration was applied and no database or Neon infrastructure was contacted while preparing this change.

The migration CLI deliberately does **not** load `.env`. Supply configuration through a protected process environment or secret manager. Nothing in the CLI prints connection strings, API keys, tokens, role passwords, or catalog expressions containing credentials.

## Separate operations

| Command | Meaning | Database access |
|---|---|---|
| `bun run neon:migrate:dry-run` | Verifies only the approved Neon project/branch identity through the control plane. It explicitly states that it is **not** database readiness. | None |
| `bun run neon:migrate:inspect -- --receipt-file <path>` | Full read-only preflight: target verification, migration-file checks, PostgreSQL catalog/privilege/RLS/ledger inspection, and a fresh receipt. | Read-only connection and `BEGIN TRANSACTION READ ONLY` |
| `bun run neon:migrate -- --receipt-file <path>` | Applies pending migrations only with a fresh receipt, separate approval, repeated target verification, repeated preflight, advisory locking, and a bounded deadline. | Separate read-write connection |

A successful `dry-run` can never authorize `apply`. `inspect` and `apply` are distinct operations.

## Target modes

`FX1_MIGRATION_TARGET_MODE` is mandatory. Default, production, and unknown modes are rejected. Recovery mode requires the separate `FX1_MIGRATION_RECOVERY_AUTHORIZATION=RECOVERY_INSPECTION_ONLY`; after that authorization it permits read-only `inspect` only and can never apply migrations. Its receipt records the recovery target fingerprint, which `apply` rejects.

Staging requires all of the following:

- `FX1_MIGRATION_TARGET_MODE=staging`
- `FX1_MIGRATION_ENVIRONMENT=staging`
- `FX1_MIGRATION_NONPROD_CONFIRM=I_HAVE_VERIFIED_NON_PRODUCTION`
- `FX1_MIGRATION_STAGING_BRANCH_ID` equal to a reviewed entry in `APPROVED_STAGING_TARGETS` in `server/migrationTarget.ts`
- Exact Neon project ID, branch ID, database name, and endpoint host for that entry
- Neon control-plane confirmation of branch ID, expected parent branch ID, non-primary status, and matching endpoint
- No recovery authorization flag on a staging operation

`APPROVED_STAGING_TARGETS` is intentionally empty. A dedicated staging branch must be independently verified as non-production, then added by a reviewed source change before this code will select it. The allowed entry records project, branch, parent, database name, endpoint, and `classification: 'staging'`. Target fingerprints hash these fields; credentials are never included.

## PostgreSQL read-only preflight

`server/migrationPreflight.ts` uses a dedicated connection configured with `default_transaction_read_only=on`, then issues `BEGIN TRANSACTION READ ONLY`, bounded `statement_timeout`/`lock_timeout`, catalog-only reads, and `COMMIT`. It never calls `withAccountTransaction()` and never creates or updates account records. If a query fails, it rolls back and the operation exits nonzero without a receipt.

The preflight inspects:

- Connected database identity and migration/runtime role names.
- Superuser, `BYPASSRLS`, login, and inherited role membership for both migration and runtime roles.
- Table ownership and public write grants.
- Required tenant tables, `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and `fx1_account_isolation` policy expressions.
- Runtime role effective `SELECT`, `INSERT`, `UPDATE`, and `DELETE` access.
- Migration ledger existence, required columns, versions, checksums, duplicates, unknown versions, gaps, order, and applied timestamps.
- Schema objects expected for each recorded version, detecting both missing objects and unrecorded schema changes.

Any blocking finding produces a nonzero exit code. Compatibility advisories are printed as notes but do not by themselves prove staging readiness.

## Migration ledger integrity

`server/migrationManifest.ts` pins version order and SHA-256 checksums for `001_learning` and `002_memory_governance`. Checksums are computed after normalizing CRLF to LF so Windows checkout conversion cannot invalidate a reviewed file. `inspect` verifies that the checked-in files still match those checksums and that no unexpected `.sql` files exist. `apply` repeats the check. The 002 source is byte-for-byte the reviewed recovery migration; compatibility and rollback notes are documented below instead of changing its checksum.

Ledger rows are checked against the manifest. Missing, duplicate, unknown, or out-of-order versions and checksum mismatches are blocking. A legacy ledger without a checksum column is only accepted during `apply` when `FX1_MIGRATION_CHECKSUM_BOOTSTRAP=BOOTSTRAP_FROM_PINNED_SOURCE` is explicitly set; the apply transaction adds the column and backfills checksums from the reviewed pinned source. `inspect` reports the legacy ledger as blocking until that approval is made.

## Apply safeguards

`apply` requires:

- A parseable receipt created by a successful `inspect` for the same target fingerprint and manifest fingerprint.
- Receipt age within ten minutes.
- `FX1_MIGRATION_APPLY_APPROVAL=APPLY_TO_VERIFIED_STAGING`.
- Fresh control-plane verification and a fresh full read-only preflight immediately before the write connection is opened.
- A session-scoped advisory lock for the whole job plus transaction-scoped advisory locks with `lock_timeout`, so a concurrent migration job fails closed instead of interleaving.
- A 120-second wall-clock deadline plus per-statement timeouts.
- Migrations applied one version at a time in manifest order, with the checksum recorded in the same transaction.

Errors are converted to fixed, sanitized messages. Raw driver errors and environment values are not printed.

## Migration 002 compatibility and rollback

`002_memory_governance` is additive:

- Existing `lesson`, `correction`, and `observation` rows remain valid.
- Existing source types remain valid and `owner_instruction` is added.
- `category` defaults to `general` and `deleted_at` defaults to `NULL`, so existing rows remain visible.
- The active-category index is partial on `deleted_at IS NULL`.

Important compatibility risk: an older application version that does not understand `deleted_at` can still recall a record soft-deleted by a newer version. Upgrade or fence old application versions before enabling soft deletion in a shared database. The preflight emits `MIGRATION_002_SOFT_DELETE_VISIBILITY` or `MIGRATION_002_PENDING_COMPATIBILITY` as an explicit advisory.

There is no down migration. Dropping `category` or `deleted_at` would lose governance metadata. Supported rollback is restoring a verified pre-002 snapshot/PITR point to a separate branch and validating it before use.

## Tests and known limitation

Automated coverage includes target-mode rejection, wrong project/branch/parent/database/endpoint, failed control-plane verification, overprivileged roles, missing/incorrect RLS, ledger inconsistency, checksum failures, schema mismatch, read-only query shape, receipt staleness, lock contention, deadlines, sanitized errors, and migration 002 compatibility.

`server/migrationPostgres.integration.test.ts` is skipped unless both `FX1_DISPOSABLE_POSTGRES_URL` and `FX1_MIGRATION_INTEGRATION_CONFIRM=DISPOSABLE_DATABASE_ONLY` are set. It must only be run against a disposable local PostgreSQL instance with no real user data. No disposable PostgreSQL server was available in the preparation environment, so live advisory-lock and read-only PostgreSQL behavior were not exercised here. Mocked tests do not prove live database correctness.

## Remaining external prerequisites

Before any staging apply:

1. Independently verify a dedicated non-production Neon branch, its parent, endpoint, and database name.
2. Add that reviewed target to `APPROVED_STAGING_TARGETS`.
3. Verify the migration and runtime roles are not superusers and do not bypass RLS, and confirm runtime table privileges.
4. Take and test a restorable snapshot/PITR point.
5. Inject staging-only credentials through a protected environment; never place them in source or `.env`.
6. Run `inspect`, confirm every required check passes, and preserve its fresh receipt.
7. Obtain separate apply approval and run `apply` exactly once.

No staging readiness is claimed by this source change. No migration, infrastructure change, secret change, or deployment was performed.
