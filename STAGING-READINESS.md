# FX1 staging readiness: SHADOWCORE + WHITE HACKER

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:ecd74894fa7faae1eae3332f48d4fbbed146aca1440a90767bdbf47a5c022d83 -->

This is a preparation guide only. No Neon resource or runtime configuration was changed, and no migration was applied. Do not put real credentials in this file.

> **After reconciling PR #12 with main:** MIGRATION-SAFETY.md supersedes the historical commands and target assumptions below. Apply uses the manifest and checksum ledger, an approved staging target, a fresh read-only preflight receipt, an apply approval, a job-wide advisory lock and per-transaction timeouts. Run bun run neon:migrate:inspect --receipt-file .\staging-preflight-receipt.json to create the receipt, then run bun run neon:migrate --receipt-file .\staging-preflight-receipt.json only after separately verifying and approving the non-production staging target.
>
> The signed learning snapshot remains privacy-filtered. An enrolled device does not gain account-wide access to private conversations or metadata. Irreversible knowledge deletion requires the separate HEART learning:delete grant; review permission alone is insufficient. Proposed instructions are never trusted until approved; approved instructions are passed to BRAIN as preferences only, not authorization. Deleting an approved revision does not reintroduce its predecessor. Schema 001 remains compatible with existing general-category proposals and reads; instructions, custom categories, and deletion require the unchanged migration 002.
>
> A signed request for generative inference returns 503 when only deterministic fallback is available. Existing clients that explicitly select `preferredProvider: "deterministic"` still receive a labeled deterministic response; do not use that path as evidence of generative staging acceptance.


<!-- /coderabbit-ai-generated:v1 -->

## Database identity and current readiness

The checked-in data layer is PostgreSQL through `pg` and is explicitly Neon-specific: runtime variables are `FX1_NEON_*`, startup calls the Neon v2 control-plane API, and it requires the database host to match the Neon endpoint returned for the configured project and branch. No Supabase adapter/configuration was found.

Source-pinned target: project `polished-silence-80760517`, branch `br-super-forest-bbnh7sgr`. A special recovery branch `br-weathered-firefly-bbpvp4pl` is permitted only with `FX1_NEON_ALLOW_RECOVERY_MIGRATION=true`. These IDs do not establish that either branch is non-production. The current process environment had no database URL, Neon API key, project ID, or branch ID, so live branch names, isolation, role privileges, and migration history remain unverified. There is no connected Neon management integration in this workspace.

The migration-history table is `public.fx1_schema_migrations`. Its state cannot be inferred from Git or the local migration files. The runner records `001_learning` and `002_memory_governance` separately. The dry-run verifies the source-pinned Neon project/branch/endpoint but does not inspect the live migration history or prove that the target is non-production.

## Proposed Neon staging branch plan (not executed)

No Neon resource-management plugin is connected, and the control-plane credential is absent, so I could not enumerate branch names, parent IDs, primary status, or data. The source-pinned branch is not proven to be staging. If Neon inspection confirms no empty staging branch exists, propose a branch named `fx1-ai-mind-staging-2026-12-15` inside project `polished-silence-80760517`, created only from an empty/schema-only non-production parent. A Neon branch created from production may copy production data; do not use that parent unless data is first scrubbed and verified. If no safe parent exists, propose a separate staging Neon project instead.

Before creation approval, identify the parent and confirm it contains no production data. After an owner-approved creation, verify the returned project ID, branch ID, endpoint host, parent ID, and non-primary status in Neon; use staging-only database and API keys. The source allowlist change would be limited to adding the returned staging branch ID as a separate explicit staging target in `server/neonStore.ts` and `scripts/migrate.ts`, guarded by a staging mode. Keep the existing project/default branch and recovery branch checks unchanged; add tests that reject staging credentials aimed at either of those branches. The new branch ID is unknown, so no source allowlist modification can be safely prepared yet.
## Migration contents and safety

- `server/migrations/001_learning.sql` creates account, device, learning-record, feedback, learning-event, and Brain-interaction tables. Tenant tables use account-scoped composite foreign keys and `ENABLE ROW LEVEL SECURITY` plus `FORCE ROW LEVEL SECURITY`; the policy binds `account_id` to transaction-local `app.fx1_account_id`.
- `server/migrations/002_memory_governance.sql` expands kind/source constraints, adds `category` with default `general`, adds `deleted_at`, validates a category beginning with a lowercase ASCII letter or digit, followed by 0 to 39 lowercase ASCII letters, digits, spaces, underscores or hyphens (40 characters maximum), and adds a partial account/category index. It does not alter the RLS policy.
- The migration runner uses one PostgreSQL transaction per migration, so a failed migration rolls back its DDL and version row. Migration 001 can remain committed if 002 fails; rerun only after checking the history and schema.
- The runner now serializes migration-table creation and each version check/apply with a transaction-scoped advisory lock and a 5-second lock timeout. If another run holds the lock longer, the waiting run fails without applying that transaction. Keep one operator-run migration job at a time regardless.
- No down migrations exist. Rollback means restoring a verified pre-migration Neon snapshot/PITR point to a separate recovery branch and validating it there. Never reverse 002 by dropping columns on a branch containing test results; that loses category/deletion metadata. Restoring 001 requires restoring the snapshot, not dropping its data tables.
- `CREATE TABLE IF NOT EXISTS` does not reconcile an unexpected pre-existing table definition. Inspect schema and history before using the runner. Constraints and indexes may scan/lock existing data; run only on a verified, quiet staging branch.

## Pre-migration checklist

1. In Neon, identify the project and branch by their console names and IDs. Confirm the branch is a dedicated non-production branch with no production user data. If branching from a production parent, do not run acceptance until data is verified empty or safely scrubbed.
2. Compare the Neon endpoint hostname, project ID, and branch ID with the runtime variables using the SHADOWCORE dry-run. Do not print the URL or API key.
3. Take a restorable provider snapshot/PITR point; test restore to a separate branch. Record its ID and restore owner/time.
4. Verify the migration history table and current schema. If migration 001 was applied manually but not recorded, stop: reconcile and record it only through an approved, reviewed procedure; do not rerun assumptions against a populated schema.
5. Verify the application DB role is neither `rolsuper` nor `rolbypassrls`. Use the same role for the account-isolation query below. The current application/migration code uses one database URL, so separate least-privilege migration/app roles are not configured by this repository.
6. Confirm both migration files and branch diff. Schedule a single runner and capture its output without credentials.
7. Obtain explicit owner approval for the verified non-production staging target. Provide the required apply-approval value through a protected process environment and use the fresh receipt created by the inspect command. No migration has been run in this preparation task.

## Migration commands and SQL checks

From the SHADOWCORE feature clone:

```powershell
bun run neon:migrate:dry-run
bun run neon:migrate:inspect --receipt-file .\staging-preflight-receipt.json
```

Proceed only if it reports `Target verified`. That message verifies the pinned Neon target identity, not staging isolation. After a verified backup and separate approval only:

```powershell
bun run neon:migrate --receipt-file .\staging-preflight-receipt.json
```

Then run these read-only checks with a migration/admin connection in the approved staging console. Never paste credentials into a SQL client history or report.

```sql
-- Verify the connected database and current role (do not include a connection URL).
SELECT current_database() AS database_name, current_user AS role_name;
SELECT rolname, rolsuper, rolbypassrls
FROM pg_roles
WHERE rolname = current_user;

-- Check whether history exists before querying it.
SELECT to_regclass('public.fx1_schema_migrations') AS migration_history;
-- Run only if the preceding result is non-null:
SELECT version, applied_at
FROM public.fx1_schema_migrations
ORDER BY applied_at, version;

-- Confirm all expected tables and forced RLS.
SELECT c.relname,
       c.relrowsecurity AS rls_enabled,
       c.relforcerowsecurity AS rls_forced,
       p.polname,
       pg_get_expr(p.polqual, p.polrelid) AS using_expression,
       pg_get_expr(p.polwithcheck, p.polrelid) AS check_expression
FROM pg_class AS c
LEFT JOIN pg_policy AS p ON p.polrelid = c.oid
WHERE c.relnamespace = 'public'::regnamespace
  AND c.relname = ANY (ARRAY[
    'fx1_accounts', 'fx1_devices', 'fx1_learning_records',
    'fx1_learning_feedback', 'fx1_learning_events', 'fx1_brain_interactions'
  ])
ORDER BY c.relname, p.polname;

-- Confirm governance columns and constraints exist after 002.
SELECT column_name, data_type, is_nullable, column_default
FROM information_schema.columns
WHERE table_schema = 'public' AND table_name = 'fx1_learning_records'
  AND column_name = ANY (ARRAY['category', 'deleted_at'])
ORDER BY column_name;
SELECT conname, pg_get_constraintdef(oid)
FROM pg_constraint
WHERE conrelid = 'public.fx1_learning_records'::regclass
ORDER BY conname;

-- After the automated acceptance has created Account A rows, run as the app role.
-- Replace these with the two synthetic account IDs from that run.
BEGIN;
SELECT set_config('app.fx1_account_id', 'fx1_<64-lowercase-hex-account-b>', true);
SELECT count(*) AS must_be_zero
FROM public.fx1_learning_records
WHERE account_id = 'fx1_<64-lowercase-hex-account-a>';
ROLLBACK;
```

Expected: both migration versions are recorded; all six tenant tables show RLS enabled and forced; record constraints include `instruction`, `owner_instruction`, and category validation; the account-B query returns zero while Account A fixtures exist. Also verify app role `rolsuper=false` and `rolbypassrls=false`. Run the same isolation check for other account-bearing tables.

## Provider choice

SHADOWCORE supports the providers below; the provider key stays only in the SHADOWCORE server environment. The source uses a 15-second request timeout and cancellation. Configuration marks a cloud provider unverified until a real response arrives. Current checked-in model identifiers are fixed in `server/brain.ts`, so validate the configured model against the provider before acceptance.

| Provider | SHADOWCORE configuration | Source-level fit and limits |
|---|---|---|
| Gemini | `GEMINI_API_KEY` | Recommended first staging candidate: already first in automatic selection and the SDK request uses JSON MIME type plus a response schema. No live response has been verified. |
| OpenAI | `OPENAI_API_KEY` | Implemented through the fixed Chat Completions endpoint; not tested with a real key here. |
| Anthropic | `ANTHROPIC_API_KEY` | Implemented through the Messages API; not tested with a real key here. |
| Cerebras | `CEREBRAS_API_KEY` | Implemented through its OpenAI-compatible chat endpoint; not tested with a real key here. |
| Ollama | `OLLAMA_BASE_URL` (defaults to loopback) and an installed model | Keeps inference local; source rejects non-loopback URLs. Requires a durable host and a successfully probed model. |

Use one provider initially, with its fixed model verified by a synthetic prompt. Do not put a provider key in WHITE HACKER, OpenCode config, source control, browser variables, or test fixtures. OpenCode’s DeepSeek account/configuration is a separate development tool and does not configure the SHADOWCORE Brain. If the configured provider fails, the signed WHITE HACKER Brain endpoint must return unavailable; it must not save a deterministic fallback as an AI answer or route that request to WHITE HACKER’s standalone provider.

## Service identity and device enrollment

1. Start SHADOWCORE with durable state storage and TLS for any non-loopback access. Secure its state directory; service public keys, replay records, and audit entries are stored in SHADOWCORE state.
2. An authenticated SHADOWCORE administrator provisions an Ed25519 SPKI public key for service ID `white-hacker`, a unique key ID, and expiry no more than one year away. The implementation assigns the fixed full WHITE HACKER permission set; it does not support per-key least privilege. Treat the staging private key as highly privileged and do not reuse production keys.
3. Keep the matching PKCS#8 private key and key ID in WHITE HACKER server-side staging secrets. The client signs method, original URL, timestamp, nonce, and raw-body SHA-256. SHADOWCORE enforces Ed25519, 60-second clock skew, nonce replay persistence, key revocation/expiry, and permission checks.
4. Sign in to the WHITE HACKER staging admin UI and register the first device. The enrollment route generates a UUID and random device token; SHADOWCORE stores a SHA-256 token hash. Copy the token once into the server-side staging secret store as `FX1_DEVICE_TOKEN`, with its ID as `FX1_DEVICE_ID`; never expose it in a browser bundle, manifest, or logs.
5. Register Account B’s device separately. Revoke a lost device using an active authorized device. Rotate the service key by provisioning a new key, moving the WHITE HACKER secret, verifying status, then revoking the old public key. Service request nonces are single-use; keep host clocks synchronized.
6. Use distinct synthetic account IDs for A/B. WHITE HACKER derives an account ID from its configured admin email unless `FX1_ACCOUNT_ID` is explicitly set. For the automated isolation run, set a different synthetic ID per account and enroll a different device in each account. Identity proof, recovery, and account linking are not implemented here.

## Automated teach/restart/recall acceptance

The WHITE HACKER feature branch adds `pnpm staging:acceptance`. It logs in through two separate WHITE HACKER admin APIs, then exercises the same authenticated Training Centre routes used by the UI. Those app servers keep their signed SHADOWCORE keys, account IDs, and enrolled device tokens server-side. The harness does not receive or print their credentials, register devices, apply schema changes, or call SHADOWCORE directly. It uses unique synthetic random markers and writes a manifest with marker/record IDs only; place the manifest outside both repositories. It deliberately retains synthetic records and audit events for review.

Prepare two isolated WHITE HACKER staging instances (A and B), each with a different synthetic `FX1_ACCOUNT_ID`, a separately enrolled device credential, the staging SHADOWCORE origin, and a real admin login. Expose their base origins only to the harness as `FX1_STAGING_WHITE_A_ORIGIN` and `_B_ORIGIN`; provide each test admin as `FX1_STAGING_WHITE_A_ADMIN_EMAIL` / `_PASSWORD` and the matching B variables through a protected process environment. The exact origins must also be included in `FX1_STAGING_ALLOWED_WHITE_ORIGINS`, and `FX1_STAGING_ACCEPTANCE_CONFIRM` must equal `I_HAVE_VERIFIED_NON_PRODUCTION`. The app instances hold the service signing key and device tokens; the harness does not need those values.

The script refuses unallowlisted origins, identical A/B origins, non-HTTPS remote origins, missing non-production confirmation, failed admin sessions, unavailable learning storage, or deterministic/unavailable Brain results. For HTTP loopback only, start the harness with `$env:NODE_ENV='development'`. Before running, confirm both White instances point to the same verified non-production Neon branch and staging SHADOWCORE; the allowlist is an operator guard, not independent proof of environment isolation.

Start SHADOWCORE once and WHITE HACKER twice, using isolated worktrees so the Next build cache and local session database are not shared. After the feature branch commit is pushed, create these detached worktrees from that branch:

```powershell
$worktreeRoot = 'C:\Users\User\.codex\worktrees\fx1-ai-mind-staging'
$whiteRepo = 'C:\Users\User\FX1-Workspace\Fx1-white-hacker'
New-Item -ItemType Directory -Force -Path $worktreeRoot | Out-Null
$whiteA = Join-Path $worktreeRoot 'white-a\Fx1-white-hacker'
$whiteB = Join-Path $worktreeRoot 'white-b\Fx1-white-hacker'
New-Item -ItemType Directory -Force -Path (Split-Path $whiteA), (Split-Path $whiteB) | Out-Null
git -C $whiteRepo worktree add --detach $whiteA codex/ai-mind-activation
git -C $whiteRepo worktree add --detach $whiteB codex/ai-mind-activation
```

Use separate staging-only process environments for each instance. Set a distinct synthetic account ID; the following examples are valid only in the isolated staging database:

```powershell
# WHITE HACKER A terminal
$env:FX1_ACCOUNT_ID = 'fx1_' + ('a' * 64)
pnpm dev -- --port 3001
```

```powershell
# WHITE HACKER B terminal, with its own admin/session/device runtime values
$env:FX1_ACCOUNT_ID = 'fx1_' + ('b' * 64)
pnpm dev -- --port 3002
```

Run SHADOWCORE on port 3000 in its own terminal with the verified non-production Neon target and one valid Brain provider. For isolated loopback HTTP, each WHITE HACKER runtime must set `SHADOWCORE_ORIGIN=http://127.0.0.1:3000` and the existing explicit development-only insecure-local opt-in. Restrict SHADOWCORE's development listener with the host firewall. Sign in to each WHITE HACKER instance, register its device independently, save its one-time token in that server's protected staging environment, then restart the instance with its device ID/token configured. Never place those values in the harness process or worktree.

Then, from the WHITE HACKER feature clone or a detached test worktree, run:

```powershell
$manifest = Join-Path $env:TEMP 'fx1-staging-acceptance.json'
pnpm staging:acceptance prepare $manifest
```

This creates pending synthetic knowledge, verifies it is not recalled, approves it via the authenticated Training Centre review route, and requires a real Brain response to recall it. Stop and restart SHADOWCORE and both WHITE HACKER processes with the same staging configuration. Resume from a new harness process:

```powershell
pnpm staging:acceptance resume $manifest
```

Resume verifies recall after the operator restart, proposes and approves a correction, checks the old marker is excluded and the corrected marker recalled, checks pending exclusion, deletes an approved fixture and checks retrieval exclusion plus the audit event, then checks Account B cannot read or recall Account A's fixtures. Any assertion failure stops the run. The two-phase harness requires the operator to perform the service restart; it does not claim that a restart occurred unless the operator followed that step.

## Remaining gates

- Confirm the actual Neon branch name and non-production isolation; the source-pinned branch is not independently classified as staging.
- Provide staging-only Neon control-plane and connection credentials through a secure environment manager; confirm application DB role does not bypass RLS.
- Confirm snapshot/PITR restore to a separate branch.
- Configure one real provider and confirm its fixed model responds.
- Provision a dedicated staging Ed25519 service key and enroll separate synthetic A/B devices.
- Run migration dry-run, inspect history/schema, get explicit migration approval, apply, and verify with the queries above.
- Run the two-phase acceptance and separately smoke-test WHITE HACKER administrator login/Training Centre UI.
- Recover the exact missing SHADOWCORE Phase 8 commit before any work that depends on it. Local refs, canonical heads/tags/PR refs, and available SHADOWCORE bundles did not contain `f4ad4a1bbb29f73012c940aa5d20075ff66a449`.
