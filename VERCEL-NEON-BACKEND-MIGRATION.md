# SHADOWCORE Vercel + Neon Backend Migration

Status: implementation branch opened; no database migration or deployment performed.

## Current verified architecture

- `server.ts` owns the Express routes, local HTTP listener, Vite development middleware, production static serving, supervisor startup, and shutdown lifecycle.
- `server/startupConfig.ts` explicitly rejects `VERCEL=1` and requires an absolute durable `FX1_DATA_DIR` for production.
- `server/store.ts` is a synchronous JSON-file store for operators, sessions, service credentials/replay records, scopes, assessments, evidence, reports, Brain history, MIND memories, workers, camera registrations/grants, jobs/tasks, and settings.
- The store is called synchronously throughout the backend (approximately 188 call sites found by source search). The process lock and JSON file semantics cannot be carried unchanged into concurrent serverless invocations.
- `server/neonStore.ts` is a verified-target PostgreSQL adapter for learning records only. It does not replace the core state store.
- `server/workers.ts` and `server/breathing.ts` assume a continuously running process and require a durable job execution design.

## Non-negotiable invariants

1. Do not remove the Vercel startup rejection until all API state is durable and the serverless request lifecycle is tested.
2. Do not set `FX1_DATA_DIR=/tmp`; Vercel temporary storage is not durable.
3. Do not silently fall back to file storage, mock state, or a second provider when Neon is unavailable.
4. Preserve HEART authorization, WHITE HACKER signed service authority, session revocation, replay protection, MIND proposed/approved/rejected/revoked governance, audit history, and tenant isolation.
5. Keep migration credentials separate from the runtime database role; runtime role must not own tables, be superuser, or bypass RLS.
6. Never run schema apply against production as part of a preview build or deployment.
7. Keep the existing local Windows/Kali runtime working during migration.

## Implementation sequence

### A. Extract an import-safe Express application

- Split route registration from local process startup.
- Export an application factory without binding a port or starting supervisors.
- Keep the current local entrypoint responsible for its durable-volume checks, single-writer lock, Vite middleware/static assets, supervisor, signal handling, and graceful shutdown.
- Add a Vercel Function adapter only after storage middleware and API lifecycle behavior are implemented.
- Add route smoke tests for health, auth, and a representative protected API route.

### B. Replace synchronous file persistence

- Inventory every persisted collection and its ownership/authorization semantics before designing tables.
- Define normalized PostgreSQL tables for operators, sessions, service integrations/keys/replay nonces, scopes, assessments, evidence metadata, reports, Brain history, MIND memories, workers, camera registrations/sites/grants, queued jobs/tasks, settings, and append-only audit events.
- Add explicit account/tenant ownership to every tenant-scoped record. Do not infer ownership from request-supplied IDs.
- Use asynchronous repository interfaces and transactions; remove synchronous `loadState`/`updateState` dependencies incrementally.
- Apply FORCE ROW LEVEL SECURITY and policies to every tenant-scoped table. Verify runtime role privileges and cross-account denial with integration tests.
- Preserve evidence binary storage separately; database rows must not pretend large media blobs are durable unless a supported object store is configured.

### C. Migrate existing local state

- Build an offline export/validation/import tool with a signed or checksummed manifest.
- Back up `.fx1-data/state.json` and `audit.jsonl` without printing credentials or private records.
- Map each record to an explicitly verified owner/account. Stop on ambiguous ownership; never assign all records to one account by default.
- Import idempotently into a dedicated verified staging branch.
- Compare counts, hashes, foreign-key relationships, audit continuity, revoked credentials, and MIND governance states.
- Retain the source backup until a tested recovery procedure exists.

### D. Durable workers

- Replace the in-process breathing supervisor with durable PostgreSQL jobs.
- Use atomic claims (e.g. `FOR UPDATE SKIP LOCKED`), leases, bounded retries, idempotency keys, and explicit HEART authorization checks at execution time.
- Run scheduled/long-running work outside request functions; never rely on a Vercel Function staying warm.
- Keep heavy SENTINEL work asynchronous and non-blocking.

### E. Vercel preview readiness gate

- Use a dedicated non-production Neon branch, separately verified by project, branch, parent, endpoint, and database name.
- Add that branch to the reviewed staging allowlist only after independent verification.
- Run the existing read-only migration preflight and reviewed apply workflow; do not weaken the migration manifest or safety checks.
- Deploy Preview, then test authentication, session revocation, account isolation, HEART decisions, WHITE HACKER service signatures/replay prevention, MIND governance, audit, worker recovery, and database outage behavior.
- Production deployment remains a separate, explicit approval step.

## Current environment facts to verify before staging

- The existing Neon adapter pins project `polished-silence-80760517` and branch `br-super-forest-bbnh7sgr`.
- Existing code requires `FX1_NEON_DATABASE_URL`, `FX1_NEON_PROJECT_ID`, `FX1_NEON_BRANCH_ID`, and `FX1_NEON_API_KEY` for verified learning-store access.
- Generic `DATABASE_URL` / `POSTGRES_URL` variables alone do not satisfy those checks.
- The migration target allowlist is intentionally empty. No staging branch is currently approved in source.

## Verification baseline

- `npm run lint`: passed on 2026-12-29.
- `npm run build`: passed on 2026-12-29.
- Full `npm test`: started; result pending at time of this document.
- No Neon migration, secret change, branch deletion, Vercel configuration change, push, or deployment was performed for this migration.
