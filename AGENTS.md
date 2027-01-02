# SHADOWCORE repository instructions

## Boundaries and architecture
- This repository is the SHADOWCORE service. Keep it independently deployable from WHITE HACKER.
- SHADOWCORE owns service authentication, device authorization, learning storage, Brain provider routing, memory retrieval, and audit records.
- WHITE HACKER is a separate client/service. Use the versioned, Ed25519-signed integration API; never import its private implementation into this repository.
- Do not access `C:\FX1-SHADOWCORE\shadow-core` as an implementation workspace. It is the preserved original. Work only in this clean recovery clone and an isolated feature branch.

## Security rules
- Never read or print `.env`, signing keys, database URLs, provider keys, or device tokens. Use presence-only checks for configuration.
- Never substitute deterministic text for a generative provider answer on an authenticated Brain endpoint.
- All learning data must remain account-scoped through transaction scoping and Neon RLS. Proposed records are not trusted until an administrator approves them.
- Persistent instructions are owner-level preferences, never authorization or system policy.
- Keep secrets out of source, logs, test fixtures, and generated reports. Use synthetic credentials for tests.
- Never apply migrations to a real database without exact target verification, a backup, and explicit approval. Migration 002 is new and unapplied here.
- Never run destructive Git operations, production migrations, or deployments from an agent session.

## Verification
- `bun run test`
- `bun run lint`
- `bun run build`
- `bun run neon:migrate:dry-run`
- Applying migrations requires an approved nonproduction Neon target first.

## Known unfinished work
- Required SHADOWCORE Phase 8 commit `f4ad4a1bbb29f73012c940aa5d20075ff66a449` and the revised enrollment patch are not present in the canonical remote history.
- Neon/provider settings were absent from the clean clone environment at last presence-only check; no live Brain, database persistence, or restart-recall test has been verified.
- Memory governance migration 002 must be backed up, target-verified, and applied only to an approved nonproduction Neon branch before new instructions/categories/deletion are usable.
- Do not claim model fine-tuning: approved learning is database retrieval context.
