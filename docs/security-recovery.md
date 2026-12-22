<!-- coderabbit-ai-generated:v1 -->

# Security follow-up release gates

This is a release checklist, not a restore command or authorization to reopen ingress.

## Enrollment and queued work

New device enrollment is disabled. A service signature and `devices:manage` do not prove that the signer may approve a target account. Existing device revocation remains enabled. Before enabling enrollment, approve an identity source independent of the enrolling service and define who may approve each account. Require a one-use, expiring challenge bound to the approved account, device key and intended scope; establish proof of possession, credential expiry, revocation and audit before accepting new devices. No account authority is inferred from the workstation account setting.

Local queued assessments require a live session, its original operator, and a currently approved unexpired local scope. Older sessions can keep using their existing non-queue functions but must sign in again before queueing. Unbound legacy tasks and scope assignments that have no independently verifiable account membership are denied. A task whose execution may have started is retained as failed for manual review, not replayed. Remote dispatch, new remote jobs and remote result acceptance stay disabled: the existing worker protocol cannot revalidate authorization immediately before execution or attest to a fenced lease. Existing remote job records are preserved for reconciliation.

Brain history is visible only to the operator and account recorded on the new message, and only while all referenced evidence is still accessible. Legacy messages have no ownership proof and stay on disk without becoming visible in history.

## Database rollback and restoration

The application discards pooled connections whose transaction rollback could not be confirmed. A lost commit acknowledgment is still an uncertain outcome and is not a retry instruction. Canonical [Phase 5](../MIGRATION-SAFETY.md) remains unchanged: migration 002 has no down migration; restore to a separate, isolated target for review.

Keep ingress and workers fenced through every stage below:

1. Identify the exact database restore point and matching local state, audit, and queue backups. Verify their custody, integrity, and ability to restore. Capture the last trusted revocation and replay position outside the data being restored.
2. Restore onto a separate, non-serving target with external execution disabled. Verify target identity, schema, effective grants, RLS and FORCE RLS under the intended roles. Keep the old and restored stores fenced against concurrent writes.
3. Reconcile from a source newer than and independent of the backup. Prove that previously revoked operator sessions, device credentials, service keys, workers and scope grants cannot regain authority. Reconcile replay records through the last trusted position and address unresolved job claims without replaying them.
4. If any record cannot be reconciled, keep the affected access path fenced. Reopening after lost revocation or replay history requires a separately authorized invalidation and reissuance plan; an old state file or a passed migration preflight is not proof of freshness.
5. Require independent review of reconciliation evidence and explicit release approval before any reconnect. Verify denial of revoked sessions, devices and keys, denial of replay, account isolation and single-writer ownership against the isolated candidate first.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:83c8e657f92f0c0913f7e31595ed1da0ef97a3619c084071a8f2c2491671d00a -->

## Running the declared restore hold

Before any snapshot or PITR work, fence ingress, stop all writers and remote workers, and set `FX1_AUTH_RESTORE_HOLD=1` through the recovery host or service manager. Keep that configuration outside every restored database, volume, and backup. Do not start a restored application to inspect it: use separate, authorized read-only tools against the isolated target, with no provider or worker egress.

The SHADOWCORE production and development launchers refuse to start when `FX1_AUTH_RESTORE_HOLD` is present, even when its value is blank or false-like. They exit before acquiring a data-directory lock or opening probes, the HTTP listener, or queue execution. A blocked launch reports `SHADOWCORE_AUTH_RESTORE_HOLD`. There is no environment value, receipt, or local file that makes a declared restore eligible to serve.

This guard enforces a **declared** hold. It cannot detect an undeclared replacement of the state files or database. The operator must keep the external fence and hold in place. Removing the variable is not reconciliation or approval. This branch has no independent identity authority, checkpoint source, or release integration; no restored target is cleared to serve.

For a future release decision, record the backup identity, target and schema fingerprints, the independently verified checkpoint and its time boundary, the reconciliation outcomes for sessions, devices, service keys, replay and queues, and confirmation that exactly one writer can resume. Negative checks must deny all known revoked identities and replay and must not execute interrupted jobs. Missing evidence or conflicting records means stay offline. Any separately authorized invalidation/reissuance and reconnect procedure needs its own approval and verification.

## Private Brain history and assessment leases

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:19d945ae0d1643d8c33c46a6a004fd54e2a5c79ff4703d6bd34fb6ee66fc2263 -->

The browser refuses legacy Brain cache reads and writes. Failed cleanup leaves a retry notice; successful deletion removes only the legacy key. Signed learning reads authenticate the device and return only constant empty arrays (records, devices, events, feedback, interactions). No metrics or operator data are classified for account export. Consumers must treat these fields as withheld, never as a deletion instruction. Coordinate clients expecting metrics before rollout. Device enrollment and remote dispatch remain closed.

### Knowledge schema compatibility

Verify the migration ledger and schema with the existing Phase 5 checks before admission. On verified 001, the JSON row projection has no deleted_at key and no deletion semantics. On 002, a non-null deletion timestamp excludes the record from context, review and revision. An approved replacement permanently suppresses its predecessor even after the replacement is removed. Preserve the audit rows. Missing columns on a purported 002 target are drift: fence the target, never downgrade its classification to 001. Upgrade only via the canonical migration procedure after separate approval. No runtime DDL or catch-and-retry without filters.

### Required independent gate (design only; release blocked)

There is no independent checkpoint authority today. The declared hold above remains mandatory. A normal local start cannot distinguish a coherent undeclared rollback. Require the following before admitting production traffic, including on apparently normal boots:

1. An independently administered, monotonic ledger outside both restore domains must durably acknowledge authorization changes before they become effective. Bind the current epoch and sequence, deployment identity, database and local state fingerprints to a fresh challenge and short lease. Pin verification keys outside the application restore domain. Assign separate custodians for key rotation, incident declaration and two-person release.
2. Reconcile session/operator grants and expiry against the identity issuer, device credential generations against the enrollment registry, service key fingerprints and permissions against the key registry, and every revocation against the external deny log. Require independent durable nonce consumption through the entire replay window and a queue journal binding original actor, grant, scope version, claim and effects. These are required external records, not available services. Missing history cannot certify a grant.
3. The ingress controller and worker scheduler must start fenced. Normal boot requires exact current agreement. Declared recovery or any mismatch requires isolated reconciliation, invalidation of uncertain grants, continued replay denial, manual review of interrupted work and independently approved new epoch. Never accept a local flag, backup, database or test double as proof. Fence both old and new writers.
4. Reject absent, stale, unavailable, conflicting or unverifiable checkpoints and expired leases. Recheck before effects and close ingress and cancel work on loss of authority. Append each decision, target identity, epoch, sequence, time, reason and approvers to an independent audit log without secrets. Audit failure also denies release. Exercise undeclared and declared rollback drills before independent sign-off.

<!-- /coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:e67162f8fad5a03f8ae7a2edbe653a9a2d5fb86a4f8889b7165d3de8c2291e3e -->

Queued local work holds a short, persisted claim. At capacity, new work is rejected and the denial is audited, including when all retained records are terminal. Retention removes only unclaimed terminal records after the configured retention period; queued, running, and claimed records remain. A full queue may therefore require operator review. Current authority is checked before each assessment DNS/HTTP stage and again when persisting a result; supported in-flight work is cancelled when revocation is detected. The process cannot retract a request already sent or guarantee cancellation of an operating-system DNS lookup. Interrupted or ambiguous work stays subject to manual review; a stale or superseded claim cannot save a result.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->
