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

The browser never reads private Brain messages from workspace IndexedDB and purges the legacy shared entry without removing other workspace records. Account-wide learning snapshots retain the legacy `interactions` array as empty and continue returning authorized learning metadata. The private interaction storage and its audit history are retained; there is no shared conversation export. Device enrollment and remote dispatch remain closed.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:e67162f8fad5a03f8ae7a2edbe653a9a2d5fb86a4f8889b7165d3de8c2291e3e -->

Queued local work holds a short, persisted claim. At capacity, new work is rejected and the denial is audited, including when all retained records are terminal. Retention removes only unclaimed terminal records after the configured retention period; queued, running, and claimed records remain. A full queue may therefore require operator review. Current authority is checked before each assessment DNS/HTTP stage and again when persisting a result; supported in-flight work is cancelled when revocation is detected. The process cannot retract a request already sent or guarantee cancellation of an operating-system DNS lookup. Interrupted or ambiguous work stays subject to manual review; a stale or superseded claim cannot save a result.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->
