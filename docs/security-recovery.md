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

An automatic restore gate needs an authoritative authorization journal or equivalent independent checkpoint and a trusted mechanism to control ingress. Neither is configured by this branch. No backup is assumed to be verified, and no credential rotation, external system change or restore is performed by these instructions.
