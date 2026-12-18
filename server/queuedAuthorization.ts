import type { AssessmentModuleId, QueuedTask } from '../src/types/fx1.ts';
import { authorizeAssessmentRequest } from './policy.ts';
import { loadState } from './store.ts';

export function authorizeLocalQueuedAssessment(task: QueuedTask, consumeRateLimit: boolean): boolean {
  const grant = task.authorization;
  if (!grant?.sessionId || !grant.operatorId || task.kind !== 'assessment') return false;
  if (consumeRateLimit && (task.attempts !== 0 || !Number.isSafeInteger(task.maxAttempts) || task.maxAttempts < 1)) return false;
  const state = loadState();
  const session = state.sessions.find((entry) => entry.id === grant.sessionId && entry.operatorId === grant.operatorId);
  if (!session || !(Date.parse(session.expiresAt) > Date.now())) return false;
  const operator = state.operators.find((entry) => entry.id === grant.operatorId);
  const role = operator?.role ?? (grant.operatorId === 'env-admin' && process.env.FX1_ADMIN_PASSCODE?.trim() ? 'admin' : undefined);
  if (role !== 'admin' && role !== 'analyst') return false;

  const scope = state.scopes.find((entry) => entry.id === task.payload.scopeId);
  // Local sessions are not independently bound to shared accounts. Never infer ownership.
  if (!scope || scope.accountId !== undefined || process.env.FX1_WORKSTATION_ACCOUNT_ID !== undefined) return false;
  return authorizeAssessmentRequest({
    scopeId: scope.id,
    target: String(task.payload.target),
    moduleId: task.payload.moduleId as AssessmentModuleId,
    actor: operator?.username ?? 'env-admin',
    role,
    consumeRateLimit,
  }).allowed;
}

export function publicQueuedTask(task: QueuedTask): Omit<QueuedTask, 'authorization' | 'claim'> {
  const { authorization: _authorization, claim: _claim, ...visible } = task;
  return visible;
}
