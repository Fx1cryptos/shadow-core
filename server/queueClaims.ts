import type { AssessmentRecord, QueuedTask } from '../src/types/fx1.ts';
import type { FX1PersistedState } from './store.ts';

export type QueueClaim = NonNullable<QueuedTask['claim']>;
export const MAX_QUEUE_RECORDS = 200;
export const CLAIM_MS = 15_000;

export class QueueCapacityError extends Error {
  constructor() { super('Task queue is at capacity.'); }
}

export function addQueuedTask(draft: Pick<FX1PersistedState, 'tasks'>, task: QueuedTask): void {
  if (draft.tasks.length >= MAX_QUEUE_RECORDS) throw new QueueCapacityError();
  draft.tasks.unshift(task);
}

export function claimQueuedTask(tasks: QueuedTask[], id: string, claim: QueueClaim, now: number): boolean {
  const task = tasks.find((item) => item.id === id);
  if (!task || task.status !== 'queued' || task.claim || task.attempts !== 0 || !(claim.expiresAt > now)) return false;
  task.status = 'running';
  task.attempts++;
  task.claim = claim;
  task.updatedAt = new Date(now).toISOString();
  return true;
}

export function findLiveClaim(tasks: QueuedTask[], taskId: string, claim: QueueClaim, now: number): QueuedTask | undefined {
  return tasks.find((task) => task.id === taskId && task.status === 'running' &&
    task.claim?.id === claim.id && task.claim.expiresAt === claim.expiresAt && claim.expiresAt > now);
}

export function finishAssessmentClaim(
  draft: Pick<FX1PersistedState, 'tasks' | 'assessments'>, id: string, claim: QueueClaim, record: AssessmentRecord, now: number,
): boolean {
  const task = findLiveClaim(draft.tasks, id, claim, now);
  if (!task) return false;
  draft.assessments.unshift(record);
  task.status = 'completed';
  task.updatedAt = new Date(now).toISOString();
  delete task.claim;
  return true;
}
