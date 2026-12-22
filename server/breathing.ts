import crypto from 'node:crypto';
import type { AssessmentModuleId, QueuedTask } from '../src/types/fx1.ts';
import { checkInternetConnectivity, recordHeartbeatBeat, setSupervisorStatus } from './heart.ts';
import { authorizeLocalQueuedAssessment } from './queuedAuthorization.ts';
import { executeAssessmentAdapter } from './scanners.ts';
import { addQueuedTask, claimQueuedTask, findLiveClaim, finishAssessmentClaim, CLAIM_MS, QueueCapacityError } from './queueClaims.ts';
import { appendAuditLog, loadState, purgeExpiredRecords, updateState } from './store.ts';

let supervisorTimer: ReturnType<typeof setInterval> | null = null;
let activeTick: Promise<void> | null = null;
const activeControllers = new Map<string, AbortController>();

export function enqueueTask(params: {
  idempotencyKey: string;
  kind: QueuedTask['kind'];
  title: string;
  payload: Record<string, unknown>;
  maxAttempts?: number;
  authorization?: QueuedTask['authorization'];
}): { task: QueuedTask; deduplicated: boolean } {
  const state = loadState();
  const existing = state.tasks.find(
    (t) =>
      t.idempotencyKey === params.idempotencyKey &&
      t.authorization?.operatorId === params.authorization?.operatorId &&
      t.authorization?.sessionId === params.authorization?.sessionId &&
      (t.status === 'queued' || t.status === 'running')
  );
  if (existing) {
    return { task: existing, deduplicated: true };
  }

  const now = new Date().toISOString();
  const task: QueuedTask = {
    id: crypto.randomUUID(),
    idempotencyKey: params.idempotencyKey,
    kind: params.kind,
    authorization: params.authorization,
    title: params.title,
    payload: params.payload,
    status: 'queued',
    attempts: 0,
    maxAttempts: params.maxAttempts ?? 2,
    createdAt: now,
    updatedAt: now,
  };

  try {
    updateState((draft) => { addQueuedTask(draft, task); });
  } catch (error) {
    if (error instanceof QueueCapacityError) {
      appendAuditLog({ actor: params.authorization?.operatorId ?? 'unknown', role: 'operator',
        action: 'breathing:task:enqueue', outcome: 'denied', detail: 'Task queue is at capacity.' });
    }
    throw error;
  }

  return { task, deduplicated: false };
}

export function cancelTask(taskId: string, operatorId: string, actor: string): boolean {
  const owned = loadState().tasks.some((task) => task.id === taskId && task.authorization?.operatorId === operatorId);
  if (!owned) return false;
  const controller = activeControllers.get(taskId);
  if (controller) {
    controller.abort();
  }
  let cancelled = false;
  updateState((draft) => {
    const task = draft.tasks.find((t) => t.id === taskId);
    if (task && (task.status === 'queued' || task.status === 'running')) {
      task.status = 'cancelled';
      delete task.claim;
      task.updatedAt = new Date().toISOString();
      cancelled = true;
    }
  });
  if (cancelled) {
    appendAuditLog({
      actor,
      role: 'operator',
      action: 'breathing:task:cancel',
      target: taskId,
      outcome: 'success',
      detail: 'Task cancelled by operator.',
    });
  }
  return cancelled;
}

async function processPendingQueue(): Promise<void> {
  const internetConnected = await checkInternetConnectivity(false);
  if (!supervisorTimer) return;

  const state = loadState();
  const runningCount = state.tasks.filter((t) => t.status === 'running').length;
  if (runningCount >= 2) return;

  const nextTask = state.tasks
    .slice()
    .reverse()
    .find((t) => t.status === 'queued');

  if (!nextTask) return;

  // Network-dependent assessment waits cleanly if offline
  if (
    nextTask.kind === 'assessment' &&
    nextTask.payload.moduleId !== 'nmap_import' &&
    !internetConnected
  ) {
    return;
  }

  if (!authorizeLocalQueuedAssessment(nextTask, true)) {
    updateState((draft) => {
      const task = draft.tasks.find((item) => item.id === nextTask.id && item.status === 'queued');
      if (task) {
        task.status = 'failed';
        task.lastError = 'Queued work is no longer authorized or requires a fresh request.';
        task.updatedAt = new Date().toISOString();
      }
    });
    appendAuditLog({ actor: 'fx1.breathing', role: 'system', action: 'breathing:task:claim',
      target: nextTask.id, outcome: 'denied', detail: 'Queued work failed authorization at claim.' });
    return;
  }

  const now = Date.now();
  const claim = { id: crypto.randomUUID(), expiresAt: now + CLAIM_MS };
  updateState((draft) => {
    if (!claimQueuedTask(draft.tasks, nextTask.id, claim, now)) throw new Error('Task claim is no longer available.');
  });

  const controller = new AbortController();
  activeControllers.set(nextTask.id, controller);
  const timeoutTimer = setTimeout(() => controller.abort(), Math.max(0, claim.expiresAt - Date.now()));
  const assertAuthority = () => {
    controller.signal.throwIfAborted();
    const task = findLiveClaim(loadState().tasks, nextTask.id, claim, Date.now());
    if (!task || !authorizeLocalQueuedAssessment(task, false)) {
      controller.abort();
      throw new Error('Queued work authorization or claim is no longer valid.');
    }
  };
  // Cancel supported in-flight work even if it has not reached its next stage yet.
  const authorityTimer = setInterval(() => {
    try { assertAuthority(); } catch { controller.abort(); }
  }, 250);

  try {
    assertAuthority();
    const record = await executeAssessmentAdapter({
      scopeId: String(nextTask.payload.scopeId),
      target: String(nextTask.payload.target),
      moduleId: nextTask.payload.moduleId as AssessmentModuleId,
      executedBy: String(nextTask.payload.executedBy || 'breathing-supervisor'),
      nmapContent: nextTask.payload.nmapContent ? String(nextTask.payload.nmapContent) : undefined,
      signal: controller.signal,
      assertAuthority,
    });

    updateState((draft) => {
      assertAuthority();
      if (!finishAssessmentClaim(draft, nextTask.id, claim, record, Date.now())) {
        throw new Error('Assessment claim expired before completion.');
      }
    });
  } catch (err) {
    // A stopped supervisor leaves the running task for startup recovery.
    if (!supervisorTimer && controller.signal.aborted) return;
    const msg = err instanceof Error ? err.message : 'Task execution error';
    updateState((draft) => {
      const task = draft.tasks.find((item) => item.id === nextTask.id);
      if (!task || task.status !== 'running' || task.claim?.id !== claim.id ||
          task.claim.expiresAt !== claim.expiresAt) return;
      task.lastError = msg;
      task.updatedAt = new Date().toISOString();
      task.status = 'failed';
      delete task.claim;
    });
    appendAuditLog({
      actor: 'fx1.breathing',
      role: 'system',
      action: 'breathing:task:error',
      target: nextTask.id,
      outcome: 'error',
      detail: msg,
    });
  } finally {
    clearTimeout(timeoutTimer);
    clearInterval(authorityTimer);
    activeControllers.delete(nextTask.id);
  }
}

function reconcileWorkerStaleness(): void {
  const now = Date.now();
  const staleThresholdMs = 60_000;
  const offlineThresholdMs = 180_000;

  updateState((draft) => {
    for (const w of draft.workers) {
      if (w.status === 'revoked' || !w.lastHeartbeatAt) continue;
      const age = now - Date.parse(w.lastHeartbeatAt);
      if (age > offlineThresholdMs) {
        w.status = 'offline';
      } else if (age > staleThresholdMs) {
        w.status = 'stale';
      }
    }
  });
}

async function breathingTick(): Promise<void> {
  try {
    recordHeartbeatBeat();
    reconcileWorkerStaleness();
    await checkInternetConnectivity(true);
    if (!supervisorTimer) return;
    await processPendingQueue();
    if (supervisorTimer) purgeExpiredRecords();
  } catch (err) {
    appendAuditLog({
      actor: 'fx1.breathing',
      role: 'system',
      action: 'breathing:tick:error',
      outcome: 'error',
      detail: err instanceof Error ? err.message : 'Supervisor tick error',
    });
  }
}

export function startBreathingSupervisor(): void {
  if (supervisorTimer || activeTick) return;

  // Preserve interrupted work for review; execution outcome and retry safety are unknown.
  let recovered = 0;
  updateState((draft) => {
    for (const task of draft.tasks) {
      if (task.status === 'running') {
        task.status = 'failed';
        delete task.claim;
        task.lastError = 'Interrupted work requires review before a fresh request.';
        task.updatedAt = new Date().toISOString();
        recovered++;
      }
    }
  });

  if (recovered > 0) {
    appendAuditLog({
      actor: 'fx1.breathing',
      role: 'system',
      action: 'breathing:startup:recover',
      outcome: 'success',
      detail: `Recovered ${recovered} interrupted task(s) for manual review.`,
    });
  }

  const state = loadState();
  const intervalMs = Math.max(3000, Math.min(60000, state.settings.supervisorIntervalMs || 10000));
  setSupervisorStatus(true);
  recordHeartbeatBeat();
  supervisorTimer = setInterval(() => {
    if (!supervisorTimer || activeTick) return;
    activeTick = breathingTick().catch(() => {
      // Even the audit write can fail when the state volume is unavailable.
      console.error('SHADOWCORE supervisor tick failed; audit storage unavailable.');
    }).finally(() => { activeTick = null; });
  }, intervalMs);
}

export async function stopBreathingSupervisor(): Promise<void> {
  if (supervisorTimer) {
    clearInterval(supervisorTimer);
    supervisorTimer = null;
  }
  for (const controller of activeControllers.values()) {
    controller.abort();
  }
  activeControllers.clear();
  setSupervisorStatus(false);
  await activeTick;
}
