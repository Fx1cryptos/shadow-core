import crypto from 'node:crypto';
import type { AssessmentModuleId, QueuedTask } from '../src/types/fx1.ts';
import { checkInternetConnectivity, recordHeartbeatBeat, setSupervisorStatus } from './heart.ts';
import { executeAssessmentAdapter } from './scanners.ts';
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
}): { task: QueuedTask; deduplicated: boolean } {
  const state = loadState();
  const existing = state.tasks.find(
    (t) =>
      t.idempotencyKey === params.idempotencyKey &&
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
    title: params.title,
    payload: params.payload,
    status: 'queued',
    attempts: 0,
    maxAttempts: params.maxAttempts ?? 2,
    createdAt: now,
    updatedAt: now,
  };

  updateState((draft) => {
    draft.tasks.unshift(task);
    if (draft.tasks.length > 200) {
      draft.tasks = draft.tasks.slice(0, 200);
    }
  });

  return { task, deduplicated: false };
}

export function cancelTask(taskId: string, actor: string): boolean {
  const controller = activeControllers.get(taskId);
  if (controller) {
    controller.abort();
  }
  let cancelled = false;
  updateState((draft) => {
    const task = draft.tasks.find((t) => t.id === taskId);
    if (task && (task.status === 'queued' || task.status === 'running')) {
      task.status = 'cancelled';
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

  updateState((draft) => {
    const t = draft.tasks.find((item) => item.id === nextTask.id);
    if (t) {
      t.status = 'running';
      t.attempts += 1;
      t.updatedAt = new Date().toISOString();
    }
  });

  const controller = new AbortController();
  activeControllers.set(nextTask.id, controller);
  const timeoutTimer = setTimeout(() => controller.abort(), 15_000);

  try {
    if (nextTask.kind === 'assessment') {
      const record = await executeAssessmentAdapter({
        scopeId: String(nextTask.payload.scopeId),
        target: String(nextTask.payload.target),
        moduleId: nextTask.payload.moduleId as AssessmentModuleId,
        executedBy: String(nextTask.payload.executedBy || 'breathing-supervisor'),
        nmapContent: nextTask.payload.nmapContent ? String(nextTask.payload.nmapContent) : undefined,
        signal: controller.signal,
      });

      controller.signal.throwIfAborted();
      updateState((draft) => {
        draft.assessments.unshift(record);
        const t = draft.tasks.find((item) => item.id === nextTask.id);
        if (t && t.status !== 'cancelled') {
          t.status = 'completed';
          t.updatedAt = new Date().toISOString();
        }
      });
    } else {
      updateState((draft) => {
        const t = draft.tasks.find((item) => item.id === nextTask.id);
        if (t && t.status !== 'cancelled') {
          t.status = 'completed';
          t.updatedAt = new Date().toISOString();
        }
      });
    }
  } catch (err) {
    // A stopped supervisor leaves the running task for startup recovery.
    if (!supervisorTimer && controller.signal.aborted) return;
    const msg = err instanceof Error ? err.message : 'Task execution error';
    updateState((draft) => {
      const t = draft.tasks.find((item) => item.id === nextTask.id);
      if (!t || t.status === 'cancelled') return;
      t.lastError = msg;
      t.updatedAt = new Date().toISOString();
      if (t.attempts < t.maxAttempts) {
        t.status = 'queued';
      } else {
        t.status = 'failed';
      }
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

  // Recover any tasks left in 'running' state after a restart
  let recovered = 0;
  updateState((draft) => {
    for (const task of draft.tasks) {
      if (task.status === 'running') {
        task.status = 'queued';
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
      detail: `Recovered ${recovered} interrupted task(s) back into the local queue.`,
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
