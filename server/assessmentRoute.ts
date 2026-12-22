import type { Express } from 'express';
import type { AssessmentModuleId } from '../src/types/fx1.ts';
import type { createApplicationWork } from './applicationWork.ts';
import { requireAuth, verifySessionToken, type AuthenticatedRequest } from './security.ts';
import { checkInternetConnectivity } from './heart.ts';
import { authorizeAssessmentRequest } from './policy.ts';
import { enqueueTask } from './breathing.ts';
import { publicQueuedTask } from './queuedAuthorization.ts';
import { executeAssessmentAdapter } from './scanners.ts';
import { updateState } from './store.ts';

export function registerAssessmentRoute(
  app: Express, track: ReturnType<typeof createApplicationWork>['track'], scopeAccountId?: string,
  connected = checkInternetConnectivity, execute = executeAssessmentAdapter,
) {
  app.post('/api/assessments/run', requireAuth(['admin', 'analyst']), track(async (req: AuthenticatedRequest, res) => {
    const scopeId = typeof req.body?.scopeId === 'string' ? req.body.scopeId : '';
    const target = typeof req.body?.target === 'string' ? req.body.target : '';
    const moduleId = req.body?.moduleId as AssessmentModuleId;
    const nmapContent = typeof req.body?.nmapContent === 'string' ? req.body.nmapContent : undefined;
    const queueIfOffline = Boolean(req.body?.queueIfOffline);

    const assessRequest = {
      scopeId,
      target,
      moduleId,
      actor: req.operator!.username,
      role: req.operator!.role,
    };
    const authz = authorizeAssessmentRequest({ ...assessRequest, consumeRateLimit: false });

    if (!authz.allowed || authz.scope?.accountId !== scopeAccountId) {
      res.status(403).json({ error: authz.reason || 'Assessment denied by policy engine.' });
      return;
    }

    const token = req.headers.authorization!.slice(7).trim();
    const sessionId = req.sessionId;
    const operatorId = req.operator!.id;
    const controller = new AbortController();
    const current = (consumeRateLimit = false) => {
      const operator = verifySessionToken(token);
      if (!sessionId || req.sessionId !== sessionId || req.aborted || res.destroyed || operator?.id !== operatorId || operator.username !== assessRequest.actor ||
          operator.role !== assessRequest.role || !['admin', 'analyst'].includes(operator.role)) return false;
      const policy = authorizeAssessmentRequest({ ...assessRequest, consumeRateLimit });
      return policy.allowed && policy.scope?.accountId === scopeAccountId;
    };
    const denied = () => {
      res.status(403).json({ error: 'Assessment is no longer authorized.' });
    };
    const internetConnected = await connected(false);
    if (!current()) return denied();
    if (!internetConnected && moduleId !== 'nmap_import') {
      if (queueIfOffline) {
        if (!req.sessionId || scopeAccountId !== undefined || authz.scope?.accountId !== undefined) {
          res.status(403).json({ error: 'Queued assessments require a current local workstation session and local scope.' });
          return;
        }
        const queued = enqueueTask({
          authorization: { operatorId: req.operator!.id, sessionId: req.sessionId },
          idempotencyKey: `assess:${scopeId}:${moduleId}:${authz.normalizedHost}:${Math.floor(Date.now() / 60000)}`,
          kind: 'assessment',
          title: `${moduleId} on ${authz.normalizedHost}`,
          payload: {
            scopeId,
            target: authz.normalizedHost,
            moduleId,
            executedBy: req.operator?.username || 'operator',
          },
        });
        res.status(202).json({
          queued: true,
          task: publicQueuedTask(queued.task),
          message: 'Offline mode active: network assessment queued in Breathing supervisor for execution upon reconnection.',
        });
        return;
      }
      res.status(503).json({
        error: 'System is offline. Queue the task in Breathing or use local Nmap import.',
      });
      return;
    }

    if (!current(true)) return denied();
    const assertAuthority = () => {
      controller.signal.throwIfAborted();
      if (!current()) {
        controller.abort();
        throw new Error('Assessment is no longer authorized.');
      }
    };
    const watch = setInterval(() => {
      try { assertAuthority(); } catch { controller.abort(); }
    }, 100);
    try {
      const record = await execute({
        scopeId, target: target || authz.normalizedHost || '', moduleId,
        executedBy: assessRequest.actor, nmapContent,
        signal: controller.signal, assertAuthority,
      });
      updateState((draft) => {
        assertAuthority();
        draft.assessments.unshift(record);
      });
      res.status(201).json({ assessment: record });
    } catch {
      if (controller.signal.aborted || !current()) return denied();
      res.status(400).json({ error: 'Assessment execution failed.' });
    } finally {
      clearInterval(watch);
    }
  }));
}
