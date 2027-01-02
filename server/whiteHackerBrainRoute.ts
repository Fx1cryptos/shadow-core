import { createReplyChannel, dailySummary } from './ownerUpdates.ts';
import { windowLimit } from './workstationLimit.ts';
import { device } from './ownerPolicy.ts';
import { enabled } from './providerPolicy.ts';
import type { Express, Request, Response } from 'express';
import type { AIProviderId } from '../src/types/fx1.ts';
import type { createApplicationWork } from './applicationWork.ts';
import { queryBrain } from './brain.ts';
import {
  appendEvent,
  authenticateDevice,
  isNeonUnavailable,
  LearningRequestError,
  loadApprovedKnowledge,
  saveBrainInteraction,
  type AccountTransactionRunner,
  type DeviceCredential,
} from './learning.ts';
import { checkInternetConnectivity, supervisorSnapshot } from './heart.ts';
import { requireServiceAuth, type AuthenticatedServiceRequest, type ServiceAuthTimingObserver } from './serviceAuth.ts';
import { withAccountTransaction } from './neonStore.ts';
import { appendAuditLog } from './store.ts';
import { requireHeart } from './ownerHeart.ts';

const BRAIN_PATH = '/api/integrations/white-hacker/v1/brain/query';
const AI_PROVIDER_IDS: AIProviderId[] = ['gemini', 'openai', 'anthropic', 'cerebras', 'groq', 'openrouter', 'ollama', 'deterministic'];

export interface WhiteHackerBrainRouteDependencies {
  queryBrain?: typeof queryBrain;
  track?: ReturnType<typeof createApplicationWork>['track'];
  checkInternetConnectivity?: typeof checkInternetConnectivity;
  runAccountTransaction?: AccountTransactionRunner;
  serviceAuthTimingObserver?: ServiceAuthTimingObserver;
}

function servicePayload(req: AuthenticatedServiceRequest): Record<string, unknown> {
  return typeof req.body === 'object' && req.body !== null && !Array.isArray(req.body)
    ? req.body as Record<string, unknown>
    : {};
}

function serviceDeviceCredential(body: Record<string, unknown>): DeviceCredential {
  return {
    accountId: typeof body.accountId === 'string' ? body.accountId : '',
    deviceId: typeof body.deviceId === 'string' ? body.deviceId : '',
    deviceToken: typeof body.deviceToken === 'string' ? body.deviceToken : '',
  };
}

function stringField(body: Record<string, unknown>, field: string): string {
  return typeof body[field] === 'string' ? body[field] as string : '';
}

function sendBrainLearningError(res: Response, error: unknown): void {
  if (error instanceof LearningRequestError) {
    res.status(error.status).json({ error: error.message });
    return;
  }
  if (isNeonUnavailable(error)) {
    res.status(503).json({ error: 'Neon learning storage is not configured or available.' });
    return;
  }
  console.error('SHADOWCORE learning request failed; private details withheld.');
  res.status(503).json({ error: 'Learning service is temporarily unavailable.' });
}

export function registerWhiteHackerBrainRoute(
  app: Pick<Express, 'get' | 'post'>,
  dependencies: WhiteHackerBrainRouteDependencies = {},
): void {
  const runBrain = dependencies.queryBrain ?? queryBrain;
  const checkConnectivity = dependencies.checkInternetConnectivity ?? checkInternetConnectivity;

  app.get(
    '/api/integrations/white-hacker/v1/capabilities',
    requireServiceAuth('service:status:read', dependencies.serviceAuthTimingObserver),
    (_req, res) => {
      res.set('Cache-Control', 'no-store').json({
        apiVersion: 'v1',
        engine: 'SHADOWCORE',
        capabilities: {
          conversation: { endpoint: '/api/integrations/white-hacker/v1/brain/query', streaming: false },
          reasoning: ['provider-routing', 'deterministic-fallback', 'structured-response'],
          providers: enabled('llamacpp') ? [...AI_PROVIDER_IDS, 'llamacpp'] : AI_PROVIDER_IDS,
          memory: ['account-scoped-approved-knowledge'],
          cancellation: 'client-disconnect',
          execution: 'recommendations-only; no remote tool execution',
        },
        unavailable: ['vision-api', 'audio-api', 'security-summary-api', 'investigation-summary-api', 'task-status-api', 'usage-api', 'audit-api'],
      });
    },
  );

  const channel = createReplyChannel();
  const admit = windowLimit(12);
  const transaction = dependencies.runAccountTransaction ?? withAccountTransaction;
  for (const type of ['receive', 'daily', 'heartbeat'] as const) {
    const handler = async (req: AuthenticatedServiceRequest, res: Response) => {
      res.set('Cache-Control', 'no-store');
      const body = servicePayload(req);
      if (Object.keys(body).some(k => !['accountId', 'deviceId', 'deviceToken'].includes(k))) {
        res.sendStatus(400);
        return;
      }
      const credential = serviceDeviceCredential(body);
      credential.recheck = req.recheckOwner;
      const { accountId, deviceId } = credential;
      if (!admit(accountId + ':' + deviceId)) {
        res.sendStatus(429);
        return;
      }
      const controller = new AbortController();
      const close = () => controller.abort();
      res.once('close', close);
      try {
        const summary = await transaction(accountId, async client => {
          await authenticateDevice(client, credential);
          if (type === 'daily') return dailySummary(client, accountId);
          if (type === 'heartbeat') {
            const beat = supervisorSnapshot();
            await appendEvent(client, accountId, deviceId, 'heart.beat', beat);
            credential.recheck?.();
            return beat;
          }
        });
        credential.recheck?.();
        if (controller.signal.aborted) return;
        if (type !== 'receive') {
          res.json(summary);
          return;
        }
        // Release the DB connection before waiting, then revalidate both grants and token.
        const wait = channel.receive(accountId, deviceId, controller.signal);
        if (!wait) {
          res.sendStatus(409);
          return;
        }
        const reply = await wait;
        if (controller.signal.aborted) return;
        if (!reply) {
          res.status(204).end();
          return;
        }
        await transaction(accountId, async client => {
          await authenticateDevice(client, credential);
          // Authorization to return the answer, not proof the client received it.
          await appendEvent(client, accountId, deviceId, 'reply.authorized', { interactionId: reply.interactionId });
          credential.recheck?.();
        });
        credential.recheck?.();
        if (!controller.signal.aborted) res.json(reply);
      } catch (error) {
        if (!controller.signal.aborted) sendBrainLearningError(res, error);
      } finally {
        res.off('close', close);
      }
    };
    app.post('/api/integrations/white-hacker/v1/owner/' + type,
      requireHeart(type === 'daily' ? 'learning:read' : type === 'heartbeat' ? 'devices:read' : 'brain:query'),
      dependencies.track ? dependencies.track(handler) : handler);
  }

  const handleBrain = async (req: Request, res: Response): Promise<void> => {
    const serviceRequest = req as AuthenticatedServiceRequest;
    const body = servicePayload(serviceRequest);
    const allowedFields = new Set(['accountId', 'deviceId', 'deviceToken', 'prompt', 'preferredProvider', 'requestId', 'replyDeviceId']);
    const target = body.replyDeviceId;
    if (target !== undefined && (!device(target) || target === body.deviceId)) {
      res.status(400).json({ error: 'Invalid reply device.' });
      return;
    }
    if (Object.keys(body).some((field) => !allowedFields.has(field))) {
      res.status(400).json({ error: 'Request contains unsupported fields.' });
      return;
    }
    if (['accountId', 'deviceId', 'deviceToken'].some((field) =>
      body[field] !== undefined && (typeof body[field] !== 'string' || (body[field] as string).length > 256))) {
      res.status(400).json({ error: 'Device credential fields are invalid.' });
      return;
    }
    const credential = serviceDeviceCredential(body);
    credential.recheck = serviceRequest.recheckOwner;
    const prompt = stringField(body, 'prompt').trim();
    if (!prompt || prompt.length > 12_000) {
      res.status(400).json({ error: 'Prompt must contain between 1 and 12000 characters.' });
      return;
    }
    const preferredProvider = typeof body.preferredProvider === 'string' &&
      (AI_PROVIDER_IDS.includes(body.preferredProvider as AIProviderId) ||
        (body.preferredProvider === 'llamacpp' && enabled('llamacpp')))
      ? body.preferredProvider as AIProviderId
      : undefined;
    if (body.preferredProvider !== undefined && !preferredProvider) {
      res.status(400).json({ error: 'AI provider is not supported.' });
      return;
    }
    const requestId = typeof body.requestId === 'string' &&
      /^[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(body.requestId)
      ? body.requestId
      : '';
    if (!requestId) {
      res.status(400).json({ error: 'A valid requestId is required.' });
      return;
    }

    const providerController = new AbortController();
    const abortOnRequestClose = () => {
      if (!res.writableEnded) providerController.abort();
    };
    const abortOnRequestAborted = () => providerController.abort();
    req.once('aborted', abortOnRequestAborted);
    res.once('close', abortOnRequestClose);
    if (req.aborted || res.destroyed) providerController.abort();
    try {
      const learningContext = await loadApprovedKnowledge(credential, dependencies.runAccountTransaction);
      if (providerController.signal.aborted) return;
      const internetConnected = await checkConnectivity(false);
      await transaction(credential.accountId, client => authenticateDevice(client, credential));
      if (providerController.signal.aborted) return;
      credential.recheck?.();
      const result = await runBrain({
        prompt,
        preferredProvider,
        internetConnected,
        assertWorkstationAccess: credential.recheck,
        operatorId: credential.accountId,
        accountId: credential.accountId,
        learningContext,
        signal: providerController.signal,
      });
      if (providerController.signal.aborted) return;
      if (preferredProvider !== 'deterministic' &&
          (result.offlineFallback === true || result.providerUsed === 'deterministic')) {
        res.status(503).json({ error: 'No generative AI provider is currently available.' });
        return;
      }
      const interactionId = await saveBrainInteraction(credential, {
        prompt,
        answer: result.content,
        provider: result.providerUsed || 'deterministic',
        model: result.modelUsed || 'unknown',
        requestId,
      }, dependencies.runAccountTransaction);
      credential.recheck?.();
      appendAuditLog({ actor: 'white-hacker', role: 'service', actorType: 'service',
        serviceId: 'white-hacker', serviceKeyId: serviceRequest.service!.keyId,
        action: 'heart:brain:complete', outcome: 'success', detail: 'Authorized interaction persisted.' });
      if (typeof target === 'string') {
        channel.offer(credential.accountId, target, { interactionId, answer: result.content });
      }
      res.json({ interactionId, requestId, message: result });
    } catch (error) {
      if (!providerController.signal.aborted) sendBrainLearningError(res, error);
    } finally {
      req.off('aborted', abortOnRequestAborted);
      res.off('close', abortOnRequestClose);
    }
  };
  app.post(
    BRAIN_PATH,
    requireHeart('brain:query', dependencies.serviceAuthTimingObserver),
    dependencies.track ? dependencies.track(handleBrain) : handleBrain,
  );
}
