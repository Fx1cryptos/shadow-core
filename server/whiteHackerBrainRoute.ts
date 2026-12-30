import type { Express, Request, Response } from 'express';
import type { AIProviderId } from '../src/types/fx1.ts';
import type { createApplicationWork } from './applicationWork.ts';
import { queryBrain } from './brain.ts';
import {
  archiveConversation,
  beginConversationRequest,
  completeConversationRequest,
  createConversation,
  failConversationRequest,
  listConversations,
  loadConversationHistory,
} from './conversations.ts';
import {
  isNeonUnavailable,
  LearningRequestError,
  loadApprovedKnowledge,
  type AccountTransactionRunner,
  type DeviceCredential,
} from './learning.ts';
import { checkInternetConnectivity } from './heart.ts';
import {
  requireServiceAuth,
  type AuthenticatedServiceRequest,
  type ServiceAuthTimingObserver,
} from './serviceAuth.ts';

const BRAIN_PATH = '/api/integrations/white-hacker/v1/brain/query';
const CONVERSATION_PATH = '/api/integrations/white-hacker/v1/conversations';
const AI_PROVIDER_IDS: AIProviderId[] = ['gemini', 'openai', 'anthropic', 'cerebras', 'ollama', 'deterministic'];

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
          conversation: {
            endpoint: BRAIN_PATH,
            createEndpoint: `${CONVERSATION_PATH}/create`,
            listEndpoint: `${CONVERSATION_PATH}/list`,
            historyEndpoint: `${CONVERSATION_PATH}/history`,
            archiveEndpoint: `${CONVERSATION_PATH}/archive`,
            streaming: false,
            crossDevice: true,
            accountScoped: true,
          },
          reasoning: ['provider-routing', 'deterministic-fallback', 'structured-response'],
          providers: ['gemini', 'openai', 'anthropic', 'cerebras', 'ollama', 'deterministic'],
          memory: ['account-scoped-approved-knowledge'],
          cancellation: 'client-disconnect',
          execution: 'recommendations-only; no remote tool execution',
        },
        unavailable: ['vision-api', 'audio-api', 'security-summary-api', 'investigation-summary-api', 'task-status-api', 'usage-api', 'audit-api'],
      });
    },
  );

  const registerConversationPost = (
    suffix: string,
    action: (body: Record<string, unknown>) => Promise<unknown>,
  ) => app.post(
    `${CONVERSATION_PATH}/${suffix}`,
    requireServiceAuth('brain:query', dependencies.serviceAuthTimingObserver),
    async (req: Request, res: Response) => {
      const body = servicePayload(req as AuthenticatedServiceRequest);
      try {
        const result = await action(body);
        res.set('Cache-Control', 'no-store').json(result);
      } catch (error) {
        sendBrainLearningError(res, error);
      }
    },
  );

  registerConversationPost('create', async (body) => {
    if (Object.keys(body).some((field) => !['accountId', 'deviceId', 'deviceToken', 'title'].includes(field))) {
      throw new LearningRequestError('Request contains unsupported fields.', 400);
    }
    if (body.title !== undefined && typeof body.title !== 'string') {
      throw new LearningRequestError('Title is invalid.', 400);
    }
    return { conversation: await createConversation(
      serviceDeviceCredential(body), body.title as string | undefined, dependencies.runAccountTransaction,
    ) };
  });

  registerConversationPost('list', async (body) => {
    if (Object.keys(body).some((field) => !['accountId', 'deviceId', 'deviceToken', 'limit', 'before'].includes(field))) {
      throw new LearningRequestError('Request contains unsupported fields.', 400);
    }
    let before: { updatedAt: string; conversationId: string } | undefined;
    if (body.before !== undefined) {
      if (typeof body.before !== 'object' || body.before === null || Array.isArray(body.before)) {
        throw new LearningRequestError('Pagination cursor is invalid.', 400);
      }
      const cursor = body.before as Record<string, unknown>;
      if (Object.keys(cursor).some((field) => !['updatedAt', 'conversationId'].includes(field)) ||
          typeof cursor.updatedAt !== 'string' || typeof cursor.conversationId !== 'string') {
        throw new LearningRequestError('Pagination cursor is invalid.', 400);
      }
      before = { updatedAt: cursor.updatedAt, conversationId: cursor.conversationId };
    }
    return listConversations(
      serviceDeviceCredential(body),
      { limit: typeof body.limit === 'number' ? body.limit : undefined, before },
      dependencies.runAccountTransaction,
    );
  });

  registerConversationPost('history', async (body) => {
    if (Object.keys(body).some((field) => ![
      'accountId', 'deviceId', 'deviceToken', 'conversationId', 'limit', 'beforeSequence',
    ].includes(field))) {
      throw new LearningRequestError('Request contains unsupported fields.', 400);
    }
    if (typeof body.conversationId !== 'string') throw new LearningRequestError('Conversation identifier is invalid.', 400);
    return loadConversationHistory(
      serviceDeviceCredential(body),
      body.conversationId,
      {
        limit: typeof body.limit === 'number' ? body.limit : undefined,
        beforeSequence: typeof body.beforeSequence === 'number' ? body.beforeSequence : undefined,
      },
      dependencies.runAccountTransaction,
    );
  });

  registerConversationPost('archive', async (body) => {
    if (Object.keys(body).some((field) => !['accountId', 'deviceId', 'deviceToken', 'conversationId'].includes(field))) {
      throw new LearningRequestError('Request contains unsupported fields.', 400);
    }
    if (typeof body.conversationId !== 'string') throw new LearningRequestError('Conversation identifier is invalid.', 400);
    return { conversation: await archiveConversation(
      serviceDeviceCredential(body), body.conversationId, dependencies.runAccountTransaction,
    ) };
  });

  const handleBrain = async (req: Request, res: Response): Promise<void> => {
    const serviceRequest = req as AuthenticatedServiceRequest;
    const body = servicePayload(serviceRequest);
    const allowedFields = new Set([
      'accountId', 'deviceId', 'deviceToken', 'prompt', 'preferredProvider', 'requestId', 'conversationId',
    ]);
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
    const prompt = stringField(body, 'prompt').trim();
    if (!prompt || prompt.length > 12_000) {
      res.status(400).json({ error: 'Prompt must contain between 1 and 12000 characters.' });
      return;
    }
    const preferredProvider = typeof body.preferredProvider === 'string' &&
      AI_PROVIDER_IDS.includes(body.preferredProvider as AIProviderId)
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
    if (body.conversationId !== undefined && typeof body.conversationId !== 'string') {
      res.status(400).json({ error: 'Conversation identifier is invalid.' });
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
    let requestStarted = false;
    try {
      const reservation = await beginConversationRequest(credential, {
        requestId,
        ...(typeof body.conversationId === 'string' ? { conversationId: body.conversationId } : {}),
        prompt,
        preferredProvider,
      }, dependencies.runAccountTransaction);
      if (reservation.state === 'completed') {
        res.set('Cache-Control', 'no-store').json(reservation.response);
        return;
      }
      if (reservation.state === 'failed') {
        throw new LearningRequestError('Request already failed. Use a new requestId to continue.', 409);
      }
      requestStarted = true;
      const conversationId = reservation.conversationId;
      if (providerController.signal.aborted) {
        await failConversationRequest(credential, requestId, dependencies.runAccountTransaction);
        return;
      }
      const learningContext = await loadApprovedKnowledge(credential, dependencies.runAccountTransaction);
      if (providerController.signal.aborted) {
        await failConversationRequest(credential, requestId, dependencies.runAccountTransaction);
        return;
      }
      const result = await runBrain({
        prompt,
        conversationHistory: reservation.history,
        preferredProvider,
        internetConnected: await checkConnectivity(false),
        operatorId: credential.accountId,
        accountId: credential.accountId,
        learningContext,
        signal: providerController.signal,
      });
      if (providerController.signal.aborted) {
        await failConversationRequest(credential, requestId, dependencies.runAccountTransaction);
        return;
      }
      const completed = await completeConversationRequest(credential, {
        requestId,
        conversationId,
        prompt,
        answer: result.content,
        provider: result.providerUsed || 'deterministic',
        model: result.modelUsed || 'unknown',
        message: { ...result },
      }, dependencies.runAccountTransaction);
      res.set('Cache-Control', 'no-store').json(completed);
    } catch (error) {
      if (requestStarted) {
        try {
          await failConversationRequest(credential, requestId, dependencies.runAccountTransaction);
        } catch {
          // Preserve the original safe response; stale requests fail closed on retry.
        }
      }
      if (!providerController.signal.aborted) sendBrainLearningError(res, error);
    } finally {
      req.off('aborted', abortOnRequestAborted);
      res.off('close', abortOnRequestClose);
    }
  };
  app.post(
    BRAIN_PATH,
    requireServiceAuth('brain:query', dependencies.serviceAuthTimingObserver),
    dependencies.track ? dependencies.track(handleBrain) : handleBrain,
  );
}
