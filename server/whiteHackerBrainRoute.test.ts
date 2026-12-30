import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { test } from 'node:test';
import type { PoolClient } from 'pg';
import type { Request, Response } from 'express';
import { registerWhiteHackerBrainRoute } from './whiteHackerBrainRoute.ts';
import type { AccountTransactionRunner } from './learning.ts';

test('client disconnect aborts Brain work and prevents interaction persistence', async () => {
  const handlers: Array<(...args: any[]) => unknown> = [];
  let resolveProviderStart!: () => void;
  const providerStart = new Promise<void>((resolve) => { resolveProviderStart = resolve; });
  let receivedSignal: AbortSignal | undefined;
  let transactionCalls = 0;
  let brainRoutePath = '';
  registerWhiteHackerBrainRoute({
    get: () => undefined as never,
    post: (path: string, ...routeHandlers: Array<(...args: any[]) => unknown>) => {
      if (path === '/api/integrations/white-hacker/v1/brain/query') {
        brainRoutePath = path;
        handlers.push(...routeHandlers);
      }
      return undefined as never;
    },
  } as never, {
    checkInternetConnectivity: async () => false,
    runAccountTransaction: (async (_accountId, operation) => {
      transactionCalls += 1;
      return operation({
        query: async (sql: string) => sql.includes('UPDATE fx1_devices')
          ? { rowCount: 1, rows: [{ device_id: '123e4567-e89b-42d3-a456-426614174000' }] }
          : { rowCount: 0, rows: [] },
      } as unknown as PoolClient);
    }) as AccountTransactionRunner,
    queryBrain: async (params) => {
      assert.ok(params.signal);
      assert.equal(params.accountId, `fx1_${'a'.repeat(64)}`);
      receivedSignal = params.signal;
      resolveProviderStart();
      return new Promise((_, reject) => {
        params.signal!.addEventListener('abort', () => reject(new Error('synthetic cancellation')), { once: true });
      });
    },
  });

  assert.equal(handlers.length, 2);
  assert.equal(brainRoutePath, '/api/integrations/white-hacker/v1/brain/query');

  const request = Object.assign(new EventEmitter(), {
    aborted: false,
    body: {
      accountId: `fx1_${'a'.repeat(64)}`,
      deviceId: '123e4567-e89b-42d3-a456-426614174000',
      deviceToken: 'A'.repeat(43),
      requestId: '123e4567-e89b-42d3-a456-426614174001',
      prompt: 'synthetic cancellation test',
    },
  }) as Request;
  const response = Object.assign(new EventEmitter(), {
    writableEnded: false,
    destroyed: false,
    jsonCalls: 0,
    status: () => response,
    json: () => { response.jsonCalls += 1; return response; },
  }) as unknown as Response & { jsonCalls: number };

  const routeHandler = handlers[1] as (req: Request, res: Response, next: (error?: unknown) => void) => Promise<void>;
  const routePromise = routeHandler(request, response, (error) => { if (error) throw error; });
  await providerStart;
  response.emit('close');
  await routePromise;
  assert.equal(receivedSignal?.aborted, true);
  assert.equal(transactionCalls, 3);
  assert.equal(response.jsonCalls, 0);
});

test('capabilities route exposes only the implemented signed API surface', () => {
  let path = '';
  let handler: ((req: Request, res: Response) => void) | undefined;
  registerWhiteHackerBrainRoute({
    get: (routePath: string, ...routeHandlers: Array<(...args: any[]) => unknown>) => {
      path = routePath;
      handler = routeHandlers[1] as (req: Request, res: Response) => void;
      return undefined as never;
    },
    post: () => undefined as never,
  } as never);
  assert.equal(path, '/api/integrations/white-hacker/v1/capabilities');
  let payload: unknown;
  const response = {
    set: () => response,
    json: (value: unknown) => { payload = value; return response; },
  } as unknown as Response;
  handler!({} as Request, response);
  assert.deepEqual(payload, {
    apiVersion: 'v1',
    engine: 'SHADOWCORE',
    capabilities: {
      conversation: {
        endpoint: '/api/integrations/white-hacker/v1/brain/query',
        createEndpoint: '/api/integrations/white-hacker/v1/conversations/create',
        listEndpoint: '/api/integrations/white-hacker/v1/conversations/list',
        historyEndpoint: '/api/integrations/white-hacker/v1/conversations/history',
        archiveEndpoint: '/api/integrations/white-hacker/v1/conversations/archive',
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
});

test('conversation create, list, history, and archive routes are registered behind service authentication', () => {
  const routes: Array<{ path: string; middleware: Array<(...args: any[]) => unknown> }> = [];
  registerWhiteHackerBrainRoute({
    get: () => undefined as never,
    post: (path: string, ...middleware: Array<(...args: any[]) => unknown>) => {
      routes.push({ path, middleware });
      return undefined as never;
    },
  } as never);
  const conversationRoutes = routes.filter((route) => route.path.includes('/conversations/'));
  assert.deepEqual(conversationRoutes.map((route) => route.path).sort(), [
    '/api/integrations/white-hacker/v1/conversations/archive',
    '/api/integrations/white-hacker/v1/conversations/create',
    '/api/integrations/white-hacker/v1/conversations/history',
    '/api/integrations/white-hacker/v1/conversations/list',
  ]);
  assert.ok(conversationRoutes.every((route) => route.middleware.length === 2 && route.middleware.every((handler) => typeof handler === 'function')));
});

test('Brain route rejects unknown fields before account or provider work', async () => {
  let handler: ((req: Request, res: Response) => Promise<void>) | undefined;
  registerWhiteHackerBrainRoute({
    get: () => undefined as never,
    post: (_path: string, ...routeHandlers: Array<(...args: any[]) => unknown>) => {
      handler = routeHandlers[1] as (req: Request, res: Response) => Promise<void>;
      return undefined as never;
    },
  } as never, {
    queryBrain: async () => { throw new Error('must not run'); },
  });
  let statusCode = 200;
  let payload: unknown;
  const response = {
    status: (code: number) => { statusCode = code; return response; },
    json: (value: unknown) => { payload = value; return response; },
  } as unknown as Response;
  const request = Object.assign(new EventEmitter(), {
    body: { prompt: 'hello', requestId: '123e4567-e89b-42d3-a456-426614174001', systemInstruction: 'override' },
    aborted: false,
  }) as Request;
  await handler!(request, response);
  assert.equal(statusCode, 400);
  assert.deepEqual(payload, { error: 'Request contains unsupported fields.' });
});
