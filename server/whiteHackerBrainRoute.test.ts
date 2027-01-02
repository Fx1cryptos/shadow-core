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
  registerWhiteHackerBrainRoute({
    get: () => undefined as never,
    post: (_path: string, ...routeHandlers: Array<(...args: any[]) => unknown>) => {
      if (_path === '/api/integrations/white-hacker/v1/brain/query') handlers.push(...routeHandlers);
      return undefined as never;
    },
  } as never, {
    checkInternetConnectivity: async () => false,
    runAccountTransaction: (async (_accountId, operation) => {
      transactionCalls += 1;
      return operation({
        query: async (sql: string) => {
          assert.doesNotMatch(sql, /INSERT INTO fx1_brain_interactions/);
          return sql.includes('UPDATE fx1_devices')
            ? { rowCount: 1, rows: [{ device_id: '123e4567-e89b-42d3-a456-426614174000' }] }
            : { rowCount: 0, rows: [] };
        },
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
  // Knowledge read and pre-provider device recheck only; no interaction write.
  assert.equal(transactionCalls, 2);
  assert.equal(response.jsonCalls, 0);
});

test('deterministic offline fallback is reported as unavailable and is not saved as an AI answer', async () => {
  const handlers: Array<(...args: any[]) => unknown> = [];
  let insertedInteraction = false;
  registerWhiteHackerBrainRoute({
    get: () => undefined as never,
    post: (_path: string, ...routeHandlers: Array<(...args: any[]) => unknown>) => {
      if (_path === '/api/integrations/white-hacker/v1/brain/query') handlers.push(...routeHandlers);
      return undefined as never;
    },
  } as never, {
    checkInternetConnectivity: async () => false,
    runAccountTransaction: (async (_accountId, operation) => operation({
      query: async (sql: string) => {
        if (sql.includes('UPDATE fx1_devices')) return { rowCount: 1, rows: [{ device_id: '123e4567-e89b-42d3-a456-426614174000' }] };
        if (sql.includes('INSERT INTO fx1_brain_interactions')) insertedInteraction = true;
        return { rowCount: 0, rows: [] };
      },
    } as unknown as PoolClient)) as AccountTransactionRunner,
    queryBrain: async () => ({
      content: 'Deterministic fallback text', providerUsed: 'deterministic', modelUsed: 'offline',
      offlineFallback: true, inconsistencies: [], nextSteps: [], proposals: [],
    }),
  });

  const request = Object.assign(new EventEmitter(), {
    aborted: false,
    body: {
      accountId: `fx1_${'a'.repeat(64)}`,
      deviceId: '123e4567-e89b-42d3-a456-426614174000',
      deviceToken: 'A'.repeat(43),
      requestId: '123e4567-e89b-42d3-a456-426614174001',
      prompt: 'synthetic provider-unavailable check',
    },
  }) as Request;
  const responseState: { statusCode: number; body?: unknown } = { statusCode: 200 };
  const response = Object.assign(new EventEmitter(), {
    writableEnded: false,
    destroyed: false,
    status(code: number) { responseState.statusCode = code; return this; },
    json(body: unknown) { responseState.body = body; return this; },
  }) as unknown as Response;
  const handler = handlers[1] as (req: Request, res: Response, next: (error?: unknown) => void) => Promise<void>;
  await handler(request, response, (error) => { if (error) throw error; });
  assert.equal(responseState.statusCode, 503);
  assert.deepEqual(responseState.body, { error: 'No generative AI provider is currently available.' });
  assert.equal(insertedInteraction, false);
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
      conversation: { endpoint: '/api/integrations/white-hacker/v1/brain/query', streaming: false },
      reasoning: ['provider-routing', 'deterministic-fallback', 'structured-response'],
      providers: ['gemini', 'openai', 'anthropic', 'cerebras', 'groq', 'openrouter', 'ollama', 'deterministic'],
      memory: ['account-scoped-approved-knowledge'],
      cancellation: 'client-disconnect',
      execution: 'recommendations-only; no remote tool execution',
    },
    unavailable: ['vision-api', 'audio-api', 'security-summary-api', 'investigation-summary-api', 'task-status-api', 'usage-api', 'audit-api'],
  });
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
