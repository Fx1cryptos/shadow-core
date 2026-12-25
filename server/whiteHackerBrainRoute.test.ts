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
    post: (_path: string, ...routeHandlers: Array<(...args: any[]) => unknown>) => {
      handlers.push(...routeHandlers);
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
