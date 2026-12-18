import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

test('supervisor drain blocks claims, cancels active assessment work, and recovers interrupted tasks', { timeout: 10_000 }, async (t) => {
  const dataDirectory = await mkdtemp(path.join(os.tmpdir(), 'fx1-supervisor-'));
  const original = process.env.FX1_DATA_DIR;
  process.env.FX1_DATA_DIR = dataDirectory;
  t.after(async () => {
    if (original === undefined) delete process.env.FX1_DATA_DIR;
    else process.env.FX1_DATA_DIR = original;
    await rm(dataDirectory, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });
  const { enqueueTask, startBreathingSupervisor, stopBreathingSupervisor } = await import('./breathing.ts');
  const { loadState, updateState } = await import('./store.ts');
  const started = Promise.withResolvers<void>();
  const probe = Promise.withResolvers<Response>();
  const probeFetch = t.mock.method(globalThis, 'fetch', async () => {
    started.resolve();
    return probe.promise;
  });
  t.mock.timers.enable({ apis: ['setInterval'] });
  updateState((draft) => { draft.settings.airGapForced = false; draft.settings.supervisorIntervalMs = 3000; });
  enqueueTask({ idempotencyKey: 'stop-before-claim', kind: 'assessment', title: 'Synthetic queued task', payload: {} });
  startBreathingSupervisor();
  try {
    t.mock.timers.tick(3000);
    await started.promise;
    let stopped = false;
    const stop = stopBreathingSupervisor().then(() => { stopped = true; });
    await Promise.resolve();
    assert.equal(stopped, false);
    probe.resolve(new Response(null, { status: 200 }));
    await stop;
    assert.equal(loadState().tasks[0].status, 'queued');
    assert.equal(loadState().tasks[0].attempts, 0);

    const running = Promise.withResolvers<AbortSignal>();
    const cancelled = Promise.withResolvers<void>();
    probeFetch.mock.mockImplementation(async (input: RequestInfo | URL, options?: RequestInit) => {
      if (String(input).startsWith('https://dns.google/')) return new Response(null, { status: 200 });
      assert.equal(String(input), 'https://93.184.216.34/');
      assert.ok(options?.signal);
      const signal = options.signal;
      return new Promise<Response>((_resolve, reject) => {
        signal.addEventListener('abort', () => {
          cancelled.resolve();
          reject(signal.reason);
        }, { once: true });
        running.resolve(signal);
      });
    });
    updateState((draft) => {
      draft.tasks = [];
      draft.operators.push({ id: 'operator', username: 'fixture', role: 'analyst',
        createdAt: '2026-01-01', passwordHash: 'unused-fixture' });
      draft.sessions.push({ id: 'session', operatorId: 'operator', expiresAt: '2099-01-01', tokenHash: 'unused-fixture' });
      draft.scopes.push({ id: 'test-scope', name: 'fixture', target: '93.184.216.34', authorizationRef: 'fixture',
        ownerContact: 'test', approved: true, allowedModules: ['http_headers'], permittedPorts: [443],
        rateLimitPerMinute: 2, validUntil: '2099-01-01', createdAt: '2026-01-01', createdBy: 'fixture' });
    });
    enqueueTask({ idempotencyKey: 'stop-during-assessment', kind: 'assessment', title: 'Active synthetic assessment',
      authorization: { operatorId: 'operator', sessionId: 'session' },
      payload: { scopeId: 'test-scope', target: '93.184.216.34', moduleId: 'http_headers' } });
    startBreathingSupervisor();
    t.mock.timers.tick(3000);
    const signal = await running.promise;
    const inFlight = () => loadState().tasks.find((task) => task.idempotencyKey === 'stop-during-assessment');
    assert.equal(inFlight()?.status, 'running');
    assert.equal(signal.aborted, false);
    await stopBreathingSupervisor();
    await cancelled.promise;
    assert.equal(signal.aborted, true);
    assert.equal(loadState().assessments.length, 0);
    assert.equal(inFlight()?.status, 'running');
    startBreathingSupervisor();
    assert.equal(inFlight()?.status, 'failed');
    assert.match(inFlight()?.lastError ?? '', /review/);
    assert.equal(inFlight()?.attempts, 1);
    const persisted = JSON.parse(await readFile(path.join(dataDirectory, 'state.json'), 'utf8'));
    assert.equal(persisted.tasks.find((entry: { idempotencyKey: string }) =>
      entry.idempotencyKey === 'stop-during-assessment').status, 'failed');
    await stopBreathingSupervisor();
  } finally {
    probe.resolve(new Response(null, { status: 200 }));
    await stopBreathingSupervisor();
  }
});
