import https from 'node:https';
import { EventEmitter } from 'node:events';
import dns from 'node:dns/promises';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

// Extra headroom covers Windows filesystem durability overhead, not slower application semantics.
test('supervisor drain blocks claims, cancels active assessment work, and recovers interrupted tasks', { timeout: 60_000 }, async (t) => {
  const dataDirectory = await mkdtemp(path.join(os.tmpdir(), 'fx1-supervisor-'));
  const original = process.env.FX1_DATA_DIR;
  process.env.FX1_DATA_DIR = dataDirectory;
  t.after(async () => {
    if (original === undefined) delete process.env.FX1_DATA_DIR;
    else process.env.FX1_DATA_DIR = original;
    await rm(dataDirectory, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });
  const { enqueueTask, startBreathingSupervisor, stopBreathingSupervisor } = await import('./breathing.ts');
  const { loadState, updateState, readAuditLogs } = await import('./store.ts');
  const { MAX_QUEUE_RECORDS, QueueCapacityError } = await import('./queueClaims.ts');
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
    probeFetch.mock.mockImplementation(async () => new Response(null, { status: 200 }));
    const outbound = t.mock.method(https, 'request', (options: https.RequestOptions) => {
      assert.equal(options.hostname, '93.184.216.34');
      const signal = options.signal;
      assert.ok(signal);
      const request = new EventEmitter();
      signal.addEventListener('abort', () => {
        cancelled.resolve();
        request.emit('error', signal.reason);
      }, { once: true });
      return Object.assign(request, { end: () => running.resolve(signal) });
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

    let lookupStarted = Promise.withResolvers<void>();
    let lookupDone = Promise.withResolvers<Array<{ address: string; family: number }>>();
    t.mock.method(dns, 'lookup', () => {
      lookupStarted.resolve();
      return lookupDone.promise;
    });
    let attemptedHttp = 0;
    outbound.mock.mockImplementation(() => {
      attemptedHttp++;
      throw Error('Unexpected outbound HTTPS');
    });
    probeFetch.mock.mockImplementation(async (input: RequestInfo | URL) => {
      if (String(input).startsWith('https://dns.google/')) return new Response(null, { status: 200 });
      attemptedHttp++;
      return new Response(null, { status: 200 });
    });
    const changes = ['session', 'scope', 'role', 'expiry', 'session-expiry'] as const;
    for (const change of changes) {
      lookupStarted = Promise.withResolvers<void>();
      lookupDone = Promise.withResolvers<Array<{ address: string; family: number }>>();
      updateState((draft) => {
        draft.tasks = [];
        draft.operators[0].role = 'analyst';
        draft.sessions = [{ id: 'session', operatorId: 'operator', expiresAt: '2099-01-01', tokenHash: 'unused-fixture' }];
        Object.assign(draft.scopes[0], { target: 'synthetic.example', approved: true, validUntil: '2099-01-01', rateLimitPerMinute: 100 });
      });
      const revoked = enqueueTask({ idempotencyKey: `revoke-${change}`, kind: 'assessment', title: 'Synthetic delayed assessment',
        authorization: { operatorId: 'operator', sessionId: 'session' },
        payload: { scopeId: 'test-scope', target: 'synthetic.example', moduleId: 'http_headers' } }).task;
      startBreathingSupervisor();
      t.mock.timers.tick(3000);
      await lookupStarted.promise;
      assert.equal(loadState().tasks.find((task) => task.id === revoked.id)?.status, 'running');
      updateState((draft) => {
        if (change === 'session') draft.sessions = [];
        if (change === 'scope') draft.scopes[0].approved = false;
        if (change === 'role') draft.operators[0].role = 'viewer';
        if (change === 'expiry') draft.scopes[0].validUntil = '2000-01-01';
        if (change === 'session-expiry') draft.sessions[0].expiresAt = '2000-01-01';
      });
      lookupDone.resolve([{ address: '93.184.216.34', family: 4 }]);
      for (let i = 0; i < 8; i++) await Promise.resolve();
      assert.equal(attemptedHttp, 0, `${change} must prevent HTTP`);
      assert.equal(loadState().assessments.length, 0);
      const failed = loadState().tasks.find((task) => task.id === revoked.id);
      assert.equal(failed?.status, 'failed');
      assert.equal(failed?.claim, undefined);
      await stopBreathingSupervisor();
    }

    updateState((draft) => {
      draft.tasks = Array.from({ length: MAX_QUEUE_RECORDS }, (_, index) => ({
        id: `terminal-${index}`, idempotencyKey: `terminal-${index}`, kind: 'assessment', title: 'retained',
        payload: {}, status: 'completed', attempts: 1, maxAttempts: 1,
        createdAt: '2026-01-01', updatedAt: '2026-01-01',
      }));
    });
    assert.throws(() => enqueueTask({ idempotencyKey: 'overflow', kind: 'assessment', title: 'rejected', payload: {},
      authorization: { operatorId: 'operator', sessionId: 'session' } }), QueueCapacityError);
    assert.equal(loadState().tasks.length, MAX_QUEUE_RECORDS);
    assert.ok(readAuditLogs().some((entry) => entry.action === 'breathing:task:enqueue' && entry.outcome === 'denied'));
  } finally {
    probe.resolve(new Response(null, { status: 200 }));
    await stopBreathingSupervisor();
  }
});
