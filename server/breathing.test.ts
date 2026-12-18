import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

test('supervisor stop waits for an active tick and prevents another claim', async (t) => {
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
  t.mock.method(globalThis, 'fetch', async () => {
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
  } finally {
    probe.resolve(new Response(null, { status: 200 }));
    await stopBreathingSupervisor();
  }
});
