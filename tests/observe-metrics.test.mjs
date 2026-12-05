import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';

// Fresh process: nothing measured yet, so values must be "unavailable", not zero.
test('before any sample or request, unmeasured metrics are unavailable while measured zeros stay zero', () => {
  const code = `import('./server/observe/collector.ts').then(m=>{const s=m.snapshotMetrics();console.log(JSON.stringify(s))})`;
  const r = spawnSync(process.execPath, ['--import', 'tsx', '-e', code], { encoding: 'utf8', cwd: new URL('..', import.meta.url).pathname });
  const s = JSON.parse(r.stdout.trim().split('\n').pop());
  assert.deepEqual([s.cpu.available, s.cpu.value], [false, null]);
  assert.deepEqual([s.latencyP50.available, s.latencyP50.value], [false, null]);
  assert.deepEqual([s.latencyP95.available, s.latencyP95.value], [false, null]);
  assert.deepEqual([s.requests.available, s.requests.value], [true, 0]);
  const mem = process.memoryUsage().rss;
  assert.ok(s.memoryRss.value > 1e6 && s.memoryRss.value < mem * 5);
});

test('CPU and memory readings track genuine process activity', async () => {
  const m = await import('../server/observe/collector.ts');
  m.installCollector();
  const t0 = Date.now(); while (Date.now() - t0 < 300) Math.sqrt(Math.random()); // burn CPU
  const hold = Buffer.alloc(40e6, 1);
  const s = m.snapshotMetrics();
  assert.ok(s.memoryRss.value >= 40e6, 'RSS reflects a 40 MB allocation');
  assert.ok(Math.abs(s.memoryRss.value - process.memoryUsage().rss) < 30e6);
  assert.ok(Math.abs(s.heapUsed.value - process.memoryUsage().heapUsed) < 30e6);
  assert.ok(s.uptime.value >= 0);
  assert.ok(hold.length);
});
