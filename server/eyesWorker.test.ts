import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createEyesWorker } from './eyesWorker.ts';

const start = (script: string, timeout = 2000) => createEyesWorker(
  () => ({ executable: process.execPath, args: ['-e', script] }), timeout);
const sample = Buffer.from('fixture');
const signal = () => new AbortController().signal;

test('worker start errors and crashes become unavailable without diagnostic text', async () => {
  const absent = createEyesWorker(() => ({ executable: process.execPath + '-missing', args: [] }));
  await assert.rejects(absent(sample, 'image/png', () => {}, signal()), { status: 503 });
  await assert.rejects(start('console.error("private diagnostic");process.exit(7)')(
    sample, 'image/png', () => {}, signal()), { status: 503, message: 'Image processing unavailable.' });
});

test('worker deadline stops a stalled decoder', async () => {
  await assert.rejects(start('setInterval(() => {}, 100)', 150)(
    sample, 'image/png', () => {}, signal()), { status: 504 });
});

test('in-flight HEART failure cancels the decoder', async () => {
  let checks = 0;
  const revoked = new Error('Revoked fixture grant.');
  await assert.rejects(start('setInterval(() => {}, 100)')(
    sample, 'image/png', () => { if (++checks > 1) throw revoked; }, signal()), revoked);
});

test('invalid or excessive worker output is discarded', async () => {
  for (const output of ['{}', 'a'.repeat(8192)]) {
    await assert.rejects(start('console.log(' + JSON.stringify(output) + ')')(
      sample, 'image/png', () => {}, signal()), { status: 503 });
  }
});

test('worker relays only validated quality metadata', async () => {
  const result = { width: 32, height: 32, quality: {
    meanBrightness: 110, darkFraction: 0, brightFraction: 0.5, laplacianVariance: 45,
  } };
  const script = 'console.log(JSON.stringify(' + JSON.stringify({ ...result, undocumented: 'ignored' }) + '))';
  assert.deepEqual(await start(script)(sample, 'image/png', () => {}, signal()), result);
});
