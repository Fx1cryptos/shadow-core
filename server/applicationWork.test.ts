import assert from 'node:assert/strict';
import { once } from 'node:events';
import { request } from 'node:http';
import { test } from 'node:test';
import express from 'express';
import { createApplicationWork } from './applicationWork.ts';

test('a disconnected HTTP client does not release admitted work from the drain', { timeout: 5_000 }, async () => {
  const work = createApplicationWork();
  const app = express();
  const admitted = Promise.withResolvers<void>();
  const finish = Promise.withResolvers<void>();
  const completion: string[] = [];
  app.get('/work', work.track(async (_req, res) => {
    res.once('close', admitted.resolve);
    res.flushHeaders();
    await finish.promise;
    completion.push('handler');
  }));
  const listener = app.listen(0, '127.0.0.1');
  try {
    await once(listener, 'listening');
    const address = listener.address();
    assert.ok(address && typeof address === 'object');
    const url = `http://127.0.0.1:${address.port}/work`;
    const client = request(url, { agent: false });
    client.on('error', () => {});
    client.end();
    await once(client, 'response');
    client.destroy();
    await admitted.promise;
    const drained = work.drain().then(() => completion.push('drain'));
    const rejected = await fetch(url);
    assert.equal(rejected.status, 503);
    await rejected.text();
    assert.deepEqual(completion, []);
    finish.resolve();
    await drained;
    assert.deepEqual(completion, ['handler', 'drain']);
  } finally {
    finish.resolve();
    await new Promise<void>((resolve) => listener.close(() => resolve()));
  }
});
