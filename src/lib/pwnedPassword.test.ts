import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import type { apiFetch } from './api';
import { checkPwnedPassword } from './pwnedPassword';

test('browser sends only a five-character prefix and handles padded rows locally', async () => {
  const password = 'synthetic browser example 🔒';
  const hash = createHash('sha1').update(password).digest('hex').toUpperCase();
  const signal = new AbortController().signal;
  for (const [count, found] of [[0, false], [7, true]] as const) {
    const request: typeof apiFetch = async <T>(path: string, options?: RequestInit) => {
      assert.equal(path, '/api/emailosint/password-range');
      assert.equal(options?.method, 'POST');
      assert.deepEqual(JSON.parse(String(options?.body)), { prefix: hash.slice(0, 5) });
      return { range: hash.slice(5) + ':' + count } as T;
    };
    assert.equal(await checkPwnedPassword(password, signal, request), found);
  }
});
