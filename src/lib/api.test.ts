import assert from 'node:assert/strict';
import { test } from 'node:test';
import { getAuthToken, setAuthToken, signOut } from './api.ts';

test('signOut clears local authentication before requesting revocation with the captured token', async () => {
  setAuthToken('old-session');
  let session: string | null = 'old-session';
  let resolveRequest!: (response: Response) => void;
  const requests: Array<{ input: RequestInfo | URL; init?: RequestInit }> = [];

  signOut(() => { session = null; }, (input, init) => {
    requests.push({ input, init });
    return new Promise<Response>((resolve) => { resolveRequest = resolve; });
  });

  assert.equal(getAuthToken(), null);
  assert.equal(session, null);
  assert.equal(requests[0]?.input, '/api/auth/logout');
  assert.equal(requests[0]?.init?.method, 'POST');
  assert.equal(new Headers(requests[0]?.init?.headers).get('Authorization'), 'Bearer old-session');

  session = 'new-session';
  setAuthToken('new-session-token');
  resolveRequest(new Response(null, { status: 200 }));
  await Promise.resolve();
  assert.equal(session, 'new-session');
  assert.equal(getAuthToken(), 'new-session-token');
  setAuthToken(null);
});

test('signOut skips revocation when there is no token', () => {
  setAuthToken(null);
  let calls = 0;
  let session: string | null = 'local-session';

  signOut(() => { session = null; }, async () => {
    calls += 1;
    return new Response(null, { status: 200 });
  });

  assert.equal(session, null);
  assert.equal(calls, 0);
});

test('signOut stays local when logout revocation fails', async () => {
  setAuthToken('offline-session');
  let session: string | null = 'offline-session';

  signOut(() => { session = null; }, async () => {
    throw new TypeError('offline');
  });

  assert.equal(session, null);
  assert.equal(getAuthToken(), null);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(session, null);
  assert.equal(getAuthToken(), null);
});
