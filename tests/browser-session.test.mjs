import assert from 'node:assert/strict';
import test from 'node:test';
import { currentBrowserSession, loginBrowserSession, logoutBrowserSession } from '../src/lib/browserAuth.ts';
import { apiFetch, onSessionExpired } from '../src/lib/api.ts';

const admin = { id: 'fixture-admin', username: 'fixture', role: 'admin' };
const json = (data, status = 200) => Response.json(data, { status });
const missing = () => json({ error: 'Session invalid or expired' }, 401);

function apiFixture(t, replies) {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, options) => {
    calls.push([path, options]);
    assert.ok(replies.length, 'Unexpected API request');
    return replies.shift();
  });
  return calls;
}

test('login verifies a cookie-backed identity before showing the dashboard', async (t) => {
  const calls = apiFixture(t, [json({ user: admin }), json({ user: admin })]);
  assert.deepEqual(await loginBrowserSession('fixture', 'synthetic'), { user: admin });
  assert.deepEqual(calls.map(([path, options]) => [path, options.method]), [
    ['/api/auth/login', 'POST'],
    ['/api/auth/me', undefined],
  ]);
  assert.ok(calls.every(([, options]) =>
    options.credentials === 'same-origin' && options.mode === 'same-origin' &&
    options.redirect === 'error' && options.cache === 'no-store' &&
    options.headers.get('X-FX1-Client') === 'studio' && !options.headers.has('Authorization')));
});

test('a login response is not sufficient when the cookie is absent or points to a different operator', async (t) => {
  apiFixture(t, [json({ user: admin }), missing(), json({ user: admin }), json({ user: { ...admin, id: 'other' } })]);
  for (let i = 0; i < 2; i++) await assert.rejects(loginBrowserSession('fixture', 'synthetic'), { status: 502 });
});

test('logout requires the Express response and confirmation that the old session no longer works', async (t) => {
  const replies = [new Response('<html>Vite fallback</html>'), new Response(null, { status: 204 }), json({ user: admin }),
    new Response(null, { status: 204 }), missing(), missing(), missing()];
  const calls = apiFixture(t, replies);
  await assert.rejects(logoutBrowserSession(), { status: 502 });
  assert.equal(calls.length, 1);
  await assert.rejects(logoutBrowserSession(), { status: 502 });
  await logoutBrowserSession();
  await logoutBrowserSession(); // An already expired session also needs /me confirmation.
  assert.equal(replies.length, 0);
});

test('only a real Express session rejection clears a signed-in view; host errors and role denials do not', async (t) => {
  apiFixture(t, [new Response('<html>Access protection</html>', { status: 401 }), missing(),
    new Response(null, { status: 503 }), json({ error: 'Insufficient role permissions' }, 403), missing()]);
  let expired = 0;
  const cleanup = onSessionExpired(() => { expired++; });
  t.after(cleanup);
  await assert.rejects(currentBrowserSession(), { status: 502 });
  assert.equal(await currentBrowserSession(), null);
  await assert.rejects(apiFetch('/api/admin/dashboard'), { status: 503 });
  await assert.rejects(apiFetch('/api/admin/dashboard'), { status: 403 });
  assert.equal(expired, 0);
  await assert.rejects(apiFetch('/api/admin/dashboard'), { status: 401 });
  assert.equal(expired, 1);
});
