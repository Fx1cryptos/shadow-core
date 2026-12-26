import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { AuthSession, BrainMessage } from '../types/fx1.ts';
import { createBrainSessionBoundary } from './brainSession.ts';
import { loadWorkspaceSnapshot, saveWorkspaceSnapshot } from './offlineStore.ts';

test('shared profile drops legacy brain cache while preserving workspace data offline', async (t) => {
  const rows = new Map<string, { value: unknown }>([
    ['brainMessages', { value: [{ content: 'legacy private conversation' }] }],
    ['scopes', { value: [{ id: 'unrelated-scope' }] }],
  ]);
  const original = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
  // Exercise the exact cache key and transaction operations without a browser dependency.
  let denyDeletion = true;
  const factory = { open() {
    const req = { result: {
      close() {},
      transaction() {
        const tx: { oncomplete?: () => void } = {};
        return Object.assign(tx, { objectStore: () => ({
          get(key: string) {
            const get: { result?: unknown; onsuccess?: () => void } = { result: rows.get(key) };
            queueMicrotask(() => get.onsuccess?.());
            return get;
          },
          delete(key: string) {
            if (denyDeletion) throw new Error('storage denied');
            rows.delete(key);
            queueMicrotask(() => tx.oncomplete?.());
          },
          put(row: { key: string; value: unknown }) {
            rows.set(row.key, { value: row.value });
            queueMicrotask(() => tx.oncomplete?.());
          },
        }) });
      },
    }, onsuccess: undefined as (() => void) | undefined };
    queueMicrotask(() => req.onsuccess?.());
    return req;
  } };
  Object.defineProperty(globalThis, 'indexedDB', { configurable: true, value: factory });
  t.after(() => {
    if (original) Object.defineProperty(globalThis, 'indexedDB', original);
    else Reflect.deleteProperty(globalThis, 'indexedDB');
  });
  const denied = await loadWorkspaceSnapshot();
  assert.equal(denied.historyCleared, false);
  assert.ok(rows.has('brainMessages'));
  assert.doesNotMatch(JSON.stringify(denied), /legacy private/);
  denyDeletion = false;
  const workspace = await loadWorkspaceSnapshot();
  assert.equal(workspace.historyCleared, true);
  assert.deepEqual(workspace.scopes, [{ id: 'unrelated-scope' }]);
  assert.ok(!('brainMessages' in workspace));
  assert.equal(rows.has('brainMessages'), false);
  await saveWorkspaceSnapshot({ brainMessages: ['stale callback'] } as never);
  assert.equal(rows.has('brainMessages'), false);
  assert.ok(rows.has('scopes'));
});

test('a second operator never adopts prior or delayed history after logout or failed refresh', async () => {
  const session = (id: string): AuthSession => ({
    token: 'synthetic', expiresAt: '2099-01-01',
    user: { id, username: id, role: 'analyst', createdAt: '2026-01-01' },
  });
  const msg = (id: string, ownerOperatorId?: string): BrainMessage =>
    ({ id, ownerOperatorId, content: id, contextEvidenceIds: [], role: 'user', createdAt: '2026-01-01' });
  const alice = session('alice');
  const bob = session('bob');
  const guard = createBrainSessionBoundary();
  let visible: BrainMessage[] = [];
  const clear = () => { visible = []; };
  const apply = async (s: AuthSession, work: Promise<BrainMessage[]>) => {
    try {
      const data = guard.ownMessages(s, await work);
      if (data !== null) visible = data;
    } catch {
      if (guard.isCurrent(s)) clear();
    }
  };

  guard.change(alice, clear);
  await apply(alice, Promise.resolve([msg('private', 'alice'), msg('unowned'), msg('other', 'bob')]));
  assert.deepEqual(visible.map((m) => m.id), ['private']);
  const delayed = Promise.withResolvers<BrainMessage[]>();
  const oldRefresh = apply(alice, delayed.promise);
  guard.change(null, clear); // logout; offline revocation need not finish first
  assert.equal(visible.length, 0);
  guard.change(bob, clear);
  await apply(bob, Promise.reject(new TypeError('offline')));
  delayed.resolve([msg('late', 'alice')]);
  await oldRefresh;
  assert.equal(visible.length, 0);
  await apply(bob, Promise.resolve([msg('bob-private', 'bob'), msg('alice-private', 'alice')]));
  assert.deepEqual(visible.map((m) => m.id), ['bob-private']);
  guard.change(session('bob'), clear);
  assert.equal(guard.ownMessages(bob, [msg('prior session', 'bob')]), null);
});
