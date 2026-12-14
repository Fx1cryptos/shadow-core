import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import type { Request, Response } from 'express';

async function removeTemporaryDirectory(directory: string): Promise<void> {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    try {
      fs.rmSync(directory, { recursive: true, force: true });
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'EPERM' || attempt === 4) throw err;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

test('session security, auth throttling, and authorization', async (t) => {
  const originalCwd = process.cwd();
  const testDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fx1-security-'));
  const originalNodeEnv = process.env.NODE_ENV;
  process.chdir(testDir);
  process.env.NODE_ENV = 'test';
  // Do not inspect inherited secret values. The test process gets an isolated dev secret.
  delete process.env.FX1_SESSION_SECRET;
  delete process.env.FX1_SESSION_SECRET_DEV;
  delete process.env.FX1_ADMIN_PASSCODE;
  delete process.env.FX1_ADMIN_BOOTSTRAP_TOKEN;

  try {
    const security = await import('./security.ts');
    const store = await import('./store.ts');
    const bootstrap = await import('./adminBootstrap.ts');
    const now = new Date().toISOString();
    const viewer = { id: 'viewer-1', username: 'viewer', role: 'viewer' as const, createdAt: now, passwordHash: 'unused' };
    store.updateState((state) => { state.operators.push(viewer); });
    const viewerUser = { id: viewer.id, username: viewer.username, role: viewer.role, createdAt: viewer.createdAt };

    await t.test('rejects invalid signatures and revoked tokens', () => {
      const { token } = security.signSessionToken(viewerUser);
      assert.equal(security.verifySessionToken(`${token}x`), null);
      assert.equal(security.verifySessionToken(token)?.id, viewer.id);
      assert.equal(security.revokeSessionToken(token), true);
      assert.equal(security.verifySessionToken(token), null);
    });

    await t.test('rejects expired tokens', () => {
      const { token, expiresAt } = security.signSessionToken(viewerUser);
      const originalNow = Date.now;
      try {
        Date.now = () => Date.parse(expiresAt) + 1;
        assert.equal(security.verifySessionToken(token), null);
      } finally {
        Date.now = originalNow;
      }
    });

    await t.test('revokes all devices for an operator', () => {
      security.revokeOperatorSessions(viewer.id);
      const first = security.signSessionToken(viewerUser).token;
      const second = security.signSessionToken(viewerUser).token;
      assert.equal(security.revokeOperatorSessions(viewer.id), 2);
      assert.equal(security.verifySessionToken(first), null);
      assert.equal(security.verifySessionToken(second), null);
    });

    await t.test('denies a viewer access to administrator routes', () => {
      const token = security.signSessionToken(viewerUser).token;
      let statusCode = 200;
      let passed = false;
      const req = { headers: { authorization: `Bearer ${token}` }, method: 'POST', path: '/admin' } as unknown as Request;
      const res = {
        status(code: number) { statusCode = code; return this; },
        json() { return this; },
      } as unknown as Response;
      security.requireAuth(['admin'])(req, res, () => { passed = true; });
      assert.equal(statusCode, 403);
      assert.equal(passed, false);
    });

    const bootstrapToken = 'bootstrap-token-for-tests-only-32-bytes';
    const bootstrapPassword = 'LocalAdminPassphrase-1';

    await t.test('rejects missing and invalid first-admin bootstrap authorization', () => {
      const noConfiguration = bootstrap.bootstrapInitialAdmin({ username: 'owner', password: bootstrapPassword });
      assert.equal(noConfiguration.status, 503);

      const noAuthorization = bootstrap.bootstrapInitialAdmin(
        { username: 'owner', password: bootstrapPassword },
        bootstrapToken
      );
      assert.equal(noAuthorization.status, 401);

      const invalidAuthorization = bootstrap.bootstrapInitialAdmin(
        { username: 'owner', password: bootstrapPassword, bootstrapToken: 'invalid' },
        bootstrapToken
      );
      assert.equal(invalidAuthorization.status, 401);
      assert.equal(store.loadState().operators.filter((operator) => operator.role === 'admin').length, 0);
    });

    await t.test('allows exactly one authorized initial administrator and prevents token reuse', async () => {
      const attempts = await Promise.all([
        Promise.resolve().then(() => bootstrap.bootstrapInitialAdmin(
          { username: 'owner', password: bootstrapPassword, bootstrapToken }, bootstrapToken
        )),
        Promise.resolve().then(() => bootstrap.bootstrapInitialAdmin(
          { username: 'attacker', password: bootstrapPassword, bootstrapToken }, bootstrapToken
        )),
      ]);

      assert.equal(attempts[0].status, 201);
      assert.equal(attempts[1].status, 409);
      if (attempts[0].status !== 201) return;
      assert.equal(attempts[0].user.username, 'owner');
      assert.equal(attempts[0].user.role, 'admin');
      assert.deepEqual(
        store.loadState().operators.filter((operator) => operator.role === 'admin').map((operator) => operator.username),
        ['owner']
      );

      const reused = bootstrap.bootstrapInitialAdmin(
        { username: 'owner', password: bootstrapPassword, bootstrapToken }, bootstrapToken
      );
      assert.equal(reused.status, 409);
      const owner = security.authenticateOperatorCredentials('owner', bootstrapPassword);
      assert.equal(owner?.role, 'admin');
      assert.equal(owner ? security.verifySessionToken(security.signSessionToken(owner).token)?.role : null, 'admin');
      assert.equal(security.authenticateOperatorCredentials('viewer', 'wrong-password'), null);
    });

    await t.test('fails safely without the production signing secret', () => {
      process.env.NODE_ENV = 'production';
      assert.throws(() => security.assertSessionSecretConfigured(), /FX1_SESSION_SECRET/);
      assert.throws(() => security.signSessionToken(viewerUser), /FX1_SESSION_SECRET/);
    });

    await t.test('limits repeated authentication attempts and allows a fresh window', () => {
      const key = 'test-source';
      for (let attempt = 0; attempt < 10; attempt += 1) assert.equal(security.consumeAuthAttempt(key, 1000), true);
      assert.equal(security.consumeAuthAttempt(key, 1000), false);
      security.clearAuthAttempts(key);
      assert.equal(security.consumeAuthAttempt(key, 1000), true);
      assert.equal(security.consumeAuthAttempt(key, 1000 + 15 * 60 * 1000), true);
    });
  } finally {
    process.chdir(originalCwd);
    if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = originalNodeEnv;
    await removeTemporaryDirectory(testDir);
  }
});
