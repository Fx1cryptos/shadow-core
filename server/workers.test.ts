import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import type { Request, Response } from 'express';

test('worker script issuance validates origin and requires an administrator', async () => {
  const originalCwd = process.cwd();
  const originalNodeEnv = process.env.NODE_ENV;
  const testDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fx1-worker-script-'));
  process.chdir(testDir);
  process.env.NODE_ENV = 'test';
  delete process.env.FX1_SESSION_SECRET;
  delete process.env.FX1_SESSION_SECRET_DEV;

  try {
    const security = await import('./security.ts');
    const workers = await import('./workers.ts');
    const store = await import('./store.ts');
    const timestamp = new Date().toISOString();
    const admin = { id: 'admin-1', username: 'admin', role: 'admin' as const, createdAt: timestamp };
    const viewer = { id: 'viewer-1', username: 'viewer', role: 'viewer' as const, createdAt: timestamp };
    store.updateState((state) => {
      state.operators.push({ ...admin, passwordHash: 'test-only' }, { ...viewer, passwordHash: 'test-only' });
    });

    function requestFor(token?: string): Request {
      return {
        headers: token ? { authorization: `Bearer ${token}` } : {},
        method: 'GET',
        path: '/api/workers/script',
        protocol: 'https',
        get(name: string) {
          return name.toLowerCase() === 'host' ? 'attacker.invalid/\"\nprint("injected")' : undefined;
        },
      } as unknown as Request;
    }

    function invoke(configuredOrigin: string | undefined, token?: string) {
      const route = workers.createWorkerScriptRoute(configuredOrigin);
      let statusCode = 200;
      let body: any;
      let index = 0;
      const req = requestFor(token);
      const res = {
        status(code: number) { statusCode = code; return this; },
        json(value: unknown) { body = value; return this; },
      } as unknown as Response;
      const next = () => {
        index += 1;
        route[index]?.(req, res, next);
      };
      route[index]?.(req, res, next);
      return { statusCode, body };
    }

    const noToken = invoke('https://control.example');
    assert.equal(noToken.statusCode, 401);

    const viewerToken = security.signSessionToken(viewer).token;
    const denied = invoke('https://control.example', viewerToken);
    assert.equal(denied.statusCode, 403);

    const adminToken = security.signSessionToken(admin).token;
    const missingOrigin = invoke(undefined, adminToken);
    assert.equal(missingOrigin.statusCode, 503);
    for (const invalid of [
      'http://control.example',
      'not a URL',
      'https://control.example/path',
      'https://user:password@control.example',
      'https://control.example?query=1',
      'https://control.example?',
      ' https://control.example',
    ]) {
      assert.equal(invoke(invalid, adminToken).statusCode, 503);
    }

    const issued = invoke('https://control.example/', adminToken);
    assert.equal(issued.statusCode, 200);
    assert.equal(typeof issued.body.script, 'string');
    assert.match(issued.body.script, /CONTROL_PLANE = os\.environ\.get\("FX1_CONTROL_PLANE", "https:\/\/control\.example"\)/);
    assert.equal(issued.body.script.includes('attacker.invalid'), false);
    assert.match(issued.body.script, /\/api\/worker\/heartbeat/);
    assert.match(issued.body.script, /\/api\/worker\/jobs/);
    assert.match(issued.body.script, /SAFE_TOOLS = \["nmap", "dig", "curl", "openssl", "whois"\]/);

    const hostileValue = 'https://example.invalid/"\nprint("injected")\\tail\'\u2028';
    const generated = workers.generateKaliWorkerScript(hostileValue);
    const pythonLiteral = JSON.stringify(hostileValue).replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
    assert.ok(generated.includes(`os.environ.get("FX1_CONTROL_PLANE", ${pythonLiteral})`));
    assert.equal(generated.includes('print("injected")'), false);
  } finally {
    process.chdir(originalCwd);
    if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = originalNodeEnv;
    fs.rmSync(testDir, { recursive: true, force: true });
  }
});
