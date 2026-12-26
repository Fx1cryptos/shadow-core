import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import type { TestContext } from 'node:test';

export async function reservePort() {
  const server = createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server;
}

export async function productionFixture(t: TestContext, mode: 'production' | 'development' = 'production') {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'fx1-production-'));
  const children = new Set<ReturnType<typeof spawn>>();
  t.after(async () => {
    await Promise.all([...children].map(async (child) => {
      const closed = once(child, 'close');
      if (child.exitCode === null && child.signalCode === null && child.pid) child.kill('SIGKILL');
      await closed;
    }));
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });
  const reservation = await reservePort();
  const address = reservation.address();
  assert.ok(address && typeof address === 'object');
  await new Promise<void>((resolve) => reservation.close(() => resolve()));
  const port = address.port;
  const { scripts } = JSON.parse(await readFile('package.json', 'utf8'));
  // Run the declared command directly so signals reach Node, not a package-manager wrapper.
  const [node, ...args] = scripts.start.split(/\s+/);
  assert.equal(node, 'node');
  if (mode === 'development') args.splice(0, args.length, '--import', 'tsx', 'server.ts', '--start-mode=development');
  const password = randomBytes(32).toString('hex');
  const sessionSecret = randomBytes(32).toString('hex');
  const url = `http://127.0.0.1:${port}`;
  const owner = path.join(dir, '.shadowcore-process-lock', 'owner.json');

  return {
    dir, owner, port, url, password,
    start(portValue = String(port), trustProxy = false, fixturePreload?: string) {
      const launchArgs = fixturePreload ? ['--import', fixturePreload, ...args] : args;
      const child = spawn(process.execPath, launchArgs, {
        windowsHide: true,
        env: {
          PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, WINDIR: process.env.WINDIR,
          TEMP: os.tmpdir(), TMP: os.tmpdir(), NODE_ENV: mode, DISABLE_HMR: 'true', PORT: portValue,
          DOTENV_CONFIG_PATH: path.join(dir, 'unused.env'), FX1_DATA_DIR: dir,
          FX1_ADMIN_PASSCODE: password, FX1_SESSION_SECRET: sessionSecret,
          ...(trustProxy ? { FX1_TRUSTED_PROXY: 'loopback' } : {}),
        },
        stdio: ['ignore', 'ignore', 'pipe'],
      });
      children.add(child);
      child.once('close', () => children.delete(child));
      let stderr = '';
      child.stderr.on('data', (chunk: Buffer) => { stderr += chunk.toString(); });
      const exited = once(child, 'close').then(([code]) => ({ code, stderr }));
      return {
        child, exited,
        async ready() {
          const deadline = Date.now() + 30_000;
          while (Date.now() < deadline) {
            assert.equal(child.exitCode, null, 'Production start exited before readiness');
            const res = await fetch(url + '/readyz', { signal: AbortSignal.timeout(500) }).catch(() => null);
            if (res?.ok) {
              assert.equal(JSON.parse(await readFile(owner, 'utf8')).pid, child.pid);
              assert.deepEqual(await res.json(), { status: 'ready' });
              return;
            }
            await res?.arrayBuffer();
            await delay(50);
          }
          assert.fail('Production start did not reach readiness');
        },
      };
    },
  };
}
