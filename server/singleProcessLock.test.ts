import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

function waitForOutput(child: ChildProcess, marker: string, timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    let output = '';
    let errorOutput = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`Timed out waiting for child output: ${marker}`));
    }, timeoutMs);

    const onData = (chunk: Buffer | string) => {
      output += chunk.toString();
      if (output.includes(marker)) {
        clearTimeout(timer);
        child.stdout?.off('data', onData);
        child.stderr?.off('data', onErrorData);
        child.off('exit', onExit);
        child.off('error', onError);
        resolve(output);
      }
    };
    const onExit = (code: number | null, signal: NodeJS.Signals | null) => {
      clearTimeout(timer);
      child.stdout?.off('data', onData);
      child.stderr?.off('data', onErrorData);
      reject(new Error(`Child exited before output ${marker} (code=${code}, signal=${signal}): ${errorOutput}`));
    };
    const onError = (err: Error) => {
      clearTimeout(timer);
      child.stdout?.off('data', onData);
      child.stderr?.off('data', onErrorData);
      child.off('exit', onExit);
      reject(err);
    };
    const onErrorData = (chunk: Buffer | string) => { errorOutput += chunk.toString(); };
    child.stdout?.on('data', onData);
    child.stderr?.on('data', onErrorData);
    child.once('exit', onExit);
    child.once('error', onError);
  });
}

function waitForExit(child: ChildProcess, timeoutMs: number): Promise<number | null> {
  if (child.exitCode !== null) return Promise.resolve(child.exitCode);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error('Timed out waiting for child process exit.'));
    }, timeoutMs);
    child.once('exit', (code) => {
      clearTimeout(timer);
      resolve(code);
    });
  });
}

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

test('independent processes cannot share the persistent-state lock', async () => {
  const originalCwd = process.cwd();
  const testDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fx1-process-lock-'));
  const childScriptPath = path.join(testDir, 'lock-child.mjs');
  const loaderPath = createRequire(import.meta.url).resolve('tsx');
  const loaderUrl = pathToFileURL(loaderPath).href;
  const storeUrl = pathToFileURL(path.resolve(originalCwd, 'server', 'store.ts')).href;
  const lockDirectory = path.join(testDir, '.fx1-data', '.shadowcore-process-lock');
  const ownerFile = path.join(lockDirectory, 'owner.json');
  const childScript = `
    import { acquireSingleProcessLock } from ${JSON.stringify(storeUrl)};
    const mode = process.argv[2];
    try {
      const release = acquireSingleProcessLock();
      if (mode === 'hold') {
        process.stdout.write('ACQUIRED\\n');
        process.stdin.setEncoding('utf8');
        process.stdin.on('data', (value) => {
          if (value.includes('release')) {
            release();
            process.stdout.write('RELEASED\\n', () => process.exit(0));
          }
        });
      } else {
        release();
        process.stdout.write('ACQUIRED\\n', () => process.exit(0));
      }
    } catch {
      process.stdout.write('BLOCKED\\n', () => process.exit(mode === 'try' ? 0 : 1));
    }
  `;
  fs.writeFileSync(childScriptPath, childScript, { mode: 0o600 });

  const children: ChildProcess[] = [];
  const launch = (mode: 'hold' | 'try') => {
    const child = spawn(process.execPath, ['--import', loaderUrl, childScriptPath, mode], {
      cwd: testDir,
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        WINDIR: process.env.WINDIR,
        TEMP: process.env.TEMP,
        TMP: process.env.TMP,
      },
    });
    children.push(child);
    return child;
  };

  try {
    const first = launch('hold');
    assert.match(await waitForOutput(first, 'ACQUIRED', 10_000), /ACQUIRED/);
    assert.equal(fs.existsSync(lockDirectory), true);
    assert.equal(fs.existsSync(ownerFile), true);

    const second = launch('try');
    assert.match(await waitForOutput(second, 'BLOCKED', 10_000), /BLOCKED/);
    assert.equal(await waitForExit(second, 5_000), 0);

    first.stdin?.write('release\n');
    assert.match(await waitForOutput(first, 'RELEASED', 10_000), /RELEASED/);
    assert.equal(await waitForExit(first, 5_000), 0);
    assert.equal(fs.existsSync(lockDirectory), true);
    assert.equal(fs.existsSync(ownerFile), false);

    const third = launch('try');
    assert.match(await waitForOutput(third, 'ACQUIRED', 10_000), /ACQUIRED/);
    assert.equal(await waitForExit(third, 5_000), 0);
    assert.equal(fs.existsSync(ownerFile), false);

    fs.writeFileSync(
      ownerFile,
      JSON.stringify({ pid: -1, token: 'stale-test-owner', startedAt: new Date(0).toISOString() }),
      { mode: 0o600 }
    );
    const staleLockAttempt = launch('try');
    assert.match(await waitForOutput(staleLockAttempt, 'BLOCKED', 10_000), /BLOCKED/);
    assert.equal(await waitForExit(staleLockAttempt, 5_000), 0);
    assert.equal(fs.existsSync(lockDirectory), true);
  } finally {
    for (const child of children) {
      if (child.exitCode === null && child.signalCode === null) child.kill();
    }
    await Promise.all(children.map((child) =>
      child.exitCode !== null || child.signalCode !== null
        ? Promise.resolve()
        : waitForExit(child, 5_000).then(() => undefined, () => undefined)
    ));
    process.chdir(originalCwd);
    await removeTemporaryDirectory(testDir);
  }
});
