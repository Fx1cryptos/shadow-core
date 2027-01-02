import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import { syncBuiltinESMExports } from 'node:module';
import path from 'node:path';
import { test } from 'node:test';
import type { FX1PersistedState, StoredOperator } from './store.ts';

const originalCwd = process.cwd();

async function inTemporaryDataDirectory<T>(
  name: string,
  initialize: (stateFile: string) => void,
  run: (store: typeof import('./store.ts'), dataDir: string) => T | Promise<T>,
  useBaseModule = false
): Promise<T> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'fx1-store-test-'));
  const originalDataDir = process.env.FX1_DATA_DIR;
  const dataDir = path.join(root, '.fx1-data');
  fs.mkdirSync(dataDir, { recursive: true });
  const stateFile = path.join(dataDir, 'state.json');
  initialize(stateFile);
  process.env.FX1_DATA_DIR = dataDir;
  process.chdir(root);
  try {
    const store = useBaseModule
      ? await import('./store.ts')
      : await import(`./store.ts?store-test=${encodeURIComponent(name)}`);
    return await run(store, dataDir);
  } finally {
    process.chdir(originalCwd);
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    if (originalDataDir === undefined) delete process.env.FX1_DATA_DIR;
    else process.env.FX1_DATA_DIR = originalDataDir;
  }
}

function validLegacyState(): Record<string, unknown> {
  return {
    version: 1,
    operators: [],
    settings: { airGapForced: true },
  };
}

test('missing state on a fresh installation initializes defaults and valid legacy state remains compatible', async () => {
  await inTemporaryDataDirectory('fresh', () => {}, async (store, dataDir) => {
    const state = store.loadState();
    assert.equal(state.version, 1);
    assert.deepEqual(state.operators, []);
    assert.deepEqual(state.workers, []);
    assert.equal(fs.existsSync(path.join(dataDir, 'state.json')), true);
  });

  await inTemporaryDataDirectory('legacy-valid', (file) => {
    fs.writeFileSync(file, JSON.stringify(validLegacyState()), { mode: 0o600 });
  }, (store) => {
    const state = store.loadState();
    assert.equal(state.settings.airGapForced, true);
    assert.deepEqual(state.sessions, []);
    assert.equal(state.settings.dataRetentionDays, 90);
  });
});

test('legacy camera site IDs migrate to pending review without active grants and remain pending after restart', async () => {
  const legacyOperator = {
    id: 'legacy-op', username: 'legacy-user', role: 'analyst', createdAt: '2026-01-01T00:00:00.000Z',
    passwordHash: 'synthetic-hash', authorizedSites: ['legacy-site'],
  };
  const secondLegacyOperator = {
    id: 'legacy-op-2', username: 'legacy-user-2', role: 'analyst', createdAt: '2026-01-01T00:00:00.000Z',
    passwordHash: 'synthetic-hash-2', authorizedSites: ['legacy-site'],
  };
  const legacyCamera = {
    id: 'legacy-camera', name: 'Legacy label', siteId: 'legacy-site', classification: 'private_camera',
    accessScope: 'authorized_sites', enabled: true, createdAt: '2026-01-01T00:00:00.000Z', createdBy: 'owner',
  };
  await inTemporaryDataDirectory('legacy-pending-site-grants', (file) => {
    fs.writeFileSync(file, JSON.stringify({ ...validLegacyState(), operators: [legacyOperator, secondLegacyOperator], cameraSources: [legacyCamera] }), { mode: 0o600 });
  }, async (store, dataDir) => {
    const migrated = store.loadState();
    assert.equal(migrated.cameraSites.find((site: { id: string }) => site.id === 'legacy-site')?.status, 'pending');
    assert.deepEqual(migrated.operators[0].authorizedSites, []);
    assert.deepEqual(migrated.operators[0].legacyAuthorizedSites, ['legacy-site']);
    assert.equal(migrated.cameraSiteGrantEvents.at(-1)?.status, 'pending');
    assert.deepEqual(migrated.operators.find((operator) => operator.id === 'legacy-op-2')?.authorizedSites, []);
    store.updateState((state) => {
      const site = state.cameraSites.find((entry) => entry.id === 'legacy-site')!;
      site.status = 'approved';
      site.reviewedAt = new Date().toISOString();
      site.reviewedBy = 'admin';
      state.cameraSiteGrantEvents.push({ id: 'explicit-approval', operatorId: 'legacy-op', siteId: 'legacy-site', status: 'active', createdAt: new Date().toISOString(), createdBy: 'admin', source: 'administrator' });
      state.cameraSiteGrantEvents.push({ id: 'explicit-rejection', operatorId: 'legacy-op-2', siteId: 'legacy-site', status: 'rejected', createdAt: new Date().toISOString(), createdBy: 'admin', source: 'administrator' });
    });
    assert.deepEqual(store.loadState().operators.find((operator) => operator.id === 'legacy-op')?.authorizedSites, ['legacy-site']);
    store.updateState((state) => {
      state.cameraSiteGrantEvents.push({ id: 'explicit-revocation', operatorId: 'legacy-op', siteId: 'legacy-site', status: 'revoked', createdAt: new Date().toISOString(), createdBy: 'admin', source: 'administrator' });
    });
    assert.deepEqual(store.loadState().operators.find((operator) => operator.id === 'legacy-op')?.authorizedSites, []);
    store.updateState(() => {}); // Persist the additive migration in the isolated test directory.
    const restarted = await import(`./store.ts?store-test=legacy-restart-${Date.now()}`);
    const afterRestart = restarted.loadState();
    assert.equal(afterRestart.cameraSites.find((site: { id: string; status: string }) => site.id === 'legacy-site')?.status, 'approved');
    assert.deepEqual(afterRestart.operators[0].authorizedSites, []);
    assert.ok(afterRestart.cameraSiteGrantEvents.some((event: { operatorId: string; status: string; source: string }) => event.operatorId === 'legacy-op' && event.status === 'pending' && event.source === 'legacy_migration'));
    assert.deepEqual(afterRestart.operators[0].legacyAuthorizedSites, ['legacy-site']);
    const latestStatus = (operatorId: string) => afterRestart.cameraSiteGrantEvents.filter((event: { operatorId: string; status: string }) => event.operatorId === operatorId).at(-1)?.status;
    assert.equal(latestStatus('legacy-op'), 'revoked');
    assert.equal(latestStatus('legacy-op-2'), 'rejected');
    assert.deepEqual(afterRestart.operators.find((operator: { id: string; authorizedSites: string[] }) => operator.id === 'legacy-op')?.authorizedSites, []);
    assert.deepEqual(afterRestart.operators.find((operator: { id: string; authorizedSites: string[] }) => operator.id === 'legacy-op-2')?.authorizedSites, []);
  });
});

test('an explicitly empty legacy grant-event history seeds exactly one stable pending event across restarts', async () => {
  const operator = { id: 'empty-history-op', username: 'empty-history', role: 'analyst', createdAt: '2026-01-01T00:00:00.000Z', passwordHash: 'synthetic', authorizedSites: ['site-empty'] };
  await inTemporaryDataDirectory('empty-legacy-grant-history', (file) => {
    fs.writeFileSync(file, JSON.stringify({
      ...validLegacyState(), operators: [operator], cameraSiteGrantEvents: [],
    }), { mode: 0o600 });
  }, async (store) => {
    const first = store.loadState();
    assert.equal(first.cameraSiteGrantEvents.length, 1);
    assert.equal(first.cameraSiteGrantEvents[0].status, 'pending');
    assert.equal(first.cameraSiteGrantEvents[0].source, 'legacy_migration');
    assert.deepEqual(first.operators[0].authorizedSites, []);
    const stableId = first.cameraSiteGrantEvents[0].id;
    store.updateState(() => {});
    const restarted = await import(`./store.ts?store-test=empty-restart-${Date.now()}`);
    const second = restarted.loadState();
    assert.equal(second.cameraSiteGrantEvents.length, 1);
    assert.equal(second.cameraSiteGrantEvents[0].id, stableId);
    assert.equal(second.cameraSiteGrantEvents[0].status, 'pending');
    assert.deepEqual(second.operators[0].authorizedSites, []);
  });
});

test('partial legacy grant history adds only missing pending pairs and preserves rejected or revoked states on restart', async () => {
  const revokedOperator = { id: 'revoked-op', username: 'revoked-user', role: 'analyst', createdAt: '2026-01-01T00:00:00.000Z', passwordHash: 'synthetic', authorizedSites: ['site-x'] };
  const rejectedOperator = { id: 'rejected-op', username: 'rejected-user', role: 'analyst', createdAt: '2026-01-01T00:00:00.000Z', passwordHash: 'synthetic', authorizedSites: ['site-x'] };
  const activeOperator = { id: 'active-op', username: 'active-user', role: 'analyst', createdAt: '2026-01-01T00:00:00.000Z', passwordHash: 'synthetic', authorizedSites: ['site-x'] };
  const pendingOperator = { id: 'pending-op', username: 'pending-user', role: 'analyst', createdAt: '2026-01-01T00:00:00.000Z', passwordHash: 'synthetic', authorizedSites: ['site-x'] };
  await inTemporaryDataDirectory('partial-legacy-grant-history', (file) => {
    fs.writeFileSync(file, JSON.stringify({
      ...validLegacyState(),
      operators: [revokedOperator, rejectedOperator, activeOperator, pendingOperator],
      cameraSites: [{ id: 'site-x', name: 'Site X', status: 'approved', createdAt: '2026-01-01T00:00:00.000Z', createdBy: 'admin' }],
      cameraSiteGrantEvents: [
        { id: 'terminal-revocation', operatorId: 'revoked-op', siteId: 'site-x', status: 'revoked', createdAt: '2026-01-02T00:00:00.000Z', createdBy: 'admin', source: 'administrator' },
        { id: 'terminal-rejection', operatorId: 'rejected-op', siteId: 'site-x', status: 'rejected', createdAt: '2026-01-02T00:00:00.000Z', createdBy: 'admin', source: 'administrator' },
        { id: 'preserved-active', operatorId: 'active-op', siteId: 'site-x', status: 'active', createdAt: '2026-01-02T00:00:00.000Z', createdBy: 'admin', source: 'administrator' },
      ],
    }), { mode: 0o600 });
  }, async (store) => {
    const migrated = store.loadState();
    assert.equal(migrated.cameraSiteGrantEvents.filter((event: { operatorId: string; siteId: string }) => event.operatorId === 'revoked-op' && event.siteId === 'site-x').length, 1);
    assert.equal(migrated.cameraSiteGrantEvents.filter((event: { operatorId: string; siteId: string }) => event.operatorId === 'rejected-op' && event.siteId === 'site-x').length, 1);
    assert.equal(migrated.cameraSiteGrantEvents.filter((event: { operatorId: string; siteId: string }) => event.operatorId === 'active-op' && event.siteId === 'site-x').length, 1);
    assert.equal(migrated.cameraSiteGrantEvents.find((event: { operatorId: string }) => event.operatorId === 'active-op')?.status, 'active');
    assert.deepEqual(migrated.operators.find((operator: { id: string; authorizedSites?: string[] }) => operator.id === 'active-op')?.authorizedSites, ['site-x']);
    assert.equal(migrated.cameraSiteGrantEvents.find((event: { operatorId: string }) => event.operatorId === 'pending-op')?.status, 'pending');
    assert.deepEqual(migrated.operators.find((operator: { id: string; authorizedSites?: string[] }) => operator.id === 'revoked-op')?.authorizedSites, []);
    assert.deepEqual(migrated.operators.find((operator: { id: string; authorizedSites?: string[] }) => operator.id === 'pending-op')?.authorizedSites, []);
    store.updateState(() => {});
    const restarted = await import(`./store.ts?store-test=partial-restart-${Date.now()}`);
    const state = restarted.loadState();
    assert.equal(state.cameraSiteGrantEvents.filter((event: { operatorId: string; siteId: string }) => event.operatorId === 'revoked-op' && event.siteId === 'site-x').length, 1);
    assert.equal(state.cameraSiteGrantEvents.filter((event: { operatorId: string; siteId: string }) => event.operatorId === 'pending-op' && event.siteId === 'site-x').length, 1);
    assert.equal(state.cameraSiteGrantEvents.find((event: { operatorId: string }) => event.operatorId === 'revoked-op')?.status, 'revoked');
    assert.equal(state.cameraSiteGrantEvents.find((event: { operatorId: string }) => event.operatorId === 'rejected-op')?.status, 'rejected');
    assert.equal(state.cameraSiteGrantEvents.find((event: { operatorId: string }) => event.operatorId === 'active-op')?.status, 'active');
    assert.equal(state.cameraSiteGrantEvents.find((event: { operatorId: string }) => event.operatorId === 'pending-op')?.status, 'pending');
    assert.deepEqual(state.operators.find((operator: { id: string; authorizedSites?: string[] }) => operator.id === 'revoked-op')?.authorizedSites, []);
  });
});

test('malformed persisted state fails closed for loading, bootstrap, and writes without replacing the file', async () => {
  const originalContents = '{"operators": [broken json';
  await inTemporaryDataDirectory('corrupt-bootstrap', (file) => {
    fs.writeFileSync(file, originalContents, { mode: 0o600 });
  }, async (store, dataDir) => {
    const { PersistentStateError } = store;
    assert.throws(() => store.loadState(), PersistentStateError);
    assert.throws(() => store.updateState(() => {}), PersistentStateError);
    assert.throws(() => store.saveState({} as FX1PersistedState), PersistentStateError);

    const bootstrap = await import('./adminBootstrap.ts');
    // The corrupt state error propagates to the request error boundary; no bootstrap succeeds.
    assert.throws(() => bootstrap.bootstrapInitialAdmin(
      { username: 'owner', password: 'synthetic-test-password', bootstrapToken: 'synthetic-bootstrap-token-long-enough' },
      'synthetic-bootstrap-token-long-enough'
    ), PersistentStateError);
    assert.equal(fs.readFileSync(path.join(dataDir, 'state.json'), 'utf8'), originalContents);
    assert.equal(fs.existsSync(path.join(dataDir, '.initial-admin-claimed')), false);
  }, true);
});

test('corruption after a state was cached is detected before reads or writes continue', async () => {
  await inTemporaryDataDirectory('cached-then-corrupt', () => {}, (store, dataDir) => {
    store.loadState();
    const file = path.join(dataDir, 'state.json');
    const corruptContents = '{"version":1,"operators":null}';
    fs.writeFileSync(file, corruptContents, { mode: 0o600 });
    assert.throws(() => store.loadState(), store.PersistentStateError);
    assert.throws(() => store.updateState(() => {}), store.PersistentStateError);
    assert.equal(fs.readFileSync(file, 'utf8'), corruptContents);
  });
});

test('schema-invalid and unreadable persisted state fail closed', async () => {
  await inTemporaryDataDirectory('invalid-schema', (file) => {
    fs.writeFileSync(file, JSON.stringify({ ...validLegacyState(), operators: {} }), { mode: 0o600 });
  }, (store) => {
    assert.throws(() => store.loadState(), store.PersistentStateError);
  });

  await inTemporaryDataDirectory('unreadable', (file) => {
    // A directory at the state-file path reliably simulates an unreadable file on Windows and POSIX.
    fs.mkdirSync(file);
  }, (store) => {
    assert.throws(() => store.loadState(), store.PersistentStateError);
  });
});

test('conflicting camera-site and grant-event records fail closed', async () => {
  const site = { id: 'site-conflict', name: 'Conflict', status: 'approved', createdAt: '2026-01-01T00:00:00.000Z', createdBy: 'admin' };
  await inTemporaryDataDirectory('duplicate-camera-sites', (file) => {
    fs.writeFileSync(file, JSON.stringify({ ...validLegacyState(), cameraSites: [site, { ...site, status: 'rejected' }] }), { mode: 0o600 });
  }, (store) => assert.throws(() => store.loadState(), store.PersistentStateError));

  const operator = { id: 'conflict-op', username: 'conflict', role: 'analyst', createdAt: '2026-01-01T00:00:00.000Z', passwordHash: 'synthetic' };
  const siteGrant = { id: 'conflict-event', operatorId: 'conflict-op', siteId: 'site-conflict', status: 'active', createdAt: '2026-01-01T00:00:00.000Z', createdBy: 'migration', source: 'legacy_migration' };
  await inTemporaryDataDirectory('invalid-legacy-active-event', (file) => {
    fs.writeFileSync(file, JSON.stringify({ ...validLegacyState(), operators: [operator], cameraSites: [site], cameraSiteGrantEvents: [siteGrant] }), { mode: 0o600 });
  }, (store) => assert.throws(() => store.loadState(), store.PersistentStateError));

  const duplicateEvent = { ...siteGrant, id: 'duplicate-id', source: 'administrator', createdBy: 'admin' };
  const duplicateEventAgain = { ...duplicateEvent, operatorId: 'another-operator' };
  await inTemporaryDataDirectory('duplicate-grant-event-id', (file) => {
    fs.writeFileSync(file, JSON.stringify({
      ...validLegacyState(), operators: [operator, { ...operator, id: 'another-operator', username: 'another' }],
      cameraSites: [site], cameraSiteGrantEvents: [duplicateEvent, duplicateEventAgain],
    }), { mode: 0o600 });
  }, (store) => assert.throws(() => store.loadState(), store.PersistentStateError));
});

test('valid current state with operator, session, and worker records loads without data loss', async () => {
  const operator: StoredOperator = {
    id: 'admin-1', username: 'owner', role: 'admin', createdAt: '2026-01-01T00:00:00.000Z', passwordHash: 'test-hash', authorizedSites: [],
  };
  const state: Partial<FX1PersistedState> = {
    version: 1,
    operators: [operator],
    sessions: [{ tokenHash: 'test-session-hash', operatorId: operator.id, expiresAt: '2027-01-01T00:00:00.000Z' }],
    workers: [{
      id: 'worker-1', name: 'test-worker', environment: 'test', status: 'offline',
      capabilities: ['dns_lookup'], installedTools: [], createdAt: '2026-01-01T00:00:00.000Z', tokenHash: 'test-worker-hash',
    }],
  };
  await inTemporaryDataDirectory('current-valid', (file) => {
    fs.writeFileSync(file, JSON.stringify(state), { mode: 0o600 });
  }, (store) => {
    const loaded = store.loadState();
    assert.deepEqual(loaded.operators, [{ ...operator, authorizedSites: [], legacyAuthorizedSites: [] }]);
    assert.deepEqual(loaded.sessions, state.sessions);
    assert.deepEqual(loaded.workers, state.workers);
  });
});

test('state replacement creates and atomically replaces an existing destination', async () => {
  await inTemporaryDataDirectory('atomic-replacement-success', () => {}, (store, dataDir) => {
    const statePath = path.join(dataDir, 'state.json');
    store.loadState();
    const initialContents = fs.readFileSync(statePath, 'utf8');
    assert.doesNotThrow(() => JSON.parse(initialContents));

    store.updateState((state) => { state.settings.supervisorIntervalMs = 12_345; });
    const firstReplacement = fs.readFileSync(statePath, 'utf8');
    assert.notEqual(firstReplacement, initialContents);
    assert.equal(JSON.parse(firstReplacement).settings.supervisorIntervalMs, 12_345);

    store.updateState((state) => { state.settings.supervisorIntervalMs = 23_456; });
    const secondReplacement = fs.readFileSync(statePath, 'utf8');
    assert.notEqual(secondReplacement, firstReplacement);
    assert.equal(JSON.parse(secondReplacement).settings.supervisorIntervalMs, 23_456);
    assert.deepEqual(fs.readdirSync(dataDir).filter((entry) => entry.includes('.tmp')), []);
  });
});

test('an interrupted temporary-file write preserves the last valid state and cleans up its temp file', async () => {
  await inTemporaryDataDirectory('interrupted-state-write', () => {}, (store, dataDir) => {
    const statePath = path.join(dataDir, 'state.json');
    store.loadState();
    const lastValidContents = fs.readFileSync(statePath, 'utf8');
    const originalWriteFileSync = fs.writeFileSync;
    let interrupted = false;
    fs.writeFileSync = ((file: fs.PathOrFileDescriptor, ...args: unknown[]) => {
      if (typeof file === 'number' && !interrupted) {
        interrupted = true;
        (originalWriteFileSync as (...callArgs: unknown[]) => unknown)(file, '{"partially-written":', 'utf8');
        throw new Error('Synthetic interruption during state temp-file write.');
      }
      return (originalWriteFileSync as (...callArgs: unknown[]) => unknown)(file, ...args);
    }) as typeof fs.writeFileSync;
    try {
      assert.throws(() => store.updateState((state) => { state.settings.supervisorIntervalMs = 30_000; }), store.PersistentStateError);
    } finally {
      fs.writeFileSync = originalWriteFileSync;
    }
    assert.equal(interrupted, true);
    assert.equal(fs.readFileSync(statePath, 'utf8'), lastValidContents);
    assert.deepEqual(fs.readdirSync(dataDir).filter((entry) => entry.includes('.tmp')), []);
    assert.equal(store.loadState().settings.supervisorIntervalMs, 10_000);
  });
});

test('startup recovers the last valid state when a crash leaves a partial orphan temp file', async () => {
  await inTemporaryDataDirectory('orphaned-state-temp-after-crash', () => {}, async (store, dataDir) => {
    store.loadState();
    const statePath = path.join(dataDir, 'state.json');
    const lastValidContents = fs.readFileSync(statePath, 'utf8');
    const orphanedTempPath = `${statePath}.${process.pid}.crash-simulation.tmp`;
    fs.writeFileSync(orphanedTempPath, '{"partial":', { mode: 0o600 });

    const restartedStore = await import(`./store.ts?store-test=orphan-recovery-${Date.now()}`);
    assert.equal(restartedStore.loadState().settings.supervisorIntervalMs, 10_000);
    assert.equal(fs.readFileSync(statePath, 'utf8'), lastValidContents);
    assert.equal(fs.existsSync(orphanedTempPath), true); // Recovery ignores orphan temp files; no unsafe cleanup is attempted.
  });
});

test('a failed atomic replacement preserves the previous state and removes the temp file', async () => {
  await inTemporaryDataDirectory('state-replacement-failure', () => {}, (store, dataDir) => {
    const statePath = path.join(dataDir, 'state.json');
    store.loadState();
    const lastValidContents = fs.readFileSync(statePath, 'utf8');
    const originalSpawnSync = childProcess.spawnSync;
    const originalRenameSync = fs.renameSync;

    if (process.platform === 'win32') {
      childProcess.spawnSync = (() => ({
        pid: process.pid,
        output: [null, '', 'synthetic replacement failure'],
        stdout: '',
        stderr: 'synthetic replacement failure',
        status: 1,
        signal: null,
      })) as unknown as typeof childProcess.spawnSync;
      syncBuiltinESMExports();
    } else {
      fs.renameSync = (() => { throw Object.assign(new Error('Synthetic rename failure.'), { code: 'EPERM' }); }) as typeof fs.renameSync;
    }

    try {
      assert.throws(() => store.updateState((state) => { state.settings.supervisorIntervalMs = 40_000; }), store.PersistentStateError);
    } finally {
      if (process.platform === 'win32') {
        childProcess.spawnSync = originalSpawnSync;
        syncBuiltinESMExports();
      } else {
        fs.renameSync = originalRenameSync;
      }
    }

    assert.equal(fs.readFileSync(statePath, 'utf8'), lastValidContents);
    assert.deepEqual(fs.readdirSync(dataDir).filter((entry) => entry.includes('.tmp')), []);
    assert.equal(store.loadState().settings.supervisorIntervalMs, 10_000);
  });
});

test('post-replacement fsync failure reports an error but the new state can be visible', {
  skip: process.platform === 'win32' && 'POSIX directory fsync path',
}, async () => {
  await inTemporaryDataDirectory('post-replacement-failure', () => {}, async (store) => {
    store.loadState();
    const rename = fs.renameSync;
    const fsync = fs.fsyncSync;
    let replaced = false;
    fs.renameSync = (source, dest) => {
      rename(source, dest);
      replaced = true;
    };
    fs.fsyncSync = (fd) => {
      if (replaced) throw new Error('Synthetic directory fsync failure');
      fsync(fd);
    };
    try {
      assert.throws(() => store.updateState((draft) => {
        draft.settings.supervisorIntervalMs = 40_000;
      }), store.PersistentStateError);
      assert.equal(replaced, true);
    } finally {
      fs.renameSync = rename;
      fs.fsyncSync = fsync;
    }
    const restarted = await import(`./store.ts?store-test=${'post-replacement-reader'}`);
    assert.equal(restarted.loadState().settings.supervisorIntervalMs, 40_000);
  });
});

test('a failed update cannot leak into the cache or a later commit', async () => {
  await inTemporaryDataDirectory('abort-update', () => {}, (store, dir) => {
    const original = store.loadState().settings.airGapForced;
    assert.throws(() => store.updateState((draft) => {
      draft.settings.airGapForced = !original;
      throw new Error('abort update');
    }), /abort update/);
    assert.equal(store.loadState().settings.airGapForced, original);
    store.updateState((draft) => { draft.settings.supervisorIntervalMs = 20_000; });
    const persisted = JSON.parse(fs.readFileSync(path.join(dir, 'state.json'), 'utf8'));
    assert.equal(persisted.settings.airGapForced, original);
    assert.equal(persisted.settings.supervisorIntervalMs, 20_000);
  });
});

test('retention failure cannot leak a partial purge into cache or disk', async (t) => {
  await inTemporaryDataDirectory('failed-retention', () => {}, (store, dir) => {
    store.updateState((draft) => {
      draft.tasks.push({ id: 'old', status: 'completed', updatedAt: '2001-01-01' } as never);
      draft.tasks.push({ id: 'bad-date', status: 'failed', updatedAt: 'trigger-retention-failure' } as never);
      draft.assessments.push({ id: 'old-assessment', startedAt: '2000-01-01' } as never);
    });
    const original = structuredClone(store.loadState());
    const stateFile = path.join(dir, 'state.json');
    const disk = fs.readFileSync(stateFile);
    const parse = Date.parse;
    const fault = t.mock.method(Date, 'parse', (value: string) => {
      if (value === 'trigger-retention-failure') throw new Error('synthetic retention failure');
      return parse(value);
    });
    try {
      assert.throws(() => store.purgeExpiredRecords(), /synthetic retention failure/);
    } finally {
      fault.mock.restore();
    }
    assert.deepEqual(store.loadState(), original);
    assert.deepEqual(fs.readFileSync(stateFile), disk);
  });
});

test('retention preserves old queued, running and claimed work while expiring terminal records', async () => {
  await inTemporaryDataDirectory('queue-retention', () => {}, (store, dir) => {
    const makeTask = (id: string, status: 'queued' | 'running' | 'completed') => ({
      id, idempotencyKey: id, kind: 'assessment' as const, title: 'fixture', payload: {}, status,
      attempts: 0, maxAttempts: 1, createdAt: '2001-01-01', updatedAt: '2001-01-01',
    });
    store.updateState((draft) => {
      draft.tasks = [makeTask('queued', 'queued'), makeTask('running', 'running'),
        { ...makeTask('claimed', 'completed'), claim: { id: 'claim', expiresAt: 1 } },
        makeTask('terminal', 'completed')];
    });
    assert.equal(store.purgeExpiredRecords(), 1);
    assert.deepEqual(store.loadState().tasks.map((item) => item.id), ['queued', 'running', 'claimed']);
    const persisted = JSON.parse(fs.readFileSync(path.join(dir, 'state.json'), 'utf8'));
    assert.deepEqual(persisted.tasks.map((item: { id: string }) => item.id), ['queued', 'running', 'claimed']);
  });
});

test('concurrent state updates remain serialized and preserve every update', async () => {
  await inTemporaryDataDirectory('concurrent-state-updates', () => {}, async (store) => {
    const initial = store.loadState().settings.supervisorIntervalMs;
    await Promise.all(Array.from({ length: 5 }, (_, index) => Promise.resolve().then(() => {
      store.updateState((state) => { state.settings.supervisorIntervalMs = initial + index + 1; });
    })));
    assert.equal(store.loadState().settings.supervisorIntervalMs, initial + 5);
  });
});

test('audit reads fit within the byte ceiling and return only complete records', async () => {
  await inTemporaryDataDirectory('audit-tail', () => {}, (store, dataDir) => {
    const file = path.join(dataDir, 'audit.jsonl');
    fs.writeFileSync(file, JSON.stringify({ id: 'old', detail: 'x'.repeat(1024 * 1024) }) + '\n');
    fs.appendFileSync(file, '{"id":"whole"}\n{"id":"uncommitted"}');
    assert.deepEqual(store.readAuditLogs().map(entry => entry.id), ['whole']);
    fs.writeFileSync(file, 'x'.repeat(1024 * 1024));
    assert.deepEqual(store.readAuditLogs(), []);
  });
});

test('audit tail handles short reads and truncation after stat', async t => {
  await inTemporaryDataDirectory('short-audit-tail', () => {}, (store, dataDir) => {
    const file = path.join(dataDir, 'audit.jsonl');
    const complete = '{"id":"retained"}\n';
    fs.writeFileSync(file, complete + '{"id":"truncated"}\n');
    const read = fs.readSync;
    let reads = 0;
    const mock = t.mock.method(fs, 'readSync', ((fd: number, buffer: Buffer, offset: number, length: number, position: number) => {
      if (!reads++) fs.truncateSync(file, Buffer.byteLength(complete) + 4);
      return read(fd, buffer, offset, Math.min(length, 3), position);
    }) as typeof fs.readSync);
    try {
      assert.deepEqual(store.readAuditLogs().map(entry => entry.id), ['retained']);
      assert.ok(reads > 1);
    } finally {
      mock.mock.restore();
    }
  });
});
