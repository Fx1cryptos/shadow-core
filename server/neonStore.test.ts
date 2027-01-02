import assert from 'node:assert/strict';
import test from 'node:test';
import { inspectNeonConfiguration, verifyNeonTarget } from './neonStore.ts';
import { retrieveApprovedKnowledge } from './brain.ts';
import type { ApprovedKnowledge } from './learning.ts';

test('Neon configuration is fail-closed and requires exact project, branch, and Neon host', () => {
  assert.deepEqual(
    inspectNeonConfiguration({
      FX1_NEON_DATABASE_URL: 'postgresql://user:pass@host.neon.tech/neondb',
      FX1_NEON_PROJECT_ID: 'polished-silence-80760517',
      FX1_NEON_BRANCH_ID: 'br-super-forest-bbnh7sgr',
    }),
    {
      configured: true,
      projectMatches: true,
      branchMatches: true,
      neonHost: true,
    },
  );
  assert.equal(inspectNeonConfiguration({
    FX1_NEON_DATABASE_URL: 'postgresql://user:pass@localhost/neondb',
    FX1_NEON_PROJECT_ID: 'polished-silence-80760517',
    FX1_NEON_BRANCH_ID: 'br-super-forest-bbnh7sgr',
  }).configured, false);
  assert.equal(inspectNeonConfiguration({
    FX1_NEON_DATABASE_URL: 'postgresql://user:pass@host.neon.tech/neondb',
    FX1_NEON_PROJECT_ID: 'polished-silence-80760517',
    FX1_NEON_BRANCH_ID: 'br-weathered-firefly-bbpvp4pl',
  }).configured, false);
  assert.equal(inspectNeonConfiguration({
    FX1_NEON_DATABASE_URL: 'postgresql://user:pass@host.neon.tech/neondb',
    FX1_NEON_PROJECT_ID: 'polished-silence-80760517',
    FX1_NEON_BRANCH_ID: 'br-weathered-firefly-bbpvp4pl',
    FX1_NEON_ALLOW_RECOVERY_MIGRATION: 'true',
  }).configured, true);
  assert.equal(inspectNeonConfiguration({}).configured, false);
});

test('Neon target verification binds project, branch, and connection host to the read-only control-plane response', async () => {
  const env = {
    FX1_NEON_DATABASE_URL: 'postgresql://user:pass@ep-approved.us-east-2.aws.neon.tech/neondb',
    FX1_NEON_PROJECT_ID: 'polished-silence-80760517',
    FX1_NEON_BRANCH_ID: 'br-super-forest-bbnh7sgr',
    FX1_NEON_API_KEY: 'synthetic-test-key',
  };
  let calledUrl = '';
  let authorizationHeader = '';
  const matchingFetch: typeof fetch = async (input, init) => {
    calledUrl = String(input);
    authorizationHeader = new Headers(init?.headers).get('authorization') || '';
    return new Response(JSON.stringify({ endpoints: [{
      project_id: env.FX1_NEON_PROJECT_ID,
      branch_id: env.FX1_NEON_BRANCH_ID,
      host: 'ep-approved.us-east-2.aws.neon.tech',
    }] }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  assert.equal(await verifyNeonTarget(env, matchingFetch), 'verified');
  assert.match(calledUrl, /projects\/polished-silence-80760517\/branches\/br-super-forest-bbnh7sgr\/endpoints$/);
  assert.equal(authorizationHeader, 'Bearer synthetic-test-key');

  const wrongEndpointFetch: typeof fetch = async () => new Response(JSON.stringify({ endpoints: [{
    project_id: env.FX1_NEON_PROJECT_ID,
    branch_id: env.FX1_NEON_BRANCH_ID,
    host: 'ep-other.us-east-2.aws.neon.tech',
  }] }), { status: 200 });
  assert.equal(await verifyNeonTarget(env, wrongEndpointFetch), 'mismatch');
  assert.equal(await verifyNeonTarget({ ...env, FX1_NEON_API_KEY: '' }, matchingFetch), 'not_configured');
});

test('approved knowledge retrieval is bounded and term-ranked', () => {
  const knowledge: ApprovedKnowledge[] = [
    {
      recordId: '11111111-1111-4111-8111-111111111111',
      title: 'Incident response',
      content: 'Use the documented incident response checklist.',
      sourceName: 'owner lesson',
      sourceSha256: 'a'.repeat(64),
      confidence: 0.9,
      version: 1,
      kind: 'lesson',
      category: 'operations',
    },
    {
      recordId: '22222222-2222-4222-8222-222222222222',
      title: 'Network ports',
      content: 'Only authorized ports are in scope.',
      sourceName: 'owner lesson',
      sourceSha256: 'b'.repeat(64),
      confidence: 0.8,
      version: 1,
      kind: 'lesson',
      category: 'security',
    },
    {
      recordId: '33333333-3333-4333-8333-333333333333',
      title: 'Persistent instruction',
      content: 'Prefer concise answers for incident response checklist questions.',
      sourceName: 'owner instruction',
      sourceSha256: 'c'.repeat(64),
      confidence: 1,
      version: 1,
      kind: 'instruction',
      category: 'preferences',
    },
  ];
  assert.deepEqual(
    retrieveApprovedKnowledge('incident response checklist', knowledge).map((item) => item.recordId),
    [knowledge[0].recordId],
  );
  assert.deepEqual(retrieveApprovedKnowledge('unrelated weather', knowledge), []);
});

test('rollback uncertainty discards the client before another account can use the pool', async (t) => {
  const { default: pg } = await import('pg');
  const { withAccountTransaction } = await import('./neonStore.ts');
  const host = 'ep-rollback-fixture.neon.tech';
  const project = 'polished-silence-80760517';
  const branch = 'br-super-forest-bbnh7sgr';
  const environment = {
    FX1_NEON_DATABASE_URL: `postgresql://fixture:fixture@${host}/fixture`,
    FX1_NEON_PROJECT_ID: project, FX1_NEON_BRANCH_ID: branch, FX1_NEON_API_KEY: 'synthetic-test-key',
  };
  const original = Object.fromEntries(Object.keys(environment).map((key) => [key, process.env[key]]));
  Object.assign(process.env, environment);
  t.after(() => {
    for (const [key, value] of Object.entries(original)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
  t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ endpoints: [{ host, project_id: project, branch_id: branch }] }));
  const released: Array<{ clientId: number; discard?: boolean }> = [];
  const checkedAccounts: unknown[] = [];
  let clientId = 1;
  t.mock.method(pg.Pool.prototype, 'connect', async () => {
    const current = clientId;
    return {
      query: async (sql: string, parameters?: unknown[]) => {
        if (sql.includes('row_security_active')) return { rows: [{ present: 6, isolated: true }] };
        if (sql.startsWith('SELECT set_config')) checkedAccounts.push(parameters?.[0]);
        if (sql === 'ROLLBACK' && current === 1) throw new Error('synthetic unconfirmed rollback');
      },
      release: (discard?: boolean) => {
        released.push({ clientId: current, discard });
        if (discard) clientId++;
      },
    };
  });
  const a = 'fx1_' + 'a'.repeat(64);
  const b = 'fx1_' + 'b'.repeat(64);
  await assert.rejects(withAccountTransaction(a, async () => { throw new Error('synthetic application failure'); }),
    { name: 'AggregateError', message: 'Neon transaction failed and could not be rolled back.' });
  assert.deepEqual(released, [{ clientId: 1, discard: true }]);
  assert.equal(await withAccountTransaction(b, async () => 'committed'), 'committed');
  assert.deepEqual(checkedAccounts, [a, b]);
  assert.deepEqual(released, [{ clientId: 1, discard: true }, { clientId: 2, discard: false }]);
});

test('drain blocks late checkout after verification and lets an admitted transaction finish', async (t) => {
  const { default: pg } = await import('pg');
  const store = await import('./neonStore.ts');
  const host = 'ep-disposable-test.neon.tech';
  const project = 'polished-silence-80760517';
  const branch = 'br-super-forest-bbnh7sgr';
  const environment = {
    FX1_NEON_DATABASE_URL: `postgresql://fixture:fixture@${host}/fixture`,
    FX1_NEON_PROJECT_ID: project, FX1_NEON_BRANCH_ID: branch, FX1_NEON_API_KEY: 'synthetic-test-key',
  };
  const original = Object.fromEntries(Object.keys(environment).map((key) => [key, process.env[key]]));
  Object.assign(process.env, environment);
  t.after(() => {
    for (const [key, value] of Object.entries(original)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });

  const verificationStarted = Promise.withResolvers<void>();
  const lateVerification = Promise.withResolvers<void>();
  const activeTransaction = Promise.withResolvers<void>();
  const finish = Promise.withResolvers<void>();
  const calls: string[] = [];
  let requests = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    if (requests++ === 0) {
      verificationStarted.resolve();
      await lateVerification.promise;
    }
    return Response.json({ endpoints: [{ host, project_id: project, branch_id: branch }] });
  });
  t.mock.method(pg.Pool.prototype, 'connect', async () => {
    calls.push('checkout');
    return {
      query: async (statement: string) => {
        calls.push(statement);
        if (statement.includes('row_security_active')) return { rows: [{ present: 6, isolated: true }] };
      },
      release: () => { calls.push('release'); },
    };
  });
  t.mock.method(pg.Pool.prototype, 'end', async () => { calls.push('end'); });

  const late = store.withAccountTransaction('fx1_' + 'a'.repeat(64), async () => {
    assert.fail('a late transaction must never execute');
  });
  const denied = assert.rejects(late, store.NeonStoreUnavailableError);
  await verificationStarted.promise;
  const active = store.withAccountTransaction('fx1_' + 'b'.repeat(64), async () => {
    activeTransaction.resolve();
    await finish.promise;
    return 'committed';
  });
  await activeTransaction.promise;
  store.beginNeonDrain();
  lateVerification.resolve();
  await denied;
  assert.deepEqual(await store.checkNeonConnection(), { state: 'unavailable' });
  assert.equal(calls.filter((entry) => entry === 'checkout').length, 1);
  assert.ok(!calls.includes('COMMIT') && !calls.includes('end'));
  finish.resolve();
  assert.equal(await active, 'committed');
  await store.closeNeonPool();
  assert.deepEqual(calls.slice(-3), ['COMMIT', 'release', 'end']);
});
