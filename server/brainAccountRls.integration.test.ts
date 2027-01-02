import { runtimeIsolation } from './neonStore.ts';
import { bindEnrollment } from './ownerApproval.ts';
import { appendEvent, authenticateDevice } from './learning.ts';
import { dailySummary } from './ownerUpdates.ts';
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { Client, type PoolClient } from 'pg';
import { LearningRequestError, createLearningRecord, deleteLearningRecord, loadApprovedKnowledge, nextLearningVersion, reviewLearningRecord, loadLearningSnapshot, saveBrainInteraction, type AccountTransactionRunner } from './learning.ts';

const databaseUrl = process.env.FX1_DISPOSABLE_POSTGRES_URL;
const disposable = process.env.FX1_MIGRATION_INTEGRATION_CONFIRM === 'DISPOSABLE_DATABASE_ONLY';

test('learning policies isolate two disposable accounts under a separate runtime role', {
  skip: !databaseUrl || !disposable, timeout: 20_000,
}, async () => {
  const url = new URL(databaseUrl!);
  assert.ok(['postgresql:', 'postgres:'].includes(url.protocol));
  const socket = url.searchParams.get('host');
  assert.ok(socket ? socket.startsWith('/') : ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname));
  assert.ok(!url.searchParams.has('hostaddr') && !url.searchParams.has('service'));
  const suffix = randomBytes(8).toString('hex');
  const schema = `phase8_${suffix}`;
  const role = `phase8_runtime_${suffix}`;
  const a = 'fx1_' + 'a'.repeat(64);
  const b = 'fx1_' + 'b'.repeat(64);
  const deviceId = randomUUID();
  const client = new Client({ connectionString: databaseUrl });
  await client.connect();
  try {
    await client.query('BEGIN');
    await client.query(`CREATE SCHEMA ${schema}; SET LOCAL search_path = ${schema}, pg_catalog`);
    await client.query(await readFile(new URL('./migrations/001_learning.sql', import.meta.url), 'utf8'));
    await client.query(`CREATE ROLE ${role} NOLOGIN NOSUPERUSER NOBYPASSRLS;
      GRANT USAGE ON SCHEMA ${schema} TO ${role};
      GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA ${schema} TO ${role};
      SET LOCAL ROLE ${role}`);
    const setAccount = (id: string) => client.query("SELECT set_config('app.fx1_account_id', $1, true)", [id]);
    const insertDevice = (id: string, label: string) =>
      client.query('INSERT INTO fx1_devices (account_id, device_id, label, credential_hash) VALUES ($1, $2, $3, $4)',
        [id, deviceId, label, 'a'.repeat(64)]);
    for (const [id, label] of [[a, 'Account A'], [b, 'Account B']]) {
      await setAccount(id);
      await client.query('INSERT INTO fx1_accounts (account_id) VALUES ($1)', [id]);
      await insertDevice(id, label);
    }
    for (const [id, ownLabel, other] of [[a, 'Account A', b], [b, 'Account B', a]]) {
      await setAccount(id);
      assert.deepEqual((await client.query('SELECT label FROM fx1_devices')).rows, [{ label: ownLabel }]);
      assert.equal((await client.query('UPDATE fx1_devices SET revoked_at=now() WHERE account_id=$1', [other])).rowCount, 0);
      await client.query('SAVEPOINT before_denial');
      await assert.rejects(insertDevice(other, 'cross-account'), { code: '42501' });
      await client.query('ROLLBACK TO SAVEPOINT before_denial');
    }

    // The snapshot has no trustworthy operator identity. Neither of two devices
    // in the same account may retrieve either stored private conversation.
    const tokenA = 'A'.repeat(43);
    const tokenB = 'B'.repeat(43);
    const secondDevice = randomUUID();
    const hash = (token: string) => createHash('sha256').update(token).digest('hex');
    await setAccount(a);
    await client.query('UPDATE fx1_devices SET credential_hash=$1 WHERE account_id=$2 AND device_id=$3', [hash(tokenA), a, deviceId]);
    await client.query('INSERT INTO fx1_devices (account_id, device_id, label, credential_hash) VALUES ($1, $2, $3, $4)',
      [a, secondDevice, 'Second device', hash(tokenB)]);
    const run: AccountTransactionRunner = async (account, operation) => {
      await setAccount(account);
      return operation(client as unknown as PoolClient);
    };
    const credentials = [
      { accountId: a, deviceId, deviceToken: tokenA },
      { accountId: a, deviceId: secondDevice, deviceToken: tokenB },
    ];
    for (const [index, credential] of credentials.entries()) {
      await saveBrainInteraction(credential, { prompt: `private-operator-${index}-prompt`,
        answer: `private-operator-${index}-answer`, provider: 'fixture', model: 'fixture' }, run);
    }
    const insert = async (status: string, text: string, parent: string | null = null) => {
      const id = randomUUID();
      await client.query(`INSERT INTO fx1_learning_records
        (account_id, record_id, kind, status, title, content, source_type, source_name,
         source_sha256, confidence, version, supersedes_id, created_by_device_id)
        VALUES ($1,$2,'lesson',$3,$4,$4,'owner_lesson','private-source',$5,1,1,$6,$7)`,
        [a, id, status, text, 'a'.repeat(64), parent, deviceId]);
      return id;
    };
    await insert('approved', 'visible');
    const pending = await insert('proposed', 'pending');
    const detached = await insert('approved', 'detached', pending);
    await insert('approved', 'detached descendant', detached);
    await insert('rejected', 'rejected');
    const read = async () => (await loadApprovedKnowledge(credentials[0], run)).map(row => row.content);
    assert.deepEqual(await read(), ['visible']); // historical 001
    await client.query('RESET ROLE');
    await client.query(await readFile(new URL('./migrations/002_memory_governance.sql', import.meta.url), 'utf8'));
    await client.query(`SET LOCAL ROLE ${role}`);
    await setAccount(a);
    const parent = await insert('approved', 'superseded');
    const revision = await insert('approved', 'removed revision', parent);
    const removed = await insert('approved', 'deleted');
    await client.query('UPDATE fx1_learning_records SET deleted_at=now() WHERE record_id IN ($1,$2)', [revision, removed]);
    assert.deepEqual(await read(), ['visible']);
    await assert.rejects(nextLearningVersion(client, a, removed), /approved knowledge/);
    await client.query("UPDATE fx1_learning_records SET updated_at=now()-interval '24 hours'");
    await client.query("UPDATE fx1_brain_interactions SET created_at=now()-interval '24 hours'");
    const digest = await dailySummary(client as unknown as PoolClient, a);
    assert.deepEqual(digest.approved_updates, ['visible']);
    assert.equal(digest.pending, 1);
    assert.equal(digest.questions.length, 1);
    assert.equal(digest.conversations, 2);
    assert.doesNotMatch(JSON.stringify(digest), /private-operator-/);
    await client.query('SAVEPOINT answer');
    const answer = await createLearningRecord(credentials[0], { kind: 'lesson', title: 'Review',
      content: 'Owner proposed answer', confidence: 1, sourceName: digest.questions[0].sourceName }, run);
    assert.equal(answer.status, 'proposed');
    assert.deepEqual((await dailySummary(client as unknown as PoolClient, a)).questions, []);
    assert.deepEqual(await read(), ['visible']);
    await client.query('ROLLBACK TO SAVEPOINT answer');
    assert.deepEqual((await dailySummary(client as unknown as PoolClient, b)).approved_updates, []);
    const withdrawn = await insert('proposed', 'withdrawn');
    const orphan = await insert('proposed', 'orphan', removed);
    await client.query('UPDATE fx1_learning_records SET deleted_at=now() WHERE record_id=$1', [withdrawn]);
    for (const id of [withdrawn, orphan]) {
      await assert.rejects(reviewLearningRecord(credentials[1], id, 'approve', run), /unavailable/);
    }
    const active = await insert('proposed', 'active');
    await reviewLearningRecord(credentials[1], active, 'approve', run);
    assert.deepEqual((await read()).sort(), ['active', 'visible']);
    const approve = async (content: string, supersedesId?: string) => {
      const proposal = await createLearningRecord(credentials[0], {
        kind: supersedesId ? 'correction' : 'instruction', title: 'Preference',
        sourceName: 'fixture', content, confidence: 1, supersedesId,
      }, run);
      assert.equal(proposal.kind, 'instruction');
      return (await reviewLearningRecord(credentials[1], proposal.recordId, 'approve', run)).recordId;
    };
    const root = await approve('first preference');
    const middle = await approve('second preference', root);
    const latest = await approve('current preference', middle);
    // Older deployments persisted revisions as corrections. Recover their purpose
    // across a tombstone, without modifying the original audit history.
    await client.query("UPDATE fx1_learning_records SET kind='correction' WHERE record_id IN ($1,$2)", [middle, latest]);
    await deleteLearningRecord(credentials[1], middle, run);
    const knowledge = () => loadApprovedKnowledge(credentials[0], run);
    const instructions = async () => (await knowledge()).filter(row => row.kind === 'instruction');
    assert.deepEqual((await instructions()).map(row => row.recordId), [latest]);
    await assert.rejects(nextLearningVersion(client, a, root), /active approved correction/);
    await deleteLearningRecord(credentials[1], latest, run);
    assert.deepEqual(await instructions(), []);
    assert.deepEqual((await read()).sort(), ['active', 'visible']);
    // A later rollback cannot resurrect a previously tombstoned instruction.
    await client.query('SAVEPOINT after_deletion');
    await deleteLearningRecord(credentials[1], active, run);
    assert.deepEqual(await read(), ['visible']);
    await client.query('ROLLBACK TO SAVEPOINT after_deletion');
    assert.deepEqual((await read()).sort(), ['active', 'visible']);
    const lineage = await client.query(
      'SELECT supersedes_id, deleted_at FROM fx1_learning_records WHERE account_id=$1 AND record_id=$2', [a, latest]);
    assert.equal(lineage.rows[0].supersedes_id, middle);
    assert.ok(lineage.rows[0].deleted_at);
    const events = await client.query('SELECT action FROM fx1_learning_events WHERE record_id=$1 ORDER BY action', [latest]);
    assert.deepEqual(events.rows.map(row => row.action), ['knowledge.approved', 'knowledge.deleted', 'knowledge.proposed']);
    await setAccount(b);
    assert.equal((await client.query('SELECT * FROM fx1_learning_events')).rowCount, 0);
    await setAccount(a);

    // A corrupt cycle must terminate and neither member can become current.
    const left = await approve('left');
    const right = await approve('right', left);
    await client.query('UPDATE fx1_learning_records SET supersedes_id=$1 WHERE record_id=$2', [right, left]);
    assert.deepEqual(await instructions(), []);
    const ids: string[] = [];
    for (let i = 0; i < 12; i++) ids.push(await approve('tie ' + i));
    // now() is identical for all inserts inside this transaction.
    assert.deepEqual((await instructions()).map(row => row.recordId), ids.sort().slice(0, 10));
    assert.deepEqual((await knowledge()).filter(row => row.kind !== 'instruction').map(row => row.content).sort(),
      ['active', 'visible']);
    for (const credential of credentials) {
      const snapshot = await loadLearningSnapshot(credential, run);
      assert.deepEqual(snapshot, { records: [], feedback: [], events: [], devices: [], interactions: [] });
      assert.doesNotMatch(JSON.stringify(snapshot), /private-operator-/);
    }
    // Upgrade a populated 002 schema without assigning any legacy device an owner.
    await client.query('RESET ROLE');
    await client.query(await readFile(new URL('./migrations/003_owner_devices.sql', import.meta.url), 'utf8'));
    const db = client as unknown as PoolClient;
    const admin = await client.query('SELECT rolsuper OR rolbypassrls AS bypass FROM pg_roles WHERE rolname=current_user');
    if (admin.rows[0].bypass) assert.equal(await runtimeIsolation(db, schema), 'unavailable');
    await client.query(`SET LOCAL ROLE ${role}`);
    await setAccount(a);
    assert.equal(await runtimeIsolation(db, schema), 'available');
    assert.equal(await runtimeIsolation(db, schema + '_missing'), 'schema_missing');
    assert.equal((await client.query('SELECT heart_owner_id FROM fx1_accounts')).rows[0].heart_owner_id, null);
    assert.equal((await client.query('SELECT * FROM fx1_brain_interactions')).rowCount, 2);
    await authenticateDevice(db, credentials[0]);
    const old = process.env.FX1_HEART_ACCOUNT_OWNERS;
    try {
      const enrollment = { deviceId, expiresAt: Date.now() + 60000,
        profile: { platform: 'iphone' as const, declared: [] } };
      process.env.FX1_HEART_ACCOUNT_OWNERS = JSON.stringify({ [a]: 'owner-a' });
      await assert.rejects(bindEnrollment(db, a, 'admin', enrollment), /mapping/);
      await bindEnrollment(db, a, 'owner-a', enrollment);
      await authenticateDevice(db, credentials[0]);
      assert.equal((await client.query('SELECT platform FROM fx1_devices WHERE device_id=$1', [deviceId])).rows[0].platform, 'iphone');
      await appendEvent(db, a, deviceId, 'heart.beat', { supervisorRunning: true });
      await appendEvent(db, a, deviceId, 'reply.authorized');
      await client.query("UPDATE fx1_learning_events SET created_at=now()-interval '24 hours' WHERE action IN ('heart.beat','reply.authorized')");
      const summary = await dailySummary(db, a);
      assert.ok(summary.last_heartbeat_request);
      assert.equal(summary.replies_authorized, 1);
      await setAccount(b);
      assert.equal((await dailySummary(db, a)).last_heartbeat_request, null);
      await setAccount(a);
      process.env.FX1_HEART_ACCOUNT_OWNERS = JSON.stringify({ [a]: 'different' });
      await assert.rejects(bindEnrollment(db, a, 'different', { ...enrollment, deviceId: secondDevice }), /mismatch/);
      await assert.rejects(authenticateDevice(db, credentials[0]), LearningRequestError);
      process.env.FX1_HEART_ACCOUNT_OWNERS = JSON.stringify({ [a]: 'owner-a' });
      await client.query('UPDATE fx1_devices SET enrollment_expires_at=now() WHERE device_id=$1', [deviceId]);
      await assert.rejects(authenticateDevice(db, credentials[0]), LearningRequestError);
      await client.query('UPDATE fx1_devices SET revoked_at=now() WHERE device_id=$1', [secondDevice]);
      await assert.rejects(authenticateDevice(db, credentials[1]), LearningRequestError);
    } finally {
      if (old === undefined) delete process.env.FX1_HEART_ACCOUNT_OWNERS;
      else process.env.FX1_HEART_ACCOUNT_OWNERS = old;
    }
    await assert.rejects(loadLearningSnapshot({ ...credentials[1], accountId: b }, run),
      (error: unknown) => error instanceof LearningRequestError && error.status === 401);
  } finally {
    try { await client.query('ROLLBACK'); } finally { await client.end(); }
  }
});
