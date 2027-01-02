import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import express from 'express';
import type { OperatorUser } from '../../src/types/fx1.ts';
import { createApplicationWork } from '../applicationWork.ts';
import { openInvestigationMind } from './mind.ts';
import { createProviders } from './providers.ts';

test('workstation API enforces operator, role and HEART owner boundaries and persists only safe evidence', async () => {
  const folder = mkdtempSync(join(tmpdir(), 'shadowcore-email-'));
  process.env.FX1_DATA_DIR = folder;
  const account = 'fx1_' + '1'.repeat(64);
  const otherAccount = 'fx1_' + '2'.repeat(64);
  const { updateState } = await import('../store.ts');
  const { emailOsintRouter } = await import('./routes.ts');
  const { signSessionToken, revokeSessionToken } = await import('../security.ts');
  const operator = (id: string, role: OperatorUser['role']): OperatorUser => ({
    id, role, username: id, createdAt: new Date().toISOString(),
  });
  const alice = operator('alice', 'admin');
  const bob = operator('bob', 'analyst');
  const viewer = operator('viewer', 'viewer');
  process.env.FX1_HEART_ACCOUNT_OWNERS = JSON.stringify({ [account]: alice.id });
  updateState(state => {
    state.settings.airGapForced = false;
    state.operators.push(...[alice, bob, viewer].map(user => ({ ...user, passwordHash: 'synthetic-unused' })));
  });
  const aliceToken = signSessionToken(alice).token;
  const bobToken = signSessionToken(bob).token;
  const viewerToken = signSessionToken(viewer).token;
  const file = join(folder, 'emailosint.sqlite');
  const mind = openInvestigationMind(file);
  const rawHeaders = 'Received: from relay ([8.8.8.8])\r\nSubject: synthetic-secret-marker';
  let directCalls = 0;
  let holdProvider = false;
  let releaseProvider!: () => void;
  let providerStarted!: () => void;
  const started = new Promise<void>(resolve => { providerStarted = resolve; });
  const providers = createProviders({ hibpKey: 'synthetic-provider-key' }, async url => {
    if (String(url).includes('truncateResponse=false')) {
      directCalls++;
      return Response.json([{Name:'Example',BreachDate:'2026-01-01',DataClasses:['Emails']}]);
    }
    if (holdProvider) {
      await new Promise<void>(resolve => {
        releaseProvider = resolve;
        providerStarted();
      });
    }
    return new Response('private provider detail', { status: 503 });
  });
  const dns: NonNullable<Parameters<typeof emailOsintRouter>[0]['dns']> = async (domain) => ({
    domain, mx: { status: 'not_found' }, spf: { status: 'unavailable' }, dmarc: { status: 'not_found' }, dkim: [],
  });
  const work = createApplicationWork();
  const app = express();
  app.use('/a', emailOsintRouter({ mind, track: work.track, providers, dns, workstationAccount: account }));
  app.use('/b', emailOsintRouter({ mind, track: work.track, providers, dns, workstationAccount: otherAccount }));
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>(resolve => server.once('listening', resolve));
  const address = server.address() as { port: number };
  const request = (token: string | undefined, path: string, method = 'GET', body?: unknown) =>
    fetch('http://127.0.0.1:' + address.port + path, {
      method,
      headers: { ...(token ? { Authorization: 'Bearer ' + token } : {}), 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  try {
    const invalid = await request(undefined, '/a/targets');
    assert.equal(invalid.status, 401);
    assert.equal(invalid.headers.get('cache-control'), 'no-store');
    assert.equal((await request(viewerToken, '/a/targets')).status, 403);
    assert.equal((await request(aliceToken, '/a/targets', 'POST', { email: 'x@127.0.0.1' })).status, 400);
    const added = await request(aliceToken, '/a/targets', 'POST', { email: 'owner@example.com', label: 'initial' });
    assert.equal(added.status, 201);
    const { target } = await added.json();
    const root = '/a/targets/' + target.id;
    assert.deepEqual((await (await request(bobToken, '/a/targets')).json()).targets, []);
    assert.deepEqual((await (await request(aliceToken, '/b/targets')).json()).targets, []);
    assert.equal((await request(bobToken, root + '/history')).status, 404);
    assert.equal((await request(bobToken, root, 'PATCH', { label: 'forged' })).status, 404);
    assert.equal((await request(bobToken, root, 'DELETE')).status, 404);
    assert.equal((await request(aliceToken, root, 'PATCH', { label: 'current' })).status, 204);
    const local = await request(bobToken, '/a/targets', 'POST', { kind: 'username', email: 'example' });
    const reference = '/a/targets/' + (await local.json()).target.id;
    assert.equal((await request(bobToken, reference + '/investigations', 'POST', { authorized: true })).status, 400);
    assert.deepEqual((await (await request(bobToken, reference + '/history')).json()).history, []);
    const { target: bobTarget } = await (await request(bobToken, '/a/targets', 'POST', { email: 'bob@example.com' })).json();
    const { target: otherTarget } = await (await request(aliceToken, '/b/targets', 'POST', { email: 'owner@example.com' })).json();
    assert.equal((await request(bobToken, '/a/targets/' + bobTarget.id + '/investigations', 'POST',
      { headers: rawHeaders, authorized: true })).status, 403);
    assert.equal((await request(aliceToken, '/b/targets/' + otherTarget.id + '/investigations', 'POST',
      { breach: true, authorized: true })).status, 403);
    assert.equal((await request(aliceToken, root + '/investigations', 'POST', { breach: true })).status, 403);
    assert.equal((await request(aliceToken, root + '/investigations', 'POST', { ip: '169.254.169.254' })).status, 400);
    assert.equal((await request(aliceToken,root+'/investigations','POST',{})).status,403);
    assert.equal((await request(aliceToken,root+'/investigations','POST',{authorized:true,selectors:['bad/name']})).status,400);
    const completed = await request(aliceToken, root + '/investigations', 'POST', {
      headers: rawHeaders, breach: true, authorized: true,
    });
    assert.equal(completed.status, 201);
    const { investigation } = await completed.json();
    assert.equal(investigation.evidence.breaches.status, 'unavailable');
    assert.deepEqual(investigation.evidence.headers.publicRelayCandidates, ['8.8.8.8']);
    const status = '/investigations/'+investigation.id+'/status';
    assert.equal((await request(bobToken,'/a'+status,'POST',{action:'erase'})).status,404);
    assert.equal((await request(aliceToken,'/b'+status,'POST',{action:'archive'})).status,404);
    for (const action of ['archive','restore']) {
      assert.equal((await request(aliceToken,'/a'+status,'POST',{action})).status,204);
      assert.equal((await (await request(aliceToken,root+'/history')).json()).history[0].archived,action==='archive');
    }
    const reportUrl = '/investigations/' + investigation.id + '/report?download=1';
    assert.equal((await request(bobToken, '/a' + reportUrl)).status, 404);
    assert.equal((await request(aliceToken, '/b' + reportUrl)).status, 404);
    const report = await request(aliceToken, '/a' + reportUrl);
    assert.equal(report.status, 200);
    assert.match(report.headers.get('content-disposition') ?? '', /^attachment;.*\.json/);
    assert.equal((await report.json()).target.label, 'current');
    process.env.FX1_HEART_ACCOUNT_OWNERS = '{}';
    assert.equal((await request(aliceToken, '/a' + reportUrl)).status, 403);
    process.env.FX1_HEART_ACCOUNT_OWNERS = JSON.stringify({ [account]: alice.id });
    assert.equal((await (await request(aliceToken, root + '/history')).json()).history.length, 1);
    const secondary = openInvestigationMind(file);
    try {
      const saved = secondary.report({ account, operator: alice.id }, investigation.id);
      assert.equal(saved?.evidence.breaches.status, 'unavailable');
      assert.equal(secondary.report({ account: otherAccount, operator: alice.id }, investigation.id), undefined);
      if (process.platform !== 'win32') assert.equal(statSync(file).mode & 0o777, 0o600);
    } finally {
      secondary.close();
    }
    assert.equal((await request(aliceToken, '/a/password-range', 'POST', { prefix: 'ABCDE', fullHash: 'ignored' })).status, 400);
    assert.equal((await request(aliceToken, '/a/password-range', 'POST', {prefix:'ABCDE',authorized:false})).status,400);
    for (let i = 0; i < 10; i++) {
      assert.equal((await request(aliceToken, '/a/password-range', 'POST', { prefix: 'ABCDE', authorized: true })).status, 503);
    }
    assert.equal((await request(aliceToken, '/a/password-range', 'POST', { prefix: 'ABCDE', authorized: true })).status, 429);
    const inFlight = signSessionToken(alice).token;
    holdProvider = true;
    const pending = request(inFlight, root + '/investigations', 'POST', { breach: true, authorized: true });
    await started;
    revokeSessionToken(inFlight);
    releaseProvider();
    assert.equal((await pending).status, 403);
    assert.equal((await (await request(aliceToken, root + '/history')).json()).history.length, 1);
    const direct = {breach:true,breachMode:'direct',authorized:true};
    assert.equal((await request(aliceToken,root+'/investigations','POST',{...direct,authorized:false})).status,403);
    assert.equal((await request(aliceToken,root+'/investigations','POST',{...direct,breachMode:'unknown'})).status,400);
    assert.equal(directCalls,0);
    const directRun = await request(aliceToken,root+'/investigations','POST',direct);
    assert.equal(directRun.status,201);
    const result = (await directRun.json()).investigation;
    assert.equal(result.evidence.breaches.status,'breaches_found');
    assert.equal(result.evidence.details[0].date,'2026-01-01');
    assert.equal(directCalls,1);
    const runPath = '/a/investigations/' + result.id;
    assert.equal((await request(aliceToken,runPath+'/status','POST',{action:'erase'})).status,204);
    assert.equal((await request(aliceToken,runPath+'/report')).status,404);
    assert.match(readFileSync(join(folder,'audit.jsonl'),'utf8'), /emailosint:access-401/);
    assert.doesNotMatch(readFileSync(join(folder,'audit.jsonl'),'utf8'),/owner@example.com|owner%40example.com|synthetic-provider-key/i);
    updateState(state => { state.settings.airGapForced = true; });
    assert.equal((await request(aliceToken, root + '/investigations', 'POST', { breach: true, authorized: true })).status, 503);
    assert.equal((await request(bobToken, '/a/password-range', 'POST', { prefix: 'ABCDE', authorized: true })).status, 503);
    const offline = await request(aliceToken, root + '/investigations', 'POST', { headers: rawHeaders, authorized: true });
    assert.equal(offline.status, 201);
    assert.equal((await offline.json()).investigation.evidence.mx.status, 'not_requested');
    assert.equal((await request(aliceToken, root, 'DELETE')).status, 204);
    assert.equal((await request(aliceToken, '/a' + reportUrl)).status, 404);
    const privateFiles = readFileSync(file).toString() + readFileSync(join(folder, 'audit.jsonl'), 'utf8');
    assert.doesNotMatch(privateFiles, /synthetic-secret-marker|synthetic-provider-key|private provider detail|ABCDE/);
    assert.match(privateFiles, /emailosint:report-export/);
  } finally {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    await work.drain();
    mind.close();
    rmSync(folder, { recursive: true, force: true });
  }
});

import { chmodSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

test('SQLite rejects unsafe permissions and rolls back partial schema creation', () => {
  const directory = mkdtempSync(join(tmpdir(),'email-mind-'));
  const path = join(directory,'test.sqlite');
  try {
    const db = new DatabaseSync(path);
    db.exec('CREATE TABLE email_investigations (x TEXT)');
    db.close();
    if (process.platform !== 'win32') {
      chmodSync(path,0o644);
      assert.throws(()=>openInvestigationMind(path),/owner-only/);
      chmodSync(path,0o600);
    }
    assert.throws(()=>openInvestigationMind(path),/no such column/);
    const reopened = new DatabaseSync(path);
    try {
      assert.equal(reopened.prepare("SELECT name FROM sqlite_master WHERE name='email_targets'").get(),undefined);
      reopened.exec('BEGIN IMMEDIATE; ROLLBACK');
    } finally { reopened.close(); }
  } finally { rmSync(directory,{recursive:true,force:true}); }
});

test('SQLite fails closed on orphaned archive rows', () => {
  const directory = mkdtempSync(join(tmpdir(), 'email-integrity-'));
  const path = join(directory, 'test.sqlite');
  try {
    openInvestigationMind(path).close();
    const db = new DatabaseSync(path);
    try {
      db.exec("PRAGMA foreign_keys = OFF; INSERT INTO email_archives VALUES ('demo','operator','missing')");
    } finally { db.close(); }
    assert.throws(() => openInvestigationMind(path), /integrity checks/);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('invalid stored hop and MX records are rejected before report rendering', () => {
  const mind = openInvestigationMind(':memory:');
  const owner = { account: 'demo', operator: 'sample' };
  try {
    const target = mind.add(owner,'sample@example.com','')!;
    const skipped = {status:'not_requested'} as const;
    for (const bad of [{headers:{hops:[null],authenticationClaims:[],publicRelayCandidates:[]}},
      {mx:{status:'observed',value:[null]}}]) {
      const evidence = {domain:'example.com',dkim:[],mx:skipped,spf:skipped,dmarc:skipped,
        profile:skipped,reputation:skipped,breaches:skipped,...bad};
      const run = mind.save(owner,target.id,evidence as unknown as Parameters<typeof mind.save>[2])!;
      assert.throws(()=>mind.report(owner,run.id),/Invalid investigation record/);
    }
  } finally { mind.close(); }
});
