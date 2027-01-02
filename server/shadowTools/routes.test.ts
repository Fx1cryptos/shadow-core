import { windowLimit } from '../workstationLimit.ts';
import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';
import { createApplicationWork } from '../applicationWork.ts';

test('limits roll per operator across minute boundaries', () => {
  let now = 0;
  const allow = windowLimit(2, () => now);
  assert.ok(allow('a'));
  now = 59_999;
  assert.ok(allow('a'));
  now++;
  assert.ok(allow('a'));
  assert.ok(!allow('a'));
  assert.ok(allow('b'));
});

test('workstation tools validate input, enforce owner consent and do not log uploads', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'shadow-tools-test-'));
  process.env.FX1_DATA_DIR = dir;
  const { shadowToolsRouter, parseInventory } = await import('./routes.ts');
  const { updateState } = await import('../store.ts');
  const { signSessionToken } = await import('../security.ts');
  const owner = { id:'a', username:'alpha', role:'admin' as const, createdAt: new Date().toISOString() };
  const analyst = { ...owner, id:'b', username:'beta', role:'analyst' as const };
  const viewer = { ...owner, id:'c', username:'gamma', role:'viewer' as const };
  const account = 'fx1_' + '1'.repeat(64);
  process.env.FX1_HEART_ACCOUNT_OWNERS = JSON.stringify({ [account]: owner.id });
  updateState(state => state.operators.push(...[owner, analyst, viewer].map(user => ({...user,passwordHash:'fixture'}))));
  const a = signSessionToken(owner).token;
  const b = signSessionToken(analyst).token;
  const app = express();
  app.use('/test-reports', shadowToolsRouter({ track: createApplicationWork().track, workstationAccount:account }));
  let calls = 0;
  app.use(shadowToolsRouter({ track: createApplicationWork().track, workstationAccount:account,
    ocr:async bytes => { calls++; assert.equal(bytes.toString(),'synthetic-private-image'); return {text:'Redacted', confidence:0.9}; } }));
  const server = await new Promise<ReturnType<typeof app.listen>>(resolve => {
    const s = app.listen(0,'127.0.0.1',()=>resolve(s));
  });
  const base = 'http://127.0.0.1:' + (server.address() as {port:number}).port;
  const request = (route: string, token?: string, body = 'synthetic-private-image', consent = false) =>
    fetch(base + route,{method:'POST',body,headers:{
      'Content-Type':route.includes('inventory') ? 'application/json' : 'application/octet-stream',
      ...(token ? {Authorization:'Bearer '+token} : {}),
      ...(consent ? {'X-FX1-OCR-Consent':'yes'} : {}),
    }});
  try {
    const reports = (token: string, method = 'GET', consent = false, extra = {}) =>
      fetch(base + '/test-reports/security-reports', { method, headers: {
        Authorization: 'Bearer ' + token, 'Content-Type': 'application/json',
        'X-FX1-Report-Consent': consent ? 'yes' : 'no',
      }, body: method === 'POST' ? JSON.stringify({source:'snort', counts:{high:1,medium:0,low:0,info:0}, ...extra}) : undefined });
    assert.equal((await reports(signSessionToken(viewer).token)).status, 403);
    assert.equal((await reports(a, 'POST')).status, 400);
    assert.equal((await reports(a, 'POST', true, { payload:'private-alert' })).status, 400);
    assert.equal((await reports(a, 'POST', true)).status, 201);
    assert.deepEqual((await (await reports(b)).json()).reports, []);
    await reports(b, 'DELETE');
    const dashboard = await (await reports(a)).json();
    assert.equal(dashboard.sources.length, 15);
    assert.equal(dashboard.reports[0].total, 1);
    assert.equal((await reports(b, 'POST', true, {source:'ossec'})).status, 201);
    assert.equal((await reports(a, 'DELETE')).status, 200);
    assert.deepEqual((await (await reports(a)).json()).reports, []);
    const otherDashboard = await (await reports(b)).json();
    assert.deepEqual(otherDashboard.reports.map((report: {source: string}) => report.source), ['ossec']);
    assert.doesNotMatch(readFileSync(join(dir,'audit.jsonl'),'utf8'), /private-alert/);
    const uri = '/screentool/image';
    assert.equal((await request(uri)).status,401);
    assert.equal((await request('/private-path-fixture',signSessionToken(viewer).token)).status,403);
    const audit = readFileSync(join(dir,'audit.jsonl'),'utf8');
    assert.match(audit,/shadowtools:access/);
    assert.doesNotMatch(audit,/private-path-fixture/);
    assert.equal((await request(uri,b,undefined,true)).status,403);
    assert.equal((await request(uri,a)).status,400);
    assert.equal((await request(uri,a,'x'.repeat(4*1024*1024+1),true)).status,413);
    assert.equal(calls,0);
    const result = await request(uri,a,undefined,true);
    assert.equal(result.status,200);
    assert.equal(result.headers.get('cache-control'),'no-store');
    assert.deepEqual(await result.json(),{text:'Redacted',confidence:0.9});
    const local = { ssid:'Lab',bssid:'AA:BB:CC:DD:EE:FF', channel:6,encryption:'WPA2',signal:65,signal_unit:'percent' };
    assert.equal(parseInventory({networks:[{...local,bssid:'bad'}]}),undefined);
    assert.deepEqual(await (await request('/wifitool/inventory',b,JSON.stringify({networks:[{...local, private:'ignore'}]}))).json(),
      {networks:[local],count:1,verified:false});
    assert.equal((await request('/wifitool/inventory',b,'{}')).status,400);
    for (let i=0;i<3;i++) assert.equal((await request('/wifitool/inventory',b,'{}')).status,400);
    assert.equal((await request('/wifitool/inventory',b,'{}')).status,429);
    assert.doesNotMatch(readFileSync(join(dir,'audit.jsonl'),'utf8'),/synthetic-private-image|AA:BB:CC/);
  } finally {
    await new Promise<void>(resolve=>server.close(()=>resolve()));
    rmSync(dir,{force:true,recursive:true});
  }
});

test('idle expiry removes reports independently of reads and insertion order', async t => {
  const { createHistory } = await import('../securityTools/service.ts');
  const { parseSummary } = await import('../../src/lib/securitySummary.ts');
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 10_000 });
  const history = createHistory();
  const older = parseSummary({ source: 'snort', counts: { high: 1, medium: 0, low: 0, info: 0 } })!;
  t.mock.timers.tick(1_000);
  const newer = { ...older, importedAt: new Date().toISOString() };
  history.add('b', newer);
  history.add('a', older);
  t.mock.timers.tick(3_599_000);
  // Rewind before reading, so read-time filtering alone cannot pass this assertion.
  t.mock.timers.setTime(11_000);
  assert.deepEqual(history.list('a'), []);
  assert.deepEqual(history.list('b'), [newer]);
  history.clear('b');
});
