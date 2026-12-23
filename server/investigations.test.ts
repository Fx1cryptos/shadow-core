import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import express from 'express';
import { summarize } from '../src/lib/sentinel.ts';
import type { TargetScope } from '../src/types/fx1.ts';

test('private investigations use durable operator sessions, approved literals and attributed observations', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'case-test-'));
  process.env.FX1_DATA_DIR = dir;
  t.after(() => rmSync(dir, {recursive:true, force:true}));
  const { updateState, readAuditLogs, purgeExpiredRecords } = await import('./store.ts');
  const { signSessionToken } = await import('./security.ts');
  const { registerInvestigations, approvedAddress } = await import('./investigations.ts');
  const scope: TargetScope = {
    id:'asset', target:'[2606:4700:4700:0000::1111]', name:'Asset', createdBy:'alice',
    ownerContact:'fixture', authorizationRef:'ticket', approved:true, allowedModules:['ip_intel'], permittedPorts:[],
    validUntil:new Date(Date.now()+60000).toISOString(), createdAt:new Date().toISOString(), rateLimitPerMinute:10,
  };
  assert.equal(approvedAddress(scope),'2606:4700:4700::1111');
  assert.equal(approvedAddress({...scope,target:'8.8.8.8'}),'8.8.8.8');
  for (const target of ['127.0.0.1','010.0.0.1','[::1]','fe80::1%lo','example.org','https://example.org']) {
    assert.equal(approvedAddress({...scope,target}), undefined);
  }
  assert.equal(approvedAddress(scope,'other'),undefined);
  assert.equal(approvedAddress({...scope,validUntil:'invalid'}),undefined);
  assert.equal(approvedAddress({...scope,allowedModules:[]}),undefined);
  const users = ['alice','bob','eve'].map(id => ({
    id, username:id, role:id === 'eve' ? 'viewer' as const : 'admin' as const,
    passwordHash:'unused', createdAt:scope.createdAt,
  }));
  updateState(s => { s.operators = users; s.scopes.push(scope); });
  const tokens = users.map(user => signSessionToken(user).token);
  const app = express();
  app.use(express.json());
  registerInvestigations(app);
  const server = app.listen(0,'127.0.0.1');
  await once(server,'listening');
  t.after(() => { server.close(); server.closeAllConnections(); });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const call = (user: number, body?: object, suffix='') => fetch(
    'http://127.0.0.1:' + addr.port + '/api/investigations/asset' + suffix, {
      method:body?'POST':'GET', headers:{'Content-Type':'application/json', Authorization:'Bearer '+tokens[user]},
      body:JSON.stringify(body),
    });
  const input = {caseRef:'IR-1',reference:'ref',observedAt:scope.createdAt,source:'internal',confidence:75,verdict:'suspicious'};
  assert.equal((await call(-1)).status,401);
  assert.equal((await call(2,input)).status,403);
  for (const bad of [{target:'example.org'},{operatorId:'bob'},{confidence:101},{observedAt:{}},{source:'custom'}]) {
    assert.equal((await call(0,{...input,...bad})).status,400);
  }
  assert.equal((await call(0,input)).status,201);
  assert.equal((await call(0,input)).status,409);
  assert.equal((await call(0,{...input,source:'GreyNoise'})).status,201);
  assert.deepEqual(await (await call(1)).json(),{events:[]});
  const response = await call(0,undefined,'/report');
  assert.equal(response.headers.get('cache-control'),'no-store');
  assert.match(response.headers.get('content-disposition')!,/attachment/);
  const {events} = await response.json();
  assert.equal(events.length,2);
  assert.equal(events[0].operatorId,undefined);
  assert.equal(summarize(events).length,1);
  assert.deepEqual(summarize([events[0],events[0]]),[]);
  assert.ok(readAuditLogs().some(e=>e.action === 'investigation:export' && e.outcome === 'allowed'));
  updateState(s => { s.scopes[0].approved = false; });
  assert.equal((await call(0,undefined,'/report')).status,403);
  updateState(s => { s.caseEvents[0].createdAt = new Date(0).toISOString(); });
  assert.equal(purgeExpiredRecords(),1);
  for (let i=0; i<29; i++) assert.equal((await call(1)).status,403);
  assert.equal((await call(1)).status,429);
});
