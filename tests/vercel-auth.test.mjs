import assert from 'node:assert/strict';
import test from 'node:test';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, mkdir, writeFile, readFile, readdir, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { randomBytes, scryptSync } from 'node:crypto';
import { authRouting } from '../scripts/vercel-auth-routing.mjs';

const entry = fileURLToPath(new URL('../server.ts', import.meta.url));
test('candidate routing forwards only the three original paths to a fixed HTTPS origin', () => {
  const config = authRouting('https://verified.example.org');
  assert.deepEqual(config.rewrites.map(r => r.source), ['/api/auth/status','/api/auth/login','/api/auth/me']);
  for (const r of config.rewrites) assert.equal(r.destination, 'https://verified.example.org' + r.source);
  for (const input of ['http://app.example.org','https://user:secret@app.example.org','https://app.example.org/path','https://shadow-core-pi.vercel.app'])
    assert.throws(() => authRouting(input));
});

test('private preview adds exact wallet and admin paths without exposing other API families', () => {
  const host = 'https://verified.example.org';
  const {rewrites, headers} = authRouting(host, 'private-preview');
  const api = rewrites.filter(r => r.source.startsWith('/api/'));
  assert.deepEqual(api.map(r => r.source), [
    '/api/auth/status', '/api/auth/login', '/api/auth/me', '/api/auth/logout', '/api/admin/dashboard',
    '/api/wallets/networks', '/api/wallets/tools', '/api/wallets/watchlist', '/api/wallets/inspect',
    '/api/wallets/transaction', '/api/wallets/crypto/public-key', '/api/wallets/crypto/verify',
  ]);
  for (const r of api) assert.equal(r.destination, host + r.source);
  assert.deepEqual(headers.map(h => h.source), api.map(r => r.source));
  for (const path of ['/login','/admin/dashboard','/workspace/admin','/workspace/analyst','/workspace/viewer'])
    assert.equal(rewrites.find(r => r.source === path)?.destination, '/index.html');
  assert.throws(() => authRouting(host, 'unrecognized'));
});

test('production startup cannot initialize or replace missing or corrupt operator state', async t => {
  const cwd = await mkdtemp(path.join(os.tmpdir(),'fx1-missing-'));
  t.after(() => rm(cwd,{recursive:true,force:true}));
  function check() {
    const r = spawnSync(process.execPath,[entry],{cwd,env:{NODE_ENV:'production',PATH:process.env.PATH},timeout:5000});
    assert.equal(r.status,1);
    assert.match(String(r.stderr), /Existing operator store/);
  }
  check();
  assert.deepEqual(await readdir(cwd),[]);
  await mkdir(path.join(cwd,'.fx1-data'),{mode:0o700});
  const file = path.join(cwd,'.fx1-data/state.json');
  for (const data of ['broken','{"version":1}','{"version":1,"operators":[]}']) {
    await writeFile(path.join(cwd,'.fx1-data/audit.jsonl'),JSON.stringify({id:'fixture',timestamp:new Date().toISOString(),action:'prior'})+'\n',{mode:0o600});
    await writeFile(file,data,{mode:0o600}); check(); assert.equal(await readFile(file,'utf8'),data);
  }
});

test('real Express handlers retain stored login, audit and bearer semantics with setup closed', async t => {
  const cwd = await mkdtemp(path.join(os.tmpdir(),'fx1-login-'));
  t.after(() => rm(cwd,{recursive:true,force:true}));
  const data = path.join(cwd,'.fx1-data');
  await mkdir(data,{mode:0o700});
  const salt = randomBytes(16).toString('hex');
  const username = 'isolated-test', password = randomBytes(24).toString('hex');
  const hash = salt + ':' + scryptSync(password,salt,64).toString('hex');
  await writeFile(path.join(data,'state.json'),JSON.stringify({version:1,operators:[
    {id:'fixture-viewer',role:'viewer',username:'viewer-fixture',passwordHash:hash,createdAt:new Date().toISOString()},
    {id:'fixture-owner',role:'admin',username,passwordHash:hash,createdAt:new Date().toISOString()}
  ]}),{mode:0o600});
  const prior=JSON.stringify({action:'fixture_before',id:'fixture',timestamp:new Date().toISOString()})+'\n';
  await writeFile(path.join(data,'audit.jsonl'),prior,{mode:0o600});
  const reserve = net.createServer().listen(0,'127.0.0.1');
  await once(reserve,'listening'); const port = reserve.address().port; await new Promise(r => reserve.close(r));
  const child = spawn(process.execPath,[entry],{cwd,env:{PATH:process.env.PATH,NODE_ENV:'production',FX1_OWNER_ID:"fixture-owner",FX1_DATA_DIR:data,FX1_SESSION_SECRET:randomBytes(32).toString('hex'),PORT:String(port)},stdio:'ignore'});
  const closed = once(child,'close');
  try {
    const call = (name,body,token) => fetch('http://127.0.0.1:'+port+'/api/auth/'+name,{
      method:body?'POST':'GET',headers:{'content-type':'application/json','x-forwarded-for':'192.0.2.'+Math.floor(Math.random()*250),...(token?{authorization:'Bearer '+token}:{})},
      body:body && JSON.stringify(body)
    });
    let status;
    for (let i=0;i<100 && !status;i++) {
      try { status=await call('status'); } catch { await new Promise(r=>setTimeout(r,50)); }
    }
    assert.equal(status?.status,200);
    assert.deepEqual(await status.json(),{ready:true});
    assert.equal((await call('setup',{username:'unclaimed',password})).status,403);
    assert.equal((await call('me')).status,401);
    const wrongMethod = await call('logout');
    assert.equal(wrongMethod.status, 404);
    assert.match(wrongMethod.headers.get('content-type'), /application\/json/);
    assert.equal(wrongMethod.headers.get('cache-control'), 'private, no-store');
    const crossSite = await fetch('http://127.0.0.1:'+port+'/api/auth/login', {
      method: 'POST', headers: { 'content-type': 'application/json', 'X-FX1-Client': 'studio', 'Sec-Fetch-Site': 'same-site' },
      body: JSON.stringify({ username, password }),
    });
    assert.equal(crossSite.status, 403);
    assert.equal(crossSite.headers.get('set-cookie'), null);
    for (const bad of [{username,password:'invalid'},{username:'unknown',password}])
      assert.equal((await call('login',bad)).status,401);
    const response = await call('login',{username,password});
    assert.equal(response.status,200);
    assert.equal(response.headers.get('cache-control'),'private, no-store');
    const {token} = await response.json();
    const {user} = await (await call('me',undefined,token)).json();
    assert.equal(user.id,'fixture-owner');
    assert.equal(user.passwordHash,undefined);
    const admin=(t,url,opts={})=>fetch('http://127.0.0.1:'+port+'/api/admin/'+url,{...opts,headers:{authorization:'Bearer '+t,'Content-Type':'application/json'}});
    const second=await (await call('login',{username,password})).json();
    const viewer=await (await call('login',{username:'viewer-fixture',password})).json();
    assert.equal((await admin(viewer.token,'dashboard')).status,403);
    const snapshot=await (await admin(token,'dashboard')).json();
    assert.equal(snapshot.operators.length,2);
    const sid=JSON.parse(Buffer.from(second.token.split('.')[0],'base64url')).sid;
    assert.equal((await admin(token,'sessions/'+sid+'/revoke',{method:'POST'})).status,204);
    assert.equal((await call('me',undefined,second.token)).status,401);
    assert.equal((await admin(token,'operators/fixture-viewer',{method:'PATCH',body:JSON.stringify({disabled:true,role:'viewer'})})).status,204);
    assert.equal((await call('login',{username:'viewer-fixture',password})).status,401);
    assert.equal((await call('me',undefined,viewer.token)).status,401);
    const browser=await fetch('http://127.0.0.1:'+port+'/api/auth/login',{method:'POST',headers:{'content-type':'application/json','x-fx1-client':'studio'},body:JSON.stringify({username,password})});
    assert.equal(browser.status,200);assert.equal((await browser.json()).token,undefined);
    const cookie=browser.headers.get('set-cookie');assert.ok(cookie && /HttpOnly/i.test(cookie) && /Secure/i.test(cookie) && /SameSite=Strict/i.test(cookie));
    const hdr={cookie:cookie.split(';')[0]};
    assert.equal((await fetch('http://127.0.0.1:'+port+'/api/auth/me',{headers:hdr})).status,200);
    assert.equal((await fetch('http://127.0.0.1:'+port+'/api/auth/logout',{method:'POST',headers:hdr})).status,403);
    const competitor=spawnSync(process.execPath,[entry],{cwd,env:{PATH:process.env.PATH,NODE_ENV:'production',FX1_OWNER_ID:'fixture-owner',FX1_SESSION_SECRET:randomBytes(32).toString('hex'),FX1_DATA_DIR:data},timeout:3000});
    assert.equal(competitor.status,1);assert.match(String(competitor.stderr),/Existing operator store/);
    assert.equal((await call('logout',{},token)).status,204);
    assert.equal((await call('me',undefined,token)).status,401);
    for(let i=0;i<6;i++)assert.equal((await call('login',{username:'absent',password})).status,401);
    assert.equal((await call('login',{username:'absent',password})).status,429);
    const saved = JSON.parse(await readFile(path.join(data,'state.json'),'utf8'));
    assert.deepEqual(saved.operators.map(op=>op.passwordHash),[hash,hash]);
    const audit = await readFile(path.join(data,'audit.jsonl'),'utf8');
    assert.ok(audit.startsWith(prior));
    assert.match(audit,/auth:login/);
    assert.ok(!audit.includes(password) && !audit.includes(token));
  } finally { child.kill(); await closed; }
});

test('invalid owner, duplicate accounts, absent secret and damaged audit block startup without writes',async()=>{
 const cwd=await mkdtemp(path.join(os.tmpdir(),'fx1-startup-')),dir=path.join(cwd,'volume');await mkdir(dir,{mode:0o700});
 const a={id:'owner',role:'admin',username:'synthetic',passwordHash:randomBytes(16).toString('hex')+':'+randomBytes(64).toString('hex')};
 const audit=JSON.stringify({id:'fixture',timestamp:new Date().toISOString(),action:'prior'})+'\n';
 for(const [ops,secret,owner,log] of [
   [[a],false,'owner',audit],[[a],true,'other',audit],[[a,a],true,'owner',audit],
   [[a,{...a,id:'other',username:'Synthetic'}],true,'owner',audit],[[{...a,disabled:true}],true,'owner',audit],[[a],true,'owner','damaged']]){
  const state=JSON.stringify({version:1,operators:ops});
  await writeFile(path.join(dir,'state.json'),state,{mode:0o600});await writeFile(path.join(dir,'audit.jsonl'),log,{mode:0o600});
  const r=spawnSync(process.execPath,[entry],{cwd,timeout:4000,env:{PATH:process.env.PATH,NODE_ENV:'production',FX1_DATA_DIR:dir,FX1_OWNER_ID:owner,...(secret?{FX1_SESSION_SECRET:randomBytes(32).toString('hex')}:{})}});
  assert.equal(r.status,1);assert.equal(await readFile(path.join(dir,'state.json'),'utf8'),state);assert.equal(await readFile(path.join(dir,'audit.jsonl'),'utf8'),log);
 }
});
