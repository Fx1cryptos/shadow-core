import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
process.env.NODE_ENV='test';
process.env.FX1_DATA_DIR=mkdtempSync(join(tmpdir(),'fx1-learning-'));
test('lesson review, revocation, duplicate prevention and durable report cursor',async()=>{
 const {propose,review,collectBrief}=await import('../server/knowledge.ts');
 const {loadState}=await import('../server/store.ts');
 const a={id:'fixture',role:'admin'},now=Date.now()-1000;
 assert.equal(propose({...a,role:'viewer'},'lesson'),false);
 assert.equal(propose(a,'password: do not retain'),false);
 assert.equal(propose(a,'Review approved advisories weekly.'),true);
 assert.equal(propose(a,'Review approved advisories weekly.'),false);
 const lesson=loadState().lessons[0];assert.equal(lesson.reviews.length,0);assert.equal(review(a,lesson.id,'approved'),true);
 const end=now+72*3600000;
 collectBrief(now);collectBrief(end);collectBrief(end);
 assert.equal(loadState().briefs.length,1);assert.deepEqual(loadState().briefs[0].lessonIds,[lesson.id]);
 assert.equal(review(a,lesson.id,'revoked'),true);assert.equal(review(a,lesson.id,'approved'),false);
});
test('advisor bounds context and never includes tool calls or unrelated fields',async()=>{
 const {askAdvisor}=await import('../server/advisor.ts');
 delete process.env.OPENAI_API_KEY;assert.equal((await askAdvisor([])).status,503);
 process.env.OPENAI_API_KEY='synthetic';process.env.FX1_OPENAI_MODEL='fixture';
 assert.equal((await askAdvisor([{role:'system',content:'hello'}])).status,400);
 const input=[{role:'user',content:'Explain backups.',privateField:'fixture'}];
 const result=await askAdvisor(input,async(_,init)=>{const body=JSON.parse(init.body);assert.equal(body.store,false);assert.equal(body.tools,undefined);assert.equal(body.messages[1].privateField,undefined);return Response.json({choices:[{message:{content:'fixture response'}}]})});
 assert.equal(result.status,200);assert.equal((await askAdvisor(input,async()=>new Response(null,{status:429}))).status,429);
});
test('isolated snapshot copy is byte-exact, dry-run is read-only and overwrite is refused',async()=>{
 const fs=await import('node:fs'),{copySnapshot}=await import('../scripts/copy-offline-store.mjs');
 const dir=mkdtempSync(join(tmpdir(),'fx1-copy-')),src=join(dir,'offline'),dest=join(dir,'restored');
 fs.mkdirSync(src);fs.writeFileSync(join(src,'state.json'),JSON.stringify({version:1,operators:[{role:'admin',id:'fixture'}]}));
 fs.writeFileSync(join(src,'audit.jsonl'),JSON.stringify({id:'fixture',action:'initial',timestamp:new Date().toISOString()})+'\n');
 copySnapshot(src,dest);assert.equal(fs.existsSync(dest),false);copySnapshot(src,dest,true);
 for(const n of ['state.json','audit.jsonl'])assert.ok(fs.readFileSync(join(src,n)).equals(fs.readFileSync(join(dest,n))));
 assert.throws(()=>copySnapshot(src,dest,true));
});
test('NVD differentiates missing record, rate limit, malformed response and KEV metadata',async()=>{
 const {fetchAdvisory}=await import('../server/advisories.ts'),id='CVE-2025-12345';
 const mock=v=>async()=>Response.json(v);
 assert.equal((await fetchAdvisory(id,mock({format:'NVD_CVE',totalResults:0,vulnerabilities:[]}))).found,false);
 assert.equal((await fetchAdvisory(id,mock({}))).status,503);
 assert.equal((await fetchAdvisory(id,async()=>new Response(null,{status:429}))).status,429);
 assert.equal((await fetchAdvisory(id,mock({format:'NVD_CVE',totalResults:1,vulnerabilities:[{cve:{id,lastModified:'2026-01-01',descriptions:[{lang:'en',value:'Synthetic'}],cisaExploitAdd:'2026-01-01'}}]}))).kevAdded,'2026-01-01');
});
test('session validity enforces both idle and absolute expiry without changing stored passwords',async()=>{
 const {loadState,updateState}=await import('../server/store.ts'),s=await import('../server/security.ts');
 const user={id:'fixture-time',role:'viewer',username:'clock',createdAt:new Date().toISOString()},hash=s.hashPassword('synthetic-clock-fixture');
 updateState(d=>d.operators.push({...user,passwordHash:hash}));const now=Date.now;
 try{
  let t=now();Date.now=()=>t;
  let {token}=s.signSessionToken(user);assert.equal(s.verifySessionToken(token)?.id,user.id);
  t+=1800000;assert.equal(s.verifySessionToken(token),null);
  token=s.signSessionToken(user).token;
  for(let i=0;i<24;i++){t+=29*60000;assert.equal(s.verifySessionToken(token)?.id,user.id)}
  t+=25*60000;assert.equal(s.verifySessionToken(token),null);assert.equal(loadState().operators.find(o=>o.id===user.id).passwordHash,hash);
 }finally{Date.now=now}
});
test('fresh process reads committed lessons and cursor, ignoring an incomplete temporary write',async()=>{
 const fs=await import('node:fs'),{spawnSync}=await import('node:child_process');
 const {loadState}=await import('../server/store.ts');
 const before=loadState(),dir=process.env.FX1_DATA_DIR;
 fs.writeFileSync(join(dir,'state.json.interrupted.tmp'),'{');
 const script="import {loadState} from "+JSON.stringify(new URL('../server/store.ts',import.meta.url).href)+";const s=loadState();console.log(JSON.stringify([s.lessons?.length??0,s.nextBriefAt??null]))";
 const r=spawnSync(process.execPath,['--input-type=module','-e',script],{env:{PATH:process.env.PATH,NODE_ENV:'test',FX1_DATA_DIR:dir},encoding:'utf8'});
 assert.equal(r.status,0);assert.deepEqual(JSON.parse(r.stdout),[before.lessons?.length??0,before.nextBriefAt??null]);
});
