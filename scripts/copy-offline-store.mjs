// Offline snapshot copies only. Never run against an attached production volume.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
export function copySnapshot(src,dest,apply=false){
 if(!path.isAbsolute(src)||!path.isAbsolute(dest)||fs.realpathSync(src)!==src||fs.existsSync(dest)||
    fs.realpathSync(path.dirname(dest))!==path.dirname(dest)||dest.startsWith(src+'/'))throw Error('Expected isolated source and unused destination.');
 const dir=fs.openSync(src,'r');try{
 if(spawnSync('flock',['-n','3'],{stdio:['ignore','ignore','ignore',dir]}).status!==0)throw Error('Source is busy.');
 const names=['state.json','audit.jsonl'];
 const contents=names.map(n=>{
   const file=path.join(src,n),s=fs.lstatSync(file);
   if(!s.isFile()||s.nlink!==1)throw Error('Expected regular files.');
   return fs.readFileSync(file);
 });
 const state=JSON.parse(contents[0]),audit=contents[1].toString();
 if(state.version!==1||!Array.isArray(state.operators)||!state.operators.some(o=>o.role==='admin'&&!o.disabled)||
    !audit.endsWith('\n')||!audit.trimEnd().split('\n').every(l=>{const e=JSON.parse(l);return e.id && e.action && Number.isFinite(Date.parse(e.timestamp))}))throw Error('Incompatible snapshot.');
 if(apply){
   fs.mkdirSync(dest,{mode:0o700});
   for(let i=0;i<names.length;i++){
     const file=path.join(dest,names[i]);fs.writeFileSync(file,contents[i],{flag:'wx',mode:0o600,flush:true});
     const digest=b=>createHash('sha256').update(b).digest('hex');
     if(digest(contents[i])!==digest(fs.readFileSync(file)))throw Error('Copy verification failed.');
   }
 }
 }finally{fs.closeSync(dir)}
}
import {pathToFileURL} from 'node:url';
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href){
 try{const [mode,src,dest]=process.argv.slice(2);if(!['--dry-run','--copy'].includes(mode))throw Error();
 copySnapshot(src,dest,mode==='--copy');console.log(mode==='--copy'?'Copy verified.':'Dry run passed; destination untouched.')}
 catch{console.error('Verification failed; preserve source and inspect isolated destination before proceeding.');process.exitCode=1}
}
