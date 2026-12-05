import {randomUUID} from 'node:crypto';
import {appendAuditLog,loadState,updateState} from './store.ts';
import type {OperatorUser} from '../src/types/fx1.ts';
export interface Lesson {
  id:string; text:string; source:'administrator instruction'; submittedBy:string; submittedAt:string;
  reviews:{state:'approved'|'rejected'|'revoked';actor:string;at:string}[];
}
export interface Brief {
  id:string;start:string;end:string; evidenceIds:string[]; reportIds:string[]; lessonIds:string[];
  acknowledgedBy?:string;acknowledgedAt?:string;
}
export function propose(actor:OperatorUser,input:unknown){
  if(actor.role!=='admin'||typeof input!=='string')return false;
  const text=input.trim();
  if(!text || text.length>3000 || /private key|password|passphrase|bearer\s|api[ _-]?key|secret|sk-[\w-]{12,}|[A-Za-z0-9+/=_-]{40,}/i.test(text))return false;
  if(loadState().lessons?.some(l=>l.text===text))return false;
  const id=randomUUID();
  appendAuditLog({actor:actor.id,role:actor.role,action:'lesson:submit',target:id,outcome:'allowed',detail:'Explicit lesson submission.'});
  updateState(s=>{(s.lessons??=[]).push({id,text,source:'administrator instruction',submittedBy:actor.id,submittedAt:new Date().toISOString(),reviews:[]})});
  return true;
}
export function review(actor:OperatorUser,id:string,state:unknown){
  if(actor.role!=='admin'||(state!=='approved'&&state!=='rejected'&&state!=='revoked'))return false;
  const l=loadState().lessons?.find(l=>l.id===id);if(!l)return false;
  const prior=l.reviews.at(-1)?.state;
  if(prior?(prior!=='approved'||state!=='revoked'):state==='revoked')return false;
  appendAuditLog({actor:actor.id,role:actor.role,action:'lesson:'+state,target:id,outcome:'allowed',detail:'Explicit administrator review.'});
  updateState(s=>{s.lessons!.find(l=>l.id===id)!.reviews.push({state,actor:actor.id,at:new Date().toISOString()})});
  return true;
}
const period=72*3600000;
// The persisted cursor is advanced in the same atomic state write as the report.
export function collectBrief(now=Date.now()){
  const end=loadState().nextBriefAt;
  if(end===undefined){updateState(s=>{s.nextBriefAt=now+period});return}
  if(end>now)return;
  const start=end-period;
  const inside=(v:string)=>Date.parse(v)>=start && Date.parse(v)<end;
  updateState(s=>{
    (s.briefs??=[]).push({id:randomUUID(),start:new Date(start).toISOString(),end:new Date(end).toISOString(),
      evidenceIds:s.evidence.filter(e=>e.validationStatus==='verified' && inside(e.createdAt)).map(e=>e.id),
      reportIds:s.reports.filter(r=>inside(r.createdAt)).map(r=>r.id),
      lessonIds:(s.lessons??[]).filter(l=>l.reviews.at(-1)?.state==='approved' && inside(l.reviews.at(-1)!.at)).map(l=>l.id)});
    s.nextBriefAt=end+period;
  });
}
