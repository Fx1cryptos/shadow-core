import {AdvisoryLookup} from './AdvisoryLookup';
import {Advisor} from './Advisor';
import {LearningInbox} from './LearningInbox';
import React,{useCallback,useEffect,useState} from 'react';
import {ObservePanel} from './ObservePanel';
import {apiFetch} from '../lib/api';
interface Snapshot { advisorConfigured:boolean;
  operators:{id:string;username:string;role:string;disabled:boolean}[];
  sessions:{id:string;subject:string;revoked:boolean;idle:boolean}[];
  assessments:number;evidence:number;reports:number;jobs:number;
  audit:{action:string;timestamp:string;outcome:string}[];
}
export function AdminDashboard({signOut}:{signOut:()=>Promise<void>}) {
  const [data,setData]=useState<Snapshot|null>(null),[error,setError]=useState('');
  const reload=useCallback(async()=>{try{
    const result=await apiFetch<Snapshot>('/api/admin/dashboard');
    if(!Array.isArray(result.operators)||!Array.isArray(result.sessions))throw new Error();
    setData(result);setError('');
  }catch{setData(null);setError('Administrator service unavailable or access denied.')}},[]);
  useEffect(()=>{void reload()},[reload]);
  async function revoke(id:string){
    if(!window.confirm('Revoke this session immediately?'))return;
    try{await apiFetch('/api/admin/sessions/'+encodeURIComponent(id)+'/revoke',{method:'POST'});await reload()}
    catch{setError('Session revocation could not be confirmed.')}
  }
  async function toggle(o:Snapshot['operators'][number]){
    if(!window.confirm((o.disabled?'Enable ':'Disable ')+o.username+' and revoke its sessions?'))return;
    try{await apiFetch('/api/admin/operators/'+encodeURIComponent(o.id),{method:'PATCH',body:JSON.stringify({disabled:!o.disabled,role:o.role})});await reload()}catch{setError('Operator update could not be confirmed.')}
  }
  useEffect(()=>{const id=location.pathname.split('/')[2];if(data&&id)document.getElementById(id)?.scrollIntoView()},[data]);
  return <main className="min-h-screen bg-slate-950 text-slate-100 p-6 space-y-6">
    <header><small>FX1 SHADOWCORE</small><h1 className="text-2xl">Administrator dashboard</h1></header>
    <nav className="flex flex-wrap gap-5"><a href="/admin/dashboard">Overview</a><a href="/admin/users">Operators</a><a href="/admin/security">Sessions</a><a href="/admin/audit">Audit</a><a href="/admin/settings">Configuration</a><a href="/admin/observe">Observe This Environment</a><button onClick={reload}>Refresh</button><button onClick={signOut}>Sign out</button><a href="/workspace/admin">Studio workstation</a></nav>
    {location.pathname==='/admin/observe'?<ObservePanel role="admin"/>:<>
    {error && <p role="alert">{error}</p>}{!error&&!data&&<p>Loading administrator records…</p>}
    {data&&<><section><h2>Operations</h2><p>{data.assessments} assessments · {data.evidence} evidence records · {data.reports} reports · {data.jobs} jobs</p></section>
      <section id="users"><h2>Operators ({data.operators.length})</h2>{data.operators.map(o=><p key={o.id}>{o.username} · {o.role} · {o.disabled?'Disabled':'Enabled'} {o.role!=='admin'&&<button onClick={()=>toggle(o)}>{o.disabled?'Enable':'Disable'}</button>}</p>)}</section>
      <section id="security"><h2>Sessions</h2>{data.sessions.map(s=><p key={s.id}>{data.operators.find(o=>o.id===s.subject)?.username??'Emergency administrator'} · {s.revoked?'Revoked':s.idle?'Idle timeout':'Active'} {!s.revoked&&<button onClick={()=>revoke(s.id)}>Revoke</button>}</p>)}</section>
      <section id="settings"><h2>Configuration</h2><p>Biometric enrollment unavailable: no approved liveness provider or protected template store.</p></section><AdvisoryLookup/><Advisor configured={data.advisorConfigured}/><LearningInbox/><section id="audit"><h2>Recent audit history</h2>{data.audit.map((a,i)=><p key={i}>{a.timestamp} · {a.action} · {a.outcome}</p>)}</section></>}</>}
  </main>
}
