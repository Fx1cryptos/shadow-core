import React,{useState,useEffect} from 'react';
import {apiFetch} from '../lib/api';
import type {Lesson,Brief} from '../../server/knowledge';
export function LearningInbox(){
  const [text,input]=useState(''),[q,search]=useState(''),[error,setError]=useState('');
  const [data,set]=useState<{lessons:Lesson[];briefs:Brief[]}|null>(null);
  async function load(){try{const d=await apiFetch<NonNullable<typeof data>>('/api/admin/knowledge');if(!Array.isArray(d.lessons)||!Array.isArray(d.briefs))throw new Error();set(d);setError('')}catch{set(null);setError('Learning history unavailable.')}}
  useEffect(()=>{void load()},[]);
  async function submit(path:string,body:object){try{await apiFetch(path,{method:'POST',body:JSON.stringify(body)});input('');await load()}catch{setError('Request rejected or service unavailable.')}}
  return <section className="space-y-3"><h2>AI training &amp; intelligence reports</h2>
  {error&&<p role="alert">{error}</p>}{data&&<>
  <label>Administrator instruction (exclude credentials and private information)<textarea className="block border w-full" maxLength={3000} value={text} onChange={e=>input(e.target.value)}/></label>
  <label className="block">Import a plain-text lesson for review (3,000 characters maximum) <input className="block w-full min-w-0 max-w-full" type="file" accept=".txt,text/plain" onChange={async e=>{
    const f=e.target.files?.[0];if(!f)return;
    if(f.size>12000||!f.name.toLowerCase().endsWith('.txt')){setError('Choose a short plain-text document.');return}
    try{const raw=await f.text();if(raw.length>3000 || raw.includes('\0'))throw Error();input(raw);setError('')}catch{setError('Unable to import this text document.')}
  }}/></label>
  <button disabled={!text.trim()} onClick={()=>submit('/api/admin/knowledge',{text})}>Submit for review</button>
  <label className="block">Search lessons <input value={q} onChange={e=>search(e.target.value)}/></label>
  {data.lessons.length===0&&<p>No lessons submitted.</p>}
  {data.lessons.filter(l=>l.text.toLowerCase().includes(q.toLowerCase())).map(l=><article key={l.id}><p>{l.text}</p><small>{l.source} · {l.submittedAt} · {l.reviews.at(-1)?.state??'Pending review'}</small>
  {(l.reviews.length?(l.reviews.at(-1)?.state==='approved'?['revoked']:[]):['approved','rejected']).map(state=><button className="ml-3" key={state} onClick={()=>window.confirm('Mark this lesson '+state+'?')&&submit('/api/admin/knowledge/'+l.id+'/review',{state})}>{state}</button>)}</article>)}
  <h3>72-hour summaries</h3>{data.briefs.length===0&&<p>No reporting period completed.</p>}
  {data.briefs.map(b=><article key={b.id}>{b.start} – {b.end}: {b.evidenceIds.length} verified evidence records, {b.lessonIds.length} approved lessons, {b.reportIds.length} reports. Email delivery unconfigured. {b.acknowledgedAt?'Acknowledged':<button onClick={()=>submit('/api/admin/briefs/'+b.id+'/ack',{})}>Acknowledge</button>}</article>)}</>}</section>
}
