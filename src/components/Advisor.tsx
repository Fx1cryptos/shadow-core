import React,{useState} from 'react';
import {apiFetch} from '../lib/api';
export function Advisor({configured}:{configured:boolean}){
 const [messages,set]=useState<{role:'user'|'assistant';content:string}[]>([]),[prompt,type]=useState(''),[busy,wait]=useState(false),[err,error]=useState('');
 async function send(){
  if(busy||!prompt.trim())return;
  const context=[...messages.slice(-6),{role:'user' as const,content:prompt.trim()}];
  wait(true);error('');
  try{const r=await apiFetch<{answer:string}>('/api/admin/advisor',{method:'POST',body:JSON.stringify({messages:context})});
    if(typeof r.answer!=='string')throw new Error();set([...context,{role:'assistant',content:r.answer}]);type('');
  }catch{error('Could not obtain model guidance. Check provider availability and conversation length before retrying.')}finally{wait(false)}
 }
 return <section className="space-y-2"><h2>Administrator advisory chat</h2>{configured?<><p>Messages go to the configured OpenAI model. Keep sensitive information out. Refresh clears this conversation.</p>
 {messages.map((m,i)=><p key={i}><strong>{m.role==='assistant'?'Unverified model guidance':'You'}: </strong>{m.content}</p>)}
 <label>Question<textarea className="block border w-full" maxLength={4000} value={prompt} onChange={e=>type(e.target.value)}/></label>
 <button disabled={busy||!prompt.trim()} onClick={send}>{busy?'Waiting for model…':'Send question'}</button> <button disabled={busy} onClick={()=>{set([]);type('');error('')}}>Clear conversation</button>
 {err&&<p role="alert">{err}</p>}</>:<p>Unavailable. Requires the verified owner session, a server-side OpenAI credential and an explicit model.</p>}</section>
}
