import React,{useState} from 'react';
import {apiFetch} from '../lib/api';
export function AdvisoryLookup(){
 const [id,input]=useState(''),[busy,setBusy]=useState(false),[err,error]=useState(''),[result,set]=useState<{source:string;found:boolean;retrievedAt:string;description?:string;updated?:string;kevAdded?:string}|null>(null);
 async function lookup(){setBusy(true);set(null);error('');
 try{const r=await apiFetch<NonNullable<typeof result>>('/api/admin/advisories/'+encodeURIComponent(id.trim().toUpperCase()));
 if(typeof r.found!=='boolean')throw Error();set(r)}catch{error('Advisory request failed. Check the identifier and provider availability, then retry.')}finally{setBusy(false)}}
 return <section><h2>Vulnerability intelligence</h2><label>NVD CVE identifier <input maxLength={28} value={id} onChange={e=>input(e.target.value)}/></label>
 <button disabled={busy||!/^CVE-\d{4}-\d{4,19}$/i.test(id.trim())} onClick={lookup}>{busy?'Looking up…':'Look up advisory'}</button>
 {err&&<p role="alert">{err}</p>}{result&&<><p>{result.found?result.description:'No matching NVD advisory.'}</p>{result.found&&<p>Last modified: {result.updated}. CISA KEV addition reported by NVD: {result.kevAdded??'None reported'}.</p>}<a href={result.source}>NVD source</a> · Retrieved {result.retrievedAt}</>}</section>
}
