export async function fetchAdvisory(id:string,send:typeof fetch=fetch){
 if(!/^CVE-[0-9]{4}-[0-9]{4,19}$/.test(id))return {status:400,error:'Invalid CVE identifier.'};
 const source='https://services.nvd.nist.gov/rest/json/cves/2.0?cveId='+id;
 try{
  const r=await send(source,{headers:process.env.NVD_API_KEY?{apiKey:process.env.NVD_API_KEY}:{},redirect:'error',signal:AbortSignal.timeout(7000)});
  if(!r.ok)return {status:r.status===429?429:503,error:'NVD request unavailable.'};
  const d=await r.json(),records=d.vulnerabilities;
  if(d.format!=='NVD_CVE'||!Array.isArray(records)||records.length!==d.totalResults||records.length>1)throw Error();
  const common={source,retrievedAt:new Date().toISOString()};
  if(!records.length)return {status:200,...common,found:false};
  const c=records[0].cve,description=c.descriptions?.find((x:{lang:string})=>x.lang==='en')?.value;
  if(c.id!==id||typeof description!=='string'||!Number.isFinite(Date.parse(c.lastModified)))throw Error();
  return {status:200,...common,found:true,id,description:description.slice(0,4096),updated:c.lastModified,kevAdded:c.cisaExploitAdd??null};
 }catch{return {status:503,error:'NVD unavailable or returned an invalid advisory.'}}
}
