// Administrator advice only. No tool registry, shared history or implicit evidence context.
export async function askAdvisor(input:unknown, send:typeof fetch=fetch){
  const key=process.env.OPENAI_API_KEY?.trim(),model=process.env.FX1_OPENAI_MODEL?.trim();
  if(!key || !model)return {status:503,error:'Provider configuration required.'};
  if(!Array.isArray(input)||!input.length||input.length>8||input.at(-1)?.role!=='user'||
     input.some(m=>!m || !['user','assistant'].includes(m.role)||typeof m.content!=='string'||!m.content.trim()||m.content.length>4000)||
     input.reduce((n,m)=>n+m.content.length,0)>12000)return {status:400,error:'Conversation exceeds the allowed size or format.'};
  try {
    const r=await send('https://api.openai.com/v1/chat/completions',{method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),
      headers:{authorization:'Bearer '+key,'content-type':'application/json'},
      body:JSON.stringify({model,max_completion_tokens:700,store:false,messages:[{role:'system',content:'Provide defensive security advice. Separate observations, hypotheses, unknowns and recommendations. You cannot perform actions or inspect system state.'},...input.map(({role,content})=>({role,content}))]})});
    if(!r.ok)return {status:r.status===429?429:503,error:r.status===429?'Provider rate limit reached.':'Provider request rejected.'};
    const answer=(await r.json())?.choices?.[0]?.message?.content;
    if(typeof answer!=='string'||!answer.trim()||answer.length>8000)return {status:502,error:'Invalid provider response.'};
    return {status:200,answer,model};
  }catch{return {status:503,error:'Provider unavailable or timed out.'}}
}
