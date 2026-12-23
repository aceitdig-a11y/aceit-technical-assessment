
const origin="https://assessment.aceitdigital.com",cors={"Access-Control-Allow-Origin":origin,"Access-Control-Allow-Headers":"authorization,apikey,content-type,x-client-info","Access-Control-Allow-Methods":"GET,POST,OPTIONS","Vary":"Origin"};
const url=Deno.env.get("SUPABASE_URL")!,key=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const headers={apikey:key,Authorization:"Bearer "+key,"Content-Type":"application/json"};
const reply=(data:unknown,status=200)=>new Response(JSON.stringify(data),{status,headers:{...cors,"Content-Type":"application/json","Cache-Control":"no-store"}});
async function db(path:string,method="GET",body?:unknown){const r=await fetch(url+"/rest/v1/"+path,{method,headers:{...headers,Prefer:"return=representation"},...(body===undefined?{}:{body:JSON.stringify(body)})});if(!r.ok)throw Error("Database operation failed");return await r.json()}
const uuid=(id:unknown)=>typeof id==="string"&&/^[0-9a-f-]{36}$/i.test(id);
const hex=(bytes:Uint8Array)=>Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("");
Deno.serve(async req=>{
 if(req.method==="OPTIONS")return new Response(null,{status:204,headers:cors});
 if(!["GET","POST"].includes(req.method))return reply({error:"method not allowed"},405);
 const auth=req.headers.get("Authorization");if(!auth?.startsWith("Bearer "))return reply({error:"Unauthorized"},401);
 try{
  const ur=await fetch(url+"/auth/v1/user",{headers:{apikey:key,Authorization:auth}});if(!ur.ok)return reply({error:"Unauthorized"},401);
  const user=await ur.json();if(!uuid(user.id))return reply({error:"Unauthorized"},401);
  if((await db("assessment_admins?select=user_id&user_id=eq."+user.id)).length!==1)return reply({error:"Forbidden"},403);
  if(req.method==="POST"){
   const raw=await req.text();if(raw.length>10000)return reply({error:"Request too large"},413);
   const b=JSON.parse(raw);
   if(b.action==="issue"&&uuid(b.candidate_id)&&uuid(b.assessment_id)){
     const token=hex(crypto.getRandomValues(new Uint8Array(32))),hash=hex(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(token))));
     const expires=new Date(Date.now()+Math.min(30,Math.max(1,Number(b.days)||3))*86400000).toISOString();
     const id=await db("rpc/assessment_issue_invitation","POST",{p_admin:user.id,p_candidate:b.candidate_id,p_assessment:b.assessment_id,p_hash:hash,p_expiry:expires});
     return reply({id,link:origin+"/#invite="+token,expires_at:expires});
   }
   if(b.action==="set_active"&&uuid(b.assessment_id)&&typeof b.active==="boolean"){
     const rows=await db("assessments?id=eq."+b.assessment_id,"PATCH",{is_active:b.active});return reply({updated:rows.length===1});
   }
   if(b.action==="revoke"&&uuid(b.invitation_id)){
     const rows=await db("assessment_invitations?id=eq."+b.invitation_id,"PATCH",{revoked_at:new Date().toISOString()});return reply({updated:rows.length===1});
   }
   if(b.action==="retry"&&uuid(b.grade_id)){
     const rows=await db("assessment_grading_results?id=eq."+b.grade_id+"&grading_status=eq.error&attempts=lt.3","PATCH",{grading_status:"pending",claimed_at:null});return reply({updated:rows.length===1});
   }
   if(b.action==="review"&&uuid(b.grade_id)&&typeof b.score==="number"&&Number.isFinite(b.score)&&b.score>=0&&b.score<=100&&typeof b.notes==="string"&&b.notes.trim().length>0&&b.notes.length<=4000){
     const rows=await db("assessment_grading_results?id=eq."+b.grade_id+"&grading_status=in.(graded,error,reviewed)","PATCH",{grading_status:"reviewed",final_score:b.score,reviewer_notes:b.notes,reviewed_by:user.id,reviewed_at:new Date().toISOString()});
     return reply({updated:rows.length===1});
   }
   return reply({error:"Invalid action"},400);
  }
  const [candidates,assessments,invitations,sessions,submissions,grades,dimensions,answer_keys,email_logs]=await Promise.all([
  db("assessment_candidates?select=id,full_name,email,created_at&order=created_at.desc"),db("assessments?select=id,title,duration_minutes,is_active"),
  db("assessment_invitations?select=id,candidate_id,assessment_id,used_at,revoked_at,expires_at,last_issued_at,first_accessed_at,last_accessed_at"),db("assessment_sessions?select=id,invitation_id,started_at,deadline_at,finalized_at,status"),
  db("assessment_submissions?select=id,session_id,answers,repository_url,submitted_at"),db("assessment_grading_results?select=id,submission_id,proposed_scores,keyword_evidence,semantic_feedback,total_proposed,final_score,grading_status,reviewer_notes,attempts"),
  db("assessment_dimensions?select=id,assessment_id,ordinal,label,weight&order=ordinal"),db("assessment_answer_keys?select=dimension_id,expected_evidence,keywords"),db("assessment_email_logs?select=invitation_id,status,template,created_at&order=created_at.desc")]);
  return reply({candidates,assessments,invitations,sessions,submissions,grades,dimensions,answer_keys,email_logs});
 }catch{return reply({error:"Request failed. Check assessment status and try again."},500)}
});
