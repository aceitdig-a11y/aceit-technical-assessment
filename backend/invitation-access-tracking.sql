-- Private invitation activity; one first and last access time for the current link.
alter table public.assessment_invitations add column if not exists first_accessed_at timestamptz, add column if not exists last_accessed_at timestamptz, add column if not exists last_issued_at timestamptz;
update public.assessment_invitations set last_issued_at=created_at where last_issued_at is null;
alter table public.assessment_invitations alter column last_issued_at set default now(), alter column last_issued_at set not null;
CREATE OR REPLACE FUNCTION public.assessment_candidate_action(p_hash text, p_action text, p_answers jsonb DEFAULT NULL::jsonb, p_repo text DEFAULT NULL::text, p_revision integer DEFAULT NULL::integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare i public.assessment_invitations%rowtype; a public.assessments%rowtype; s public.assessment_sessions%rowtype; c_name text; questions jsonb; t timestamptz; sub uuid; k text;
begin
 if p_action not in ('inspect','start','save','submit') or p_hash !~ '^[a-f0-9]{64}$' then return jsonb_build_object('error','invalid_request'); end if;
 select * into i from public.assessment_invitations where token_sha256=p_hash for update;
 if not found or i.revoked_at is not null then return jsonb_build_object('error','invalid_invitation'); end if;
 select * into a from public.assessments where id=i.assessment_id;
 select full_name into c_name from public.assessment_candidates where id=i.candidate_id;
 select * into s from public.assessment_sessions where invitation_id=i.id for update;
 t:=clock_timestamp();
 -- Record valid invitation visits without creating a session or starting the timer.
 if p_action in ('inspect','start') and a.is_active and i.expires_at>t then
   update public.assessment_invitations set first_accessed_at=coalesce(first_accessed_at,t),last_accessed_at=t where id=i.id;
 end if;
 if s.id is null then
   if not a.is_active or i.expires_at<=t then return jsonb_build_object('error','invitation_unavailable'); end if;
   if p_action='inspect' then return jsonb_build_object('status','ready','candidate',c_name,'title',a.title,'duration',a.duration_minutes,'expires_at',i.expires_at,'server_now',t); end if;
   if p_action<>'start' then return jsonb_build_object('error','not_started'); end if;
   insert into public.assessment_sessions(invitation_id,started_at,deadline_at) values(i.id,t,t+make_interval(mins=>a.duration_minutes)) returning * into s;
   update public.assessment_invitations set used_at=t where id=i.id;
 end if;
 if s.status='in_progress' and clock_timestamp()>=s.deadline_at then
   sub:=public.assessment_finalize(s.id,'timed_out');
   select * into s from public.assessment_sessions where id=s.id;
 end if;
 if s.status='in_progress' and p_action in ('save','submit') then
   if p_revision is distinct from s.revision then return jsonb_build_object('error','revision_conflict','revision',s.revision); end if;
   if p_answers is null or jsonb_typeof(p_answers)<>'object' or octet_length(p_answers::text)>100000 or length(coalesce(p_repo,''))>2000 then return jsonb_build_object('error','invalid_answers'); end if;
   for k in select jsonb_object_keys(p_answers) loop
     if k not in ('design','code','integration','documentation') or jsonb_typeof(p_answers->k)<>'string' then return jsonb_build_object('error','invalid_answers'); end if;
   end loop;
   if p_repo is not null and p_repo<>'' and p_repo !~ '^https://' then return jsonb_build_object('error','invalid_repository'); end if;
   if clock_timestamp()>=s.deadline_at then
     sub:=public.assessment_finalize(s.id,'timed_out');
   else
     update public.assessment_sessions set draft_answers=p_answers,draft_repository=nullif(p_repo,''),revision=revision+1 where id=s.id returning * into s;
     if p_action='submit' then sub:=public.assessment_finalize(s.id,'submitted'); end if;
   end if;
   select * into s from public.assessment_sessions where id=s.id;
 end if;
 if s.status<>'in_progress' then
   select id into sub from public.assessment_submissions where session_id=s.id;
   return jsonb_build_object('status',s.status,'receipt',sub,'finalized_at',s.finalized_at,'server_now',clock_timestamp());
 end if;
 select coalesce(jsonb_agg(jsonb_build_object('ordinal',ordinal,'heading',heading,'instructions',instructions,'suggested_minutes',suggested_minutes) order by ordinal),'[]'::jsonb) into questions from public.assessment_questions where assessment_id=a.id;
 return jsonb_build_object('status',s.status,'candidate',c_name,'title',a.title,'started_at',s.started_at,'deadline_at',s.deadline_at,'server_now',clock_timestamp(),'questions',questions,'answers',s.draft_answers,'repository',s.draft_repository,'revision',s.revision);
end $function$;
CREATE OR REPLACE FUNCTION public.assessment_issue_invitation(p_admin uuid, p_candidate uuid, p_assessment uuid, p_hash text, p_expiry timestamp with time zone)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare result_id uuid;
begin
 if not exists(select 1 from public.assessment_admins where user_id=p_admin) then raise exception 'forbidden'; end if;
 if p_expiry<=clock_timestamp() or p_expiry>clock_timestamp()+interval '30 days' then raise exception 'invalid expiry'; end if;
 if not exists(select 1 from public.assessments where id=p_assessment and is_active) then raise exception 'assessment inactive'; end if;
 insert into public.assessment_invitations(assessment_id,candidate_id,token_sha256,expires_at)
 values(p_assessment,p_candidate,p_hash,p_expiry)
 on conflict(assessment_id,candidate_id) do update set token_sha256=excluded.token_sha256,expires_at=excluded.expires_at,revoked_at=null,last_issued_at=clock_timestamp(),first_accessed_at=null,last_accessed_at=null
 where assessment_invitations.used_at is null
 returning id into result_id;
 if result_id is null then raise exception 'already started'; end if;
 insert into public.assessment_audit_logs(admin_user_id,action,entity_type,entity_id) values(p_admin,'invitation_issued','invitation',result_id);
 return result_id;
end $function$;
revoke all on function public.assessment_candidate_action(text,text,jsonb,text,integer),public.assessment_issue_invitation(uuid,uuid,uuid,text,timestamptz) from public,anon,authenticated;
grant execute on function public.assessment_candidate_action(text,text,jsonb,text,integer),public.assessment_issue_invitation(uuid,uuid,uuid,text,timestamptz) to service_role;
