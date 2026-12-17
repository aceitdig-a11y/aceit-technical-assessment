
alter table public.assessment_sessions add column if not exists draft_answers jsonb not null default '{}'::jsonb, add column if not exists draft_repository text, add column if not exists revision integer not null default 0;
alter table public.assessment_grading_results add column if not exists claimed_at timestamptz, add column if not exists attempts integer not null default 0, add column if not exists reviewer_notes text;
create index if not exists assessment_sessions_deadline_idx on public.assessment_sessions(deadline_at) where status='in_progress';

create or replace function public.assessment_finalize(p_session uuid, p_status text) returns uuid
language plpgsql security invoker set search_path='' as $$
declare s public.assessment_sessions%rowtype; result_id uuid;
begin
 select * into s from public.assessment_sessions where id=p_session for update;
 if not found then raise exception 'unknown session'; end if;
 if s.status='in_progress' then
   if p_status not in ('submitted','timed_out') then raise exception 'invalid status'; end if;
   if clock_timestamp()>=s.deadline_at then p_status:='timed_out'; end if;
   update public.assessment_sessions set status=p_status,finalized_at=least(clock_timestamp(),s.deadline_at) where id=s.id;
 end if;
 insert into public.assessment_submissions(session_id,answers,repository_url,submitted_at)
 values(s.id,s.draft_answers,s.draft_repository,least(clock_timestamp(),s.deadline_at))
 on conflict(session_id) do nothing;
 select id into result_id from public.assessment_submissions where session_id=s.id;
 insert into public.assessment_grading_results(submission_id) values(result_id) on conflict(submission_id) do nothing;
 return result_id;
end $$;

create or replace function public.assessment_candidate_action(p_hash text,p_action text,p_answers jsonb default null,p_repo text default null,p_revision integer default null) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare i public.assessment_invitations%rowtype; a public.assessments%rowtype; s public.assessment_sessions%rowtype; c_name text; questions jsonb; t timestamptz; sub uuid; k text;
begin
 if p_action not in ('inspect','start','save','submit') or p_hash !~ '^[a-f0-9]{64}$' then return jsonb_build_object('error','invalid_request'); end if;
 select * into i from public.assessment_invitations where token_sha256=p_hash for update;
 if not found or i.revoked_at is not null then return jsonb_build_object('error','invalid_invitation'); end if;
 select * into a from public.assessments where id=i.assessment_id;
 select full_name into c_name from public.assessment_candidates where id=i.candidate_id;
 select * into s from public.assessment_sessions where invitation_id=i.id for update;
 t:=clock_timestamp();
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
end $$;

create or replace function public.assessment_issue_invitation(p_admin uuid,p_candidate uuid,p_assessment uuid,p_hash text,p_expiry timestamptz) returns uuid
language plpgsql security invoker set search_path='' as $$
declare result_id uuid;
begin
 if not exists(select 1 from public.assessment_admins where user_id=p_admin) then raise exception 'forbidden'; end if;
 if p_expiry<=clock_timestamp() or p_expiry>clock_timestamp()+interval '30 days' then raise exception 'invalid expiry'; end if;
 if not exists(select 1 from public.assessments where id=p_assessment and is_active) then raise exception 'assessment inactive'; end if;
 insert into public.assessment_invitations(assessment_id,candidate_id,token_sha256,expires_at)
 values(p_assessment,p_candidate,p_hash,p_expiry)
 on conflict(assessment_id,candidate_id) do update set token_sha256=excluded.token_sha256,expires_at=excluded.expires_at,revoked_at=null
 where assessment_invitations.used_at is null
 returning id into result_id;
 if result_id is null then raise exception 'already started'; end if;
 insert into public.assessment_audit_logs(admin_user_id,action,entity_type,entity_id) values(p_admin,'invitation_issued','invitation',result_id);
 return result_id;
end $$;

create or replace function public.assessment_expire_due() returns integer
language plpgsql security invoker set search_path='' as $$
declare item record; n integer:=0;
begin
 for item in select id from public.assessment_sessions where status='in_progress' and deadline_at<=clock_timestamp() for update skip locked loop
   perform public.assessment_finalize(item.id,'timed_out'); n:=n+1;
 end loop;
 return n;
end $$;

create or replace function public.assessment_claim_grade(p_submission uuid default null) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare g public.assessment_grading_results%rowtype; payload jsonb;
begin
 select * into g from public.assessment_grading_results
 where (p_submission is null or submission_id=p_submission)
 and grading_status='pending' and attempts<3 and (claimed_at is null or claimed_at<clock_timestamp()-interval '5 minutes')
 order by created_at for update skip locked limit 1;
 if not found then return null; end if;
 update public.assessment_grading_results set claimed_at=clock_timestamp(),attempts=attempts+1 where id=g.id;
 select jsonb_build_object('id',g.id,'submission_id',g.submission_id,'attempt',g.attempts+1,'answers',sb.answers,
 'rubric',(select jsonb_agg(jsonb_build_object('ordinal',d.ordinal,'label',d.label,'weight',d.weight,'expected',k.expected_evidence,'keywords',k.keywords) order by d.ordinal) from public.assessment_dimensions d join public.assessment_answer_keys k on k.dimension_id=d.id where d.assessment_id=i.assessment_id))
 into payload from public.assessment_submissions sb join public.assessment_sessions s on s.id=sb.session_id join public.assessment_invitations i on i.id=s.invitation_id where sb.id=g.submission_id;
 return payload;
end $$;

revoke all on function public.assessment_finalize(uuid,text), public.assessment_candidate_action(text,text,jsonb,text,integer),public.assessment_issue_invitation(uuid,uuid,uuid,text,timestamptz),public.assessment_expire_due(),public.assessment_claim_grade(uuid) from public,anon,authenticated;
grant execute on function public.assessment_finalize(uuid,text),public.assessment_candidate_action(text,text,jsonb,text,integer),public.assessment_issue_invitation(uuid,uuid,uuid,text,timestamptz),public.assessment_expire_due(),public.assessment_claim_grade(uuid) to service_role;


create extension if not exists pg_cron;
create extension if not exists pg_net with schema extensions;
do $$ begin
 if not exists(select 1 from vault.secrets where name='aceit_assessment_worker_token') then
  perform vault.create_secret(encode(extensions.gen_random_bytes(32),'hex'),'aceit_assessment_worker_token','Internal grading worker authentication');
 end if;
end $$;
create or replace function public.assessment_worker_auth(p_token text) returns boolean language sql security invoker set search_path='' as $$
 select exists(select 1 from vault.decrypted_secrets where name='aceit_assessment_worker_token' and decrypted_secret=p_token)
$$;
revoke all on function public.assessment_worker_auth(text) from public,anon,authenticated;
grant execute on function public.assessment_worker_auth(text) to service_role;
-- Only the privileged worker authentication RPC needs vault access. Vault remains unavailable to browser roles.
grant usage on schema vault to service_role;
grant select on vault.decrypted_secrets to service_role;


create table if not exists public.assessment_worker_credentials (id boolean primary key default true check(id),token_hash text not null);
alter table public.assessment_worker_credentials enable row level security;
revoke all on public.assessment_worker_credentials from anon,authenticated,public;
grant select on public.assessment_worker_credentials to service_role;
insert into public.assessment_worker_credentials(id,token_hash) select true,encode(extensions.digest(decrypted_secret,'sha256'),'hex') from vault.decrypted_secrets where name='aceit_assessment_worker_token' on conflict(id) do update set token_hash=excluded.token_hash;
create or replace function public.assessment_worker_auth(p_token text) returns boolean language sql security invoker set search_path='' as $$
 select exists(select 1 from public.assessment_worker_credentials where id and token_hash=encode(extensions.digest(p_token,'sha256'),'hex'))
$$;
revoke all on function public.assessment_worker_auth(text) from public,anon,authenticated;
grant execute on function public.assessment_worker_auth(text) to service_role;
revoke select on vault.decrypted_secrets from service_role;
revoke usage on schema vault from service_role;


select cron.schedule('aceit-assessment-expiry-and-grade','* * * * *',$job$
select public.assessment_expire_due();
update public.assessment_grading_results set grading_status='error',semantic_feedback=jsonb_build_object('error','worker_attempt_limit'),claimed_at=null where grading_status='pending' and attempts>=3 and claimed_at<clock_timestamp()-interval '5 minutes';
select net.http_post(url:='https://mvpwujjpirpgtbvaznae.supabase.co/functions/v1/assessment-candidate',headers:=jsonb_build_object('Content-Type','application/json'),body:=jsonb_build_object('action','worker','worker_token',(select decrypted_secret from vault.decrypted_secrets where name='aceit_assessment_worker_token')),timeout_milliseconds:=100000)
where exists(select 1 from public.assessment_grading_results where grading_status='pending' and attempts<3 and (claimed_at is null or claimed_at<clock_timestamp()-interval '5 minutes'));
$job$);
