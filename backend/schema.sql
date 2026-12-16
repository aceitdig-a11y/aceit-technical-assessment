-- Aceit Digital Assessment Portal · Backend schema v1
-- Safe to commit: schema only. NEVER commit candidate answers, answer keys, secrets or invitations.
-- Run using Supabase apply_migration only after choosing/creating the intended project.
create table if not exists public.assessment_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
create table if not exists public.assessment_candidates (
  id uuid primary key default gen_random_uuid(),
  full_name text not null check (char_length(trim(full_name)) between 2 and 200),
  email text not null check (position('@' in email)>1),
  created_at timestamptz not null default now()
);
create unique index if not exists assessment_candidates_email_idx on public.assessment_candidates(lower(email));
create table if not exists public.assessments (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  duration_minutes integer not null default 45 check(duration_minutes between 1 and 240),
  is_active boolean not null default false,
  created_at timestamptz not null default now()
);
create table if not exists public.assessment_questions (
  id uuid primary key default gen_random_uuid(),
  assessment_id uuid not null references public.assessments(id) on delete cascade,
  ordinal integer not null check(ordinal>0),
  heading text not null,
  instructions text not null,
  suggested_minutes integer not null check(suggested_minutes>0),
  unique(assessment_id,ordinal)
);
create table if not exists public.assessment_dimensions (
  id uuid primary key default gen_random_uuid(),
  assessment_id uuid not null references public.assessments(id) on delete cascade,
  ordinal integer not null check(ordinal>0),
  label text not null,
  weight integer not null check(weight between 1 and 100),
  unique(assessment_id,ordinal)
);
-- Never expose this table via client reads. No answer-key values are seeded in public code.
create table if not exists public.assessment_answer_keys (
  dimension_id uuid primary key references public.assessment_dimensions(id) on delete cascade,
  expected_evidence text not null,
  keywords text[] not null default '{}',
  updated_at timestamptz not null default now()
);
create table if not exists public.assessment_invitations (
  id uuid primary key default gen_random_uuid(),
  assessment_id uuid not null references public.assessments(id),
  candidate_id uuid not null references public.assessment_candidates(id),
  token_sha256 text not null unique check(token_sha256 ~ '^[a-f0-9]{64}$'),
  expires_at timestamptz not null,
  used_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now(),
  unique(assessment_id,candidate_id)
);
create table if not exists public.assessment_sessions (
  id uuid primary key default gen_random_uuid(),
  invitation_id uuid not null unique references public.assessment_invitations(id),
  started_at timestamptz not null default now(),
  deadline_at timestamptz not null,
  finalized_at timestamptz,
  status text not null default 'in_progress' check(status in ('in_progress','submitted','timed_out')),
  check(deadline_at>started_at)
);
create table if not exists public.assessment_submissions (
  id uuid primary key default gen_random_uuid(),
  session_id uuid not null unique references public.assessment_sessions(id),
  answers jsonb not null,
  repository_url text,
  submitted_at timestamptz not null default now()
);
create table if not exists public.assessment_grading_results (
  id uuid primary key default gen_random_uuid(),
  submission_id uuid not null unique references public.assessment_submissions(id),
  proposed_scores jsonb not null default '{}'::jsonb,
  keyword_evidence jsonb not null default '{}'::jsonb,
  semantic_feedback jsonb not null default '{}'::jsonb,
  total_proposed numeric(5,2) check(total_proposed between 0 and 100),
  grading_status text not null default 'pending' check(grading_status in ('pending','graded','error','reviewed')),
  reviewed_by uuid references public.assessment_admins(user_id),
  reviewed_at timestamptz,
  final_score numeric(5,2) check(final_score between 0 and 100),
  created_at timestamptz not null default now()
);
create table if not exists public.assessment_email_logs (
  id uuid primary key default gen_random_uuid(),
  invitation_id uuid references public.assessment_invitations(id),
  to_email text not null,
  template text not null,
  provider_message_id text,
  status text not null default 'queued',
  error_message text,
  created_at timestamptz not null default now()
);
create table if not exists public.assessment_audit_logs (
  id bigint generated always as identity primary key,
  admin_user_id uuid references public.assessment_admins(user_id),
  action text not null,
  entity_type text,
  entity_id uuid,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists assessment_invitations_candidate_idx on public.assessment_invitations(candidate_id);
create index if not exists assessment_sessions_status_idx on public.assessment_sessions(status);
create index if not exists assessment_grading_status_idx on public.assessment_grading_results(grading_status);
-- Explicit deny-by-default. Edge Functions must authorize and use a SERVER-ONLY secret key.
do $$ declare t text; begin
  foreach t in array array[
    'assessment_admins','assessment_candidates','assessments','assessment_questions',
    'assessment_dimensions','assessment_answer_keys','assessment_invitations',
    'assessment_sessions','assessment_submissions','assessment_grading_results',
    'assessment_email_logs','assessment_audit_logs'
  ] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on table public.%I from anon, authenticated',t);
  end loop;
end $$;
revoke all on sequence public.assessment_audit_logs_id_seq from anon, authenticated;
-- NO anon/authenticated policies by design; client requests go through authenticated Edge Functions.
