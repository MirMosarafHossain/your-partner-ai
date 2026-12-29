-- =====================================================================
-- Your Partner AI — Production V1.0 Supabase PostgreSQL Schema & RLS
-- Hardened per Day-1 Pre-Launch Security & Compliance Audits
-- =====================================================================
-- Rules enforced:
--  1. RLS enabled on EVERY exposed user-data table.
--  2. Explicit TO authenticated + matching USING & WITH CHECK.
--  3. Zero permissive using (true) on private user data.
--  4. Sensitive columns (plan, role, trust) locked from client UPDATE.
--  5. Views use security_invoker = true; helper functions pin search_path = ''.
--  6. Run pgTAP/manual tests as anon, User A, and User B before launch.
-- =====================================================================

create extension if not exists "pgcrypto";

-- ---------------------------------------------------------------------
-- 1. PROFILES (plan & role are server-controlled)
-- ---------------------------------------------------------------------
create table if not exists public.profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  preferred_language text default 'en',
  country_code text default 'IN',
  preferred_region text default 'ap-south-1',
  plan text not null default 'free',
  role text not null default 'user',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.profiles enable row level security;

create policy "profiles_select_own" on public.profiles
  for select to authenticated using ((select auth.uid()) = user_id);
create policy "profiles_insert_own" on public.profiles
  for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "profiles_update_own" on public.profiles
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

-- Prevent users from self-upgrading plan or role
revoke update on public.profiles from authenticated;
grant update (full_name, preferred_language, country_code, preferred_region, updated_at)
  on public.profiles to authenticated;

-- ---------------------------------------------------------------------
-- 2. AGE ASSURANCE (18+ policy gate before AI calls)
-- ---------------------------------------------------------------------
create table if not exists public.age_assurance (
  user_id uuid primary key references auth.users(id) on delete cascade,
  eligibility_status text not null default 'pending',
  declared_age_band text,
  verification_method text,
  policy_version text not null,
  verified_at timestamptz,
  updated_at timestamptz not null default now()
);
alter table public.age_assurance enable row level security;
create policy "age_select_own" on public.age_assurance
  for select to authenticated using ((select auth.uid()) = user_id);

-- ---------------------------------------------------------------------
-- 3. CONSENT RECORDS (DPDP / GDPR append-only purpose tracking)
-- ---------------------------------------------------------------------
create table if not exists public.consent_records (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  purpose text not null,
  notice_version text not null,
  consent_status text not null check (consent_status in ('granted', 'withdrawn')),
  consented_at timestamptz,
  withdrawn_at timestamptz,
  created_at timestamptz not null default now()
);
alter table public.consent_records enable row level security;
create policy "consent_select_own" on public.consent_records
  for select to authenticated using ((select auth.uid()) = user_id);
create index if not exists consent_user_id_idx on public.consent_records(user_id);

-- ---------------------------------------------------------------------
-- 4. CONVERSATIONS & MEMORIES (with ASI06 provenance trust split)
-- ---------------------------------------------------------------------
create table if not exists public.conversations (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  title text not null default 'New chat',
  mode text default 'general',
  tag text,
  pinned boolean not null default false,
  messages jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.conversations enable row level security;
create policy "conv_select_own" on public.conversations
  for select to authenticated using ((select auth.uid()) = user_id);
create policy "conv_insert_own" on public.conversations
  for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "conv_update_own" on public.conversations
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
create policy "conv_delete_own" on public.conversations
  for delete to authenticated using ((select auth.uid()) = user_id);
create index if not exists conv_user_id_idx on public.conversations(user_id);

create table if not exists public.memories (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  content text not null,
  source_type text not null default 'direct_user',
  source_ref text,
  trust text not null default 'pending' check (trust in ('confirmed', 'pending', 'rejected')),
  expires_at timestamptz,
  superseded_by uuid references public.memories(id),
  created_at timestamptz not null default now()
);
alter table public.memories enable row level security;
create policy "mem_select_own" on public.memories
  for select to authenticated using ((select auth.uid()) = user_id);
create policy "mem_insert_own" on public.memories
  for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "mem_delete_own" on public.memories
  for delete to authenticated using ((select auth.uid()) = user_id);
-- Trust column updates happen through server-side verified path only
create index if not exists mem_user_id_idx on public.memories(user_id);

-- ---------------------------------------------------------------------
-- 5. MISSION CONTROL & PERSISTENT TASKS
-- ---------------------------------------------------------------------
create table if not exists public.missions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  title text not null,
  objective text not null,
  status text not null default 'queued',
  progress integer not null default 0,
  budget_calls integer not null default 20,
  created_at timestamptz not null default now()
);
alter table public.missions enable row level security;
create policy "missions_select_own" on public.missions
  for select to authenticated using ((select auth.uid()) = user_id);
create index if not exists missions_user_id_idx on public.missions(user_id);

create table if not exists public.mission_tasks (
  id uuid primary key default gen_random_uuid(),
  mission_id uuid not null references public.missions(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  agent_type text,
  task_input jsonb not null default '{}'::jsonb,
  task_output jsonb,
  status text not null default 'pending',
  retry_count integer not null default 0,
  depends_on uuid[],
  position integer not null default 0
);
alter table public.mission_tasks enable row level security;
create policy "mtasks_select_own" on public.mission_tasks
  for select to authenticated using ((select auth.uid()) = user_id);

-- ---------------------------------------------------------------------
-- 6. TOOL ACTION FIREWALL & AUDIT (read-only to client)
-- ---------------------------------------------------------------------
create table if not exists public.action_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  mission_id uuid references public.missions(id) on delete set null,
  tool text not null,
  args jsonb not null,
  args_hash text not null,
  risk_level text not null check (risk_level in ('low', 'medium', 'high', 'critical')),
  tainted boolean not null default false,
  status text not null default 'pending' check (status in ('pending', 'approved', 'denied', 'executed', 'expired')),
  expires_at timestamptz not null,
  approved_at timestamptz,
  created_at timestamptz not null default now()
);
alter table public.action_requests enable row level security;
create policy "actions_select_own" on public.action_requests
  for select to authenticated using ((select auth.uid()) = user_id);
create index if not exists actions_user_id_idx on public.action_requests(user_id);

-- ---------------------------------------------------------------------
-- 7. AGENT FLIGHT RECORDER (SPANS) & FAIR-SHARE QUOTA USAGE
-- ---------------------------------------------------------------------
create table if not exists public.spans (
  id uuid primary key default gen_random_uuid(),
  trace_id text not null,
  parent_id text,
  user_id uuid not null references auth.users(id) on delete cascade,
  name text not null,
  model text,
  input_tokens integer default 0,
  output_tokens integer default 0,
  ms integer default 0,
  status text not null,
  detail jsonb default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.spans enable row level security;
create policy "spans_select_own" on public.spans
  for select to authenticated using ((select auth.uid()) = user_id);
create index if not exists spans_user_id_idx on public.spans(user_id);

create table if not exists public.usage (
  user_id uuid not null references auth.users(id) on delete cascade,
  day date not null default current_date,
  provider text not null,
  requests integer not null default 0,
  tokens integer not null default 0,
  primary key (user_id, day, provider)
);
alter table public.usage enable row level security;
create policy "usage_select_own" on public.usage
  for select to authenticated using ((select auth.uid()) = user_id);

-- ---------------------------------------------------------------------
-- 8. MCP CONNECTORS & PRIVATE VAULT (PQC-ready versioned envelope)
-- ---------------------------------------------------------------------
create table if not exists public.mcp_servers (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  name text not null,
  url text not null,
  tools_hash text not null,
  enabled_tools text[] not null default '{}',
  status text not null default 'review_required',
  created_at timestamptz not null default now()
);
alter table public.mcp_servers enable row level security;
create policy "mcp_select_own" on public.mcp_servers
  for select to authenticated using ((select auth.uid()) = user_id);

create table if not exists public.private_vault (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  label text not null,
  envelope jsonb not null, -- {"version":1,"encryption_suite":"AES-256-GCM","kdf":"HKDF-SHA-256","key_version":1,"ciphertext":"...","nonce":"...","tag":"..."}
  created_at timestamptz not null default now()
);
alter table public.private_vault enable row level security;
create policy "vault_rw_own" on public.private_vault
  for all to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

-- ---------------------------------------------------------------------
-- 9. SAFE VIEW (security_invoker = true) & HARDENED FUNCTION
-- ---------------------------------------------------------------------
create or replace view public.my_conversations
  with (security_invoker = true) as
  select id, user_id, title, mode, tag, pinned, updated_at
  from public.conversations;

create or replace function public.get_my_confirmed_memories()
returns setof public.memories
language sql
security definer
set search_path = ''
stable
as $$
  select * from public.memories
  where user_id = (select auth.uid())
    and trust = 'confirmed';
$$;
revoke execute on function public.get_my_confirmed_memories() from public, anon;
grant execute on function public.get_my_confirmed_memories() to authenticated;

-- Revoke broad defaults from anon
revoke all on all tables in schema public from anon;
