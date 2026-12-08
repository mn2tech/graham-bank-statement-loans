-- Graham's lead + partner pipeline. Applied once in Supabase (SQL editor or migration).
-- Everything lives in its own schema "graham". The site's server functions connect as the
-- role graham_app, which can only touch this schema. Nothing here is exposed to the browser.
create schema if not exists graham;

create table if not exists graham.leads (
  id bigserial primary key,
  created_at timestamptz not null default now(),
  source text,
  name text not null,
  phone text not null,
  email text not null,
  years text,
  biz text,
  what text,
  best_time text,
  note text,
  consent_at timestamptz not null,
  consent_text text,
  ip text,
  user_agent text,
  stage text not null default 'New' check (stage in ('New','Contacted','Statements received','Pre-approved','Closed','Lost')),
  notes text,
  follow_up date,
  updated_at timestamptz not null default now()
);

create table if not exists graham.partners (
  id bigserial primary key,
  created_at timestamptz not null default now(),
  name text not null,
  category text,
  address text,
  city text,
  state text,
  zip text,
  phone text,
  website text,
  area text,
  source text,
  stage text not null default 'To contact' check (stage in ('To contact','Contacted','Meeting set','Referring','Not interested')),
  notes text,
  follow_up date,
  updated_at timestamptz not null default now()
);

create table if not exists graham.login_attempts (
  id bigserial primary key,
  at timestamptz not null default now(),
  ip text,
  ok boolean not null
);

create index if not exists leads_created_idx on graham.leads (created_at desc);
create index if not exists login_attempts_ip_at_idx on graham.login_attempts (ip, at desc);

-- Lock the tables down for Supabase's public API roles (belt and braces: the schema isn't exposed anyway).
alter table graham.leads enable row level security;
alter table graham.partners enable row level security;
alter table graham.login_attempts enable row level security;
revoke all on schema graham from public, anon, authenticated;
revoke all on all tables in schema graham from public, anon, authenticated;
revoke all on all sequences in schema graham from public, anon, authenticated;

-- Server role. Create it separately with a strong password (never commit it):
--   create role graham_app login password '<strong password>' noinherit;
-- then run the grants below.
grant usage on schema graham to graham_app;
grant select, insert, update on graham.leads, graham.partners to graham_app;
grant select, insert on graham.login_attempts to graham_app;
grant usage, select on all sequences in schema graham to graham_app;
drop policy if exists app_all on graham.leads;
drop policy if exists app_all on graham.partners;
drop policy if exists app_all on graham.login_attempts;
create policy app_all on graham.leads for all to graham_app using (true) with check (true);
create policy app_all on graham.partners for all to graham_app using (true) with check (true);
create policy app_all on graham.login_attempts for all to graham_app using (true) with check (true);
