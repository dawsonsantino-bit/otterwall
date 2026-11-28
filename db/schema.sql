-- Otterwall schema for Supabase / Postgres.
-- Apply with the Supabase SQL editor or `psql -f db/schema.sql`.
-- Access is server-side only (service role key). RLS is enabled with no
-- policies, so anon/authenticated clients cannot read evidence data.

create table if not exists ow_events (
  seq        bigint primary key,
  ts         timestamptz not null,
  type       text not null,          -- request | honeypot_interaction | honeypot_inputs | case_opened | review_decision
  client_key text,
  prev_hash  text not null,          -- hash chain: sha256(prev_hash || canonical_json(event))
  hash       text not null unique,
  data       jsonb not null
);
create index if not exists ow_events_client_idx on ow_events (client_key, seq);
create index if not exists ow_events_type_ts_idx on ow_events (type, ts desc);

create table if not exists ow_cases (
  id         text primary key,
  client_key text not null,
  status     text not null,          -- pending | resolved
  created_at timestamptz not null,
  updated_at timestamptz not null,
  data       jsonb not null          -- full case incl. evidence report + proposal decisions
);
create index if not exists ow_cases_status_idx on ow_cases (status, created_at desc);

-- Permanent bans exist ONLY as the result of a human approval.
create table if not exists ow_bans (
  client_key  text primary key,
  approved_by text not null,
  case_id     text references ow_cases (id),
  note        text,
  banned_at   timestamptz not null default now()
);

-- Make the evidence log append-only at the database level.
create or replace function ow_events_append_only() returns trigger as $$
begin
  raise exception 'ow_events is append-only';
end;
$$ language plpgsql;

drop trigger if exists ow_events_no_update on ow_events;
create trigger ow_events_no_update before update or delete on ow_events
  for each row execute function ow_events_append_only();

alter table ow_events enable row level security;
alter table ow_cases  enable row level security;
alter table ow_bans   enable row level security;
