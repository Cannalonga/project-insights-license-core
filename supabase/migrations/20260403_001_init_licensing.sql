create extension if not exists pgcrypto;

create table if not exists public.licenses (
  id uuid primary key default gen_random_uuid(),
  license_key text not null unique,
  status text not null default 'issued' check (status in ('issued', 'active', 'revoked', 'expired', 'blocked')),
  plan text not null,
  customer_name text null,
  customer_email text null,
  issued_at timestamptz not null default timezone('utc', now()),
  expires_at timestamptz null,
  max_activations integer not null default 1 check (max_activations = 1),
  current_activation_id uuid null,
  last_validated_at timestamptz null,
  last_heartbeat_at timestamptz null,
  revoked_at timestamptz null,
  revocation_reason text null,
  reissue_count integer not null default 0 check (reissue_count >= 0),
  metadata jsonb null default '{}'::jsonb,
  created_at timestamptz not null default timezone('utc', now()),
  updated_at timestamptz not null default timezone('utc', now())
);

create table if not exists public.activations (
  id uuid primary key default gen_random_uuid(),
  license_id uuid not null references public.licenses(id) on delete cascade,
  machine_fingerprint text not null,
  machine_label text null,
  app_version text null,
  os_name text null,
  os_version text null,
  activation_token_hash text not null unique,
  trusted_until timestamptz null,
  next_validation_required_at timestamptz null,
  first_activated_at timestamptz not null default timezone('utc', now()),
  last_validated_at timestamptz null,
  last_heartbeat_at timestamptz null,
  status text not null default 'active' check (status in ('active', 'revoked', 'replaced', 'blocked')),
  ip_hash text null,
  notes text null,
  created_at timestamptz not null default timezone('utc', now()),
  updated_at timestamptz not null default timezone('utc', now()),
  constraint activations_license_machine_unique unique (license_id, machine_fingerprint)
);

alter table public.licenses
  add constraint licenses_current_activation_fk
  foreign key (current_activation_id)
  references public.activations(id)
  on delete set null;

create table if not exists public.license_events (
  id uuid primary key default gen_random_uuid(),
  license_id uuid null references public.licenses(id) on delete set null,
  activation_id uuid null references public.activations(id) on delete set null,
  event_type text not null,
  severity text not null check (severity in ('info', 'warning', 'critical')),
  occurred_at timestamptz not null default timezone('utc', now()),
  source text not null check (source in ('admin', 'desktop_app', 'system')),
  details jsonb not null default '{}'::jsonb
);

create unique index if not exists activations_one_active_per_license_idx
  on public.activations (license_id)
  where status = 'active';

create index if not exists activations_machine_fingerprint_idx
  on public.activations (machine_fingerprint);

create index if not exists license_events_license_time_idx
  on public.license_events (license_id, occurred_at desc);

create index if not exists license_events_event_type_time_idx
  on public.license_events (event_type, occurred_at desc);

create index if not exists license_events_source_time_idx
  on public.license_events (source, occurred_at desc);

create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = timezone('utc', now());
  return new;
end;
$$;

drop trigger if exists licenses_set_updated_at on public.licenses;
create trigger licenses_set_updated_at
before update on public.licenses
for each row
execute function public.set_updated_at();

drop trigger if exists activations_set_updated_at on public.activations;
create trigger activations_set_updated_at
before update on public.activations
for each row
execute function public.set_updated_at();

alter table public.licenses enable row level security;
alter table public.activations enable row level security;
alter table public.license_events enable row level security;

revoke all on public.licenses from public, anon, authenticated;
revoke all on public.activations from public, anon, authenticated;
revoke all on public.license_events from public, anon, authenticated;

grant all on public.licenses to service_role;
grant all on public.activations to service_role;
grant all on public.license_events to service_role;
