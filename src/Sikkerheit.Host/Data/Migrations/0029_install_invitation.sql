-- Install invitations (2026-12-02): a technician invites the employees of an Atera customer to install the Atera agent
-- from a personal link. The customer is an Atera customer, not a Sikkerheit organization, so the tables are platform
-- tables without organization_id and without RLS, like agent_pending_registration. Only a SHA-256 of the link token
-- is stored; the token itself is shown once to the technician.
create table install_invitation (
  id uuid primary key,
  campaign_key text not null check (campaign_key ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  display_name text not null check (char_length(display_name) between 1 and 200),
  email text not null check (char_length(email) between 3 and 320),
  phone text null check (phone is null or char_length(phone) between 1 and 40),
  token_hash text not null unique check (token_hash ~ '^[a-f0-9]{64}$'),
  created_at timestamptz not null,
  created_by uuid not null,
  link_issued_at timestamptz not null,
  expires_at timestamptz not null,
  revoked_at timestamptz null,
  opened_at timestamptz null,
  downloaded_at timestamptz null,
  download_count integer not null default 0 check (download_count >= 0),
  help_requested_at timestamptz null,
  help_reason text null check (help_reason in ('admin_password', 'other')),
  installed_at timestamptz null,
  atera_agent_id bigint null unique check (atera_agent_id > 0),
  machine_name text null check (machine_name is null or char_length(machine_name) between 1 and 200),
  match_method text null check (match_method in ('automatic', 'manual')),
  check ((installed_at is null) = (atera_agent_id is null) and (installed_at is null) = (match_method is null))
);
create index install_invitation_campaign on install_invitation (campaign_key, created_at);

-- Atera agents of a campaign's customer that registered after the campaign's first invitation: the candidates to bind.
create table install_campaign_agent (
  campaign_key text not null check (campaign_key ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  atera_agent_id bigint not null check (atera_agent_id > 0),
  machine_name text not null check (char_length(machine_name) between 1 and 200),
  registered_at timestamptz not null,
  first_seen_at timestamptz not null,
  primary key (campaign_key, atera_agent_id)
);

grant select, insert, update, delete on install_invitation to {{app_role}};
grant select, insert, update, delete on install_campaign_agent to {{app_role}};
