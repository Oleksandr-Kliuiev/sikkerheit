-- Unassigned agent requests live in the platform scope until a portal Admin chooses an organization.
-- A request never grants a session or access to customer data by itself.
create table agent_pending_registration (
    id uuid primary key,
    request_hash text not null,
    installation_id uuid not null,
    machine_fingerprint_hash text not null,
    display_name text not null,
    public_key_jwk jsonb not null,
    key_thumbprint text not null,
    key_protection text not null check (key_protection in ('tpm', 'software')),
    platform text not null check (platform = 'windows'),
    status text not null check (status in ('pending', 'approved', 'claimed', 'denied')),
    organization_id uuid references organization (id) on delete cascade,
    device_id uuid,
    created_at timestamptz not null,
    expires_at timestamptz not null,
    decided_at timestamptz,
    decided_by uuid,
    claimed_at timestamptz,
    constraint pending_registration_decision check
        ((status = 'pending' and organization_id is null and decided_at is null and decided_by is null)
          or (status = 'denied' and decided_at is not null and decided_by is not null)
          or (status in ('approved', 'claimed') and organization_id is not null and decided_at is not null and decided_by is not null)),
    constraint pending_registration_claim check ((status = 'claimed') = (device_id is not null and claimed_at is not null))
);
create index agent_pending_registration_list on agent_pending_registration (status, created_at desc);
create index agent_pending_registration_installation on agent_pending_registration (installation_id, created_at desc);
grant select, insert, update, delete on agent_pending_registration to {{app_role}};
