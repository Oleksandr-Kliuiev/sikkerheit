-- Platform-wide monthly attestations and tenant-scoped ESU proof are independent of observations.
create table patch_branch_month (
    id uuid primary key,
    branch_build integer not null check (branch_build > 0),
    security_month text not null check (security_month ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
    monthly_kb text check (monthly_kb is null or monthly_kb ~ '^[0-9]{5,12}$'),
    requires_esu boolean not null,
    source text not null check (length(source) between 1 and 1000),
    verified_by uuid not null,
    verified_at timestamptz not null,
    revoked_by uuid,
    revoked_at timestamptz,
    check ((revoked_at is null) = (revoked_by is null))
);
create unique index patch_branch_month_active on patch_branch_month (branch_build, security_month) where revoked_at is null;
grant select, insert, update on patch_branch_month to {{app_role}};

create table patch_esu_evidence (
    organization_id uuid not null,
    id uuid not null,
    device_id uuid not null,
    valid_from timestamptz not null,
    valid_until timestamptz not null,
    source text not null check (length(source) between 1 and 1000),
    verified_by uuid not null,
    verified_at timestamptz not null,
    revoked_by uuid,
    revoked_at timestamptz,
    primary key (organization_id, id),
    foreign key (organization_id, device_id) references device (organization_id, id) on delete cascade,
    check (valid_from < valid_until),
    check ((revoked_at is null) = (revoked_by is null))
);
create index patch_esu_device on patch_esu_evidence (organization_id, device_id);
alter table patch_esu_evidence enable row level security;
alter table patch_esu_evidence force row level security;
create policy patch_esu_select on patch_esu_evidence for select using (organization_id = app.scope_org() or app.scope_all());
create policy patch_esu_insert on patch_esu_evidence for insert with check (organization_id = app.scope_org());
create policy patch_esu_update on patch_esu_evidence for update using (organization_id = app.scope_org()) with check (organization_id = app.scope_org());
create policy patch_esu_delete on patch_esu_evidence for delete using (organization_id = app.scope_org());
grant select, insert, update, delete on patch_esu_evidence to {{app_role}};
