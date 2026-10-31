-- Independent domain/service evidence: no tenant_connection is required.
create table external_asset (
    organization_id uuid not null references organization(id) on delete cascade,
    id uuid not null,
    kind text not null check (kind in ('domain','service')),
    host text not null check (length(host) between 1 and 253),
    service text check (service in ('http','https','tls','smtp_starttls','imap_starttls','ssh')),
    port integer check (port between 1 and 65535),
    revision integer not null check (revision > 0),
    status text not null check (status in ('active','retired')),
    created_at timestamptz not null,
    updated_at timestamptz not null,
    created_by uuid not null,
    primary key (organization_id,id),
    check ((kind='domain' and service is null and port is null)
        or (kind='service' and service is not null and port is not null)),
    check (updated_at >= created_at)
);
create unique index external_asset_identity on external_asset
    (organization_id,kind,host,coalesce(service,''),coalesce(port,0)) where status='active';

create table external_profile (
    organization_id uuid not null references organization(id) on delete cascade,
    id uuid not null,
    revision integer not null check (revision > 0),
    adapter text not null check (adapter in ('checkdmarc','testssl','ssh-audit','nuclei')),
    tool_version text not null check (length(tool_version) between 1 and 80),
    tool_sha256 text not null check (tool_sha256 ~ '^[0-9a-f]{64}$'),
    rules_revision text not null check (rules_revision ~ '^sha256:[0-9a-f]{64}$'),
    checks jsonb not null check (jsonb_typeof(checks)='array' and jsonb_array_length(checks) between 1 and 256),
    created_at timestamptz not null,
    created_by uuid not null,
    primary key (organization_id,id,revision)
);

create table external_scope (
    organization_id uuid not null references organization(id) on delete cascade,
    id uuid not null,
    revision integer not null check (revision > 0),
    asset_id uuid not null,
    asset_revision integer not null check (asset_revision > 0),
    profile_id uuid not null,
    profile_revision integer not null,
    authorized_from timestamptz not null,
    expires_at timestamptz not null,
    authority_reference text not null check (authority_reference ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
    created_at timestamptz not null,
    created_by uuid not null,
    revoked_at timestamptz,
    revoked_by uuid,
    quarantined_at timestamptz,
    primary key (organization_id,id,revision),
    foreign key (organization_id,asset_id) references external_asset(organization_id,id),
    foreign key (organization_id,profile_id,profile_revision) references external_profile(organization_id,id,revision),
    check (expires_at > authorized_from and expires_at <= authorized_from + interval '366 days'),
    check ((revoked_at is null) = (revoked_by is null)),
    check (revoked_at is null or revoked_at >= created_at),
    check (quarantined_at is null or quarantined_at >= created_at)
);

create table external_run (
    organization_id uuid not null references organization(id) on delete cascade,
    id uuid not null,
    scope_id uuid not null,
    scope_revision integer not null,
    created_at timestamptz not null,
    requested_by uuid not null,
    state text not null check (state in ('awaiting_report','completed','partial','failed','cancelled')),
    completed_at timestamptz,
    received_at timestamptz,
    source_kind text check (source_kind in ('operator_provided','managed_runner')),
    report_sha256 text check (report_sha256 ~ '^[0-9a-f]{64}$'),
    report jsonb,
    primary key (organization_id,id),
    foreign key (organization_id,scope_id,scope_revision) references external_scope(organization_id,id,revision),
    check ((state='awaiting_report') = (completed_at is null and received_at is null
        and source_kind is null and report_sha256 is null and report is null)),
    check (state='awaiting_report' or (completed_at is not null and received_at is not null
        and source_kind is not null and report_sha256 is not null and report is not null)),
    check (completed_at is null or (completed_at >= created_at and completed_at <= received_at))
);
create index external_run_latest on external_run(organization_id,created_at desc,id);
create index external_scope_asset on external_scope(organization_id,asset_id,expires_at);

-- Canonical identity is immutable; retirement is the sole asset transition and invalidates every old scope.
create function app.guard_external_asset() returns trigger language plpgsql as $$
begin
    if (to_jsonb(new) - 'status' - 'revision' - 'updated_at') is distinct from
       (to_jsonb(old) - 'status' - 'revision' - 'updated_at')
        or old.status <> 'active' or new.status <> 'retired' or new.revision <> old.revision + 1
        or new.updated_at < old.updated_at then
        raise exception 'external asset identity is immutable' using errcode='23514';
    end if;
    return new;
end $$;
create trigger external_asset_immutable before update on external_asset
    for each row execute function app.guard_external_asset();

-- Audit/profile definitions are immutable. Scope revocation is terminal; only the revocation columns may change.
create function app.guard_external_scope() returns trigger language plpgsql as $$
begin
    if (to_jsonb(new) - 'revoked_at' - 'revoked_by' - 'quarantined_at') is distinct from
       (to_jsonb(old) - 'revoked_at' - 'revoked_by' - 'quarantined_at') then
        raise exception 'external scope is immutable' using errcode='23514';
    end if;
    if row(new.revoked_at,new.revoked_by) is distinct from row(old.revoked_at,old.revoked_by)
        and (old.revoked_at is not null or new.revoked_at is null) then
        raise exception 'external scope revocation is terminal' using errcode='23514';
    end if;
    if new.quarantined_at is distinct from old.quarantined_at
        and (old.quarantined_at is not null or new.quarantined_at is null) then
        raise exception 'external scope quarantine is terminal' using errcode='23514';
    end if;
    return new;
end $$;
create trigger external_scope_immutable before update on external_scope
    for each row execute function app.guard_external_scope();

create function app.guard_external_run() returns trigger language plpgsql as $$
begin
    if old.state <> 'awaiting_report'
        or row(new.organization_id,new.id,new.scope_id,new.scope_revision,new.created_at,new.requested_by)
           is distinct from row(old.organization_id,old.id,old.scope_id,old.scope_revision,old.created_at,old.requested_by) then
        raise exception 'external run receipt is immutable' using errcode='23514';
    end if;
    return new;
end $$;
create trigger external_run_immutable before update on external_run
    for each row execute function app.guard_external_run();

do $$
declare target text;
begin
    foreach target in array array['external_asset','external_profile','external_scope','external_run'] loop
        execute format('alter table %I enable row level security',target);
        execute format('alter table %I force row level security',target);
        execute format('create policy %I on %I for select using (organization_id=app.scope_org() or app.scope_all())',target||'_select',target);
        execute format('create policy %I on %I for insert with check (organization_id=app.scope_org())',target||'_insert',target);
        execute format('create policy %I on %I for delete using (organization_id=app.scope_org())',target||'_delete',target);
        if target <> 'external_profile' then
            execute format('create policy %I on %I for update using (organization_id=app.scope_org()) with check (organization_id=app.scope_org())',target||'_update',target);
        end if;
        execute format('grant select,insert,delete on %I to {{app_role}}',target);
        if target <> 'external_profile' then
            execute format('grant update on %I to {{app_role}}',target);
        end if;
    end loop;
end $$;
