-- Backup evidence uploaded with an organization upload key (05 «Загрузка доказательств бэкапа», 04 «Ключ загрузки
-- доказательств бэкапа»). Only the SHA-256 of a key is stored; the last document of each key is kept.
create table backup_upload_key (
    organization_id uuid not null references organization (id),
    id uuid not null,
    key_hash text not null,
    key_prefix text not null,
    label text not null,
    created_at timestamptz not null,
    created_by uuid not null,
    revoked_at timestamptz,
    last_used_at timestamptz,
    primary key (organization_id, id)
);
create unique index backup_upload_key_hash on backup_upload_key (key_hash);

create table backup_evidence_upload (
    organization_id uuid not null,
    key_id uuid not null,
    received_at timestamptz not null,
    observed_at timestamptz not null,
    workloads integer not null check (workloads between 0 and 2000),
    document jsonb not null,
    primary key (organization_id, key_id),
    foreign key (organization_id, key_id) references backup_upload_key (organization_id, id)
);

-- Restore tests recorded by a technician; immutable rows, the latest per workload is the SYS-006 source.
create table backup_restore_test (
    organization_id uuid not null references organization (id),
    id uuid not null,
    workload_ids text[] not null check (cardinality(workload_ids) between 1 and 50),
    tested_at timestamptz not null,
    result text not null check (result in ('success', 'failed')),
    note text check (note is null or length(note) between 1 and 1000),
    recorded_by uuid not null,
    recorded_at timestamptz not null,
    check (tested_at <= recorded_at),
    primary key (organization_id, id)
);

do $$
declare
    t text;
begin
    foreach t in array array['backup_upload_key', 'backup_evidence_upload', 'backup_restore_test']
    loop
        execute format('alter table %I enable row level security', t);
        execute format('alter table %I force row level security', t);
        execute format('create policy %I on %I for select using (organization_id = app.scope_org() or app.scope_all())',
                       t || '_select', t);
        execute format('create policy %I on %I for insert with check (organization_id = app.scope_org())', t || '_insert', t);
        execute format('create policy %I on %I for update using (organization_id = app.scope_org()) with check (organization_id = app.scope_org())',
                       t || '_update', t);
        execute format('create policy %I on %I for delete using (organization_id = app.scope_org())', t || '_delete', t);
    end loop;
end $$;

-- The organization of an upload key by its hash, before the organization scope is known (02 «Разделение клиентов»).
create function app.backup_upload_key_owner(hash text) returns table (organization_id uuid, key_id uuid)
    language plpgsql volatile security definer
    set search_path = public, pg_temp
    as $$
declare
    previous text := coalesce(current_setting('app.scope_all', true), '');
begin
    perform set_config('app.scope_all', 'on', true);
    return query select k.organization_id, k.id from backup_upload_key k where k.key_hash = hash;
    perform set_config('app.scope_all', previous, true);
end $$;

-- Organizations with an upload key, revoked ones included, for the assurance worker: after the last key is revoked the
-- worker still records that the source is gone. Only identifiers leave the function.
create function app.backup_upload_organizations() returns table (organization_id uuid)
    language plpgsql volatile security definer
    set search_path = public, pg_temp
    as $$
declare
    previous text := coalesce(current_setting('app.scope_all', true), '');
begin
    perform set_config('app.scope_all', 'on', true);
    return query select distinct k.organization_id from backup_upload_key k order by 1;
    perform set_config('app.scope_all', previous, true);
end $$;

grant execute on function app.backup_upload_key_owner(text), app.backup_upload_organizations() to {{app_role}};
grant select, insert, update, delete on table backup_upload_key, backup_evidence_upload to {{app_role}};
grant select, insert, delete on table backup_restore_test to {{app_role}};
