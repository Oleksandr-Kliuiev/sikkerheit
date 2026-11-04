-- Active Directory accounts uploaded with the organization upload key (05 «Данные каталога AD», 04 «Данные каталога AD»).
-- The last document of each key and domain is kept; names leave it only for technicians in the portal.
create table directory_evidence_upload (
    organization_id uuid not null,
    key_id uuid not null,
    domain text not null check (domain ~ '^[a-z0-9.-]{1,253}$'),
    received_at timestamptz not null,
    observed_at timestamptz not null,
    users integer not null check (users between 0 and 5000),
    computers integer not null check (computers between 0 and 5000),
    document jsonb not null,
    primary key (organization_id, key_id, domain),
    foreign key (organization_id, key_id) references backup_upload_key (organization_id, id)
);

alter table directory_evidence_upload enable row level security;
alter table directory_evidence_upload force row level security;
create policy directory_evidence_upload_select on directory_evidence_upload for select
    using (organization_id = app.scope_org() or app.scope_all());
create policy directory_evidence_upload_insert on directory_evidence_upload for insert with check (organization_id = app.scope_org());
create policy directory_evidence_upload_update on directory_evidence_upload for update
    using (organization_id = app.scope_org()) with check (organization_id = app.scope_org());
create policy directory_evidence_upload_delete on directory_evidence_upload for delete using (organization_id = app.scope_org());

grant select, insert, update, delete on table directory_evidence_upload to {{app_role}};

-- The backup and Active Directory summaries of a revision (05 «Полугодовая ревизия»): counted on read for a draft and kept
-- with a final revision, like its metrics.
alter table revision add column summaries jsonb;
