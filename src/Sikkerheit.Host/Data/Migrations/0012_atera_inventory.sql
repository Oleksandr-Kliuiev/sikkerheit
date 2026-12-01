-- Read-only external inventory remains separate from authenticated agent observations and assessments.
create table atera_inventory_run (
    organization_id uuid not null references organization(id) on delete cascade,
    id uuid not null,
    period_key text not null,
    started_at timestamptz not null,
    completed_at timestamptz,
    state text not null check (state in ('collecting', 'completed', 'partial', 'failed')),
    document jsonb,
    primary key (organization_id, id),
    unique (organization_id, period_key),
    check ((state = 'collecting') = (completed_at is null)),
    check ((document is null) = (state = 'collecting'))
);
create index atera_inventory_run_latest on atera_inventory_run(organization_id, started_at desc);
alter table atera_inventory_run enable row level security;
alter table atera_inventory_run force row level security;
create policy atera_inventory_run_select on atera_inventory_run for select
    using (organization_id = app.scope_org() or app.scope_all());
create policy atera_inventory_run_insert on atera_inventory_run for insert with check (organization_id = app.scope_org());
create policy atera_inventory_run_update on atera_inventory_run for update
    using (organization_id = app.scope_org()) with check (organization_id = app.scope_org());
create policy atera_inventory_run_delete on atera_inventory_run for delete using (organization_id = app.scope_org());
grant select, insert, update, delete on atera_inventory_run to {{app_role}};
