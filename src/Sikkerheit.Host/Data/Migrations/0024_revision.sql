-- Half-yearly security revision (05 «Полугодовая ревизия»): a draft, then an immutable final record whose metrics are kept
-- while the customer is served (owner decision 6); recommendations belong to the organization and carry over.
create table revision (
    organization_id uuid not null references organization (id),
    id uuid not null,
    year integer not null check (year between 2000 and 9999),
    seq integer not null check (seq between 1 and 999),
    period_start timestamptz not null,
    period_end timestamptz not null,
    state text not null check (state in ('draft', 'final')),
    performer_ids uuid[] not null check (cardinality(performer_ids) between 1 and 10),
    performers jsonb,
    work jsonb not null default '[]',
    checklist jsonb not null default '[]',
    devices jsonb not null default '[]',
    metrics jsonb,
    -- The final revision as the report renders it: revision, organization name, language and time zone at finalizing.
    snapshot jsonb,
    manual_previous_metrics jsonb not null default '[]',
    created_at timestamptz not null,
    created_by uuid not null,
    updated_at timestamptz not null,
    finalized_at timestamptz,
    finalized_by uuid,
    revision integer not null default 1,
    check (period_end > period_start),
    check ((state = 'final') = (finalized_at is not null and finalized_by is not null and metrics is not null and performers is not null and snapshot is not null)),
    primary key (organization_id, id),
    unique (organization_id, year, seq)
);
create unique index revision_one_draft on revision (organization_id) where state = 'draft';

create table revision_recommendation (
    organization_id uuid not null,
    id uuid not null,
    text text not null check (length(text) between 1 and 500),
    status text not null check (status in ('open', 'in_progress', 'done', 'dropped')),
    created_revision_id uuid not null,
    updated_revision_id uuid not null,
    updated_at timestamptz not null,
    updated_by uuid not null,
    primary key (organization_id, id),
    foreign key (organization_id, created_revision_id) references revision (organization_id, id),
    foreign key (organization_id, updated_revision_id) references revision (organization_id, id)
);

-- A final revision is immutable (05): the database refuses changes even if the service would not.
create function app.revision_final_guard() returns trigger language plpgsql as $$
begin
    if old.state = 'final' then
        raise exception 'final revision is immutable' using errcode = 'check_violation';
    end if;
    return new;
end $$;
create trigger revision_final_immutable before update on revision for each row execute function app.revision_final_guard();

do $$
declare
    t text;
begin
    foreach t in array array['revision', 'revision_recommendation']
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

grant select, insert, update, delete on table revision, revision_recommendation to {{app_role}};
