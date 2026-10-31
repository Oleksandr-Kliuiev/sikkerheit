-- A recurring scan is a separate explicit intent, pinned to one immutable authorization.
create table external_schedule (
    organization_id uuid not null references organization(id) on delete cascade,
    id uuid not null,
    scope_id uuid not null,
    scope_revision integer not null,
    cadence text not null check (cadence in ('daily','weekly')),
    first_due_at timestamptz not null,
    next_due_at timestamptz not null,
    created_at timestamptz not null,
    created_by uuid not null,
    disabled_at timestamptz,
    disabled_by uuid,
    quarantined_at timestamptz,
    last_due_at timestamptz,
    last_run_id uuid,
    last_outcome text check (last_outcome in ('queued','missed_window','approval_removed','execution_budget','execution_active','scope_inactive')),
    primary key (organization_id,id),
    foreign key (organization_id,scope_id,scope_revision) references external_scope(organization_id,id,revision),
    check (first_due_at >= created_at and next_due_at >= first_due_at),
    check (mod(extract(epoch from next_due_at-first_due_at),case cadence when 'daily' then 86400 else 604800 end)=0),
    check ((disabled_at is null) = (disabled_by is null)),
    check (disabled_at is null or disabled_at >= created_at),
    check (quarantined_at is null or quarantined_at >= created_at),
    check ((last_due_at is null) = (last_outcome is null)),
    check (last_outcome is null or (last_outcome = 'queued') = (last_run_id is not null)),
    check (last_outcome is not null or last_run_id is null),
    check (last_due_at is null or (last_due_at >= first_due_at and last_due_at < next_due_at))
);
-- One live schedule per authorization. Reconfiguration requires an explicit disable/create.
create unique index external_schedule_live on external_schedule(organization_id,scope_id,scope_revision)
    where disabled_at is null and quarantined_at is null;
create index external_schedule_due on external_schedule(organization_id,next_due_at,id)
    where disabled_at is null and quarantined_at is null;

create function app.guard_external_schedule() returns trigger language plpgsql as $$
begin
    if row(new.organization_id,new.id,new.scope_id,new.scope_revision,new.cadence,new.first_due_at,new.created_at,new.created_by)
        is distinct from row(old.organization_id,old.id,old.scope_id,old.scope_revision,old.cadence,old.first_due_at,old.created_at,old.created_by)
        or new.next_due_at < old.next_due_at
        or (old.last_due_at is not null and (new.last_due_at is null or new.last_due_at < old.last_due_at))
        or (old.disabled_at is not null and row(new.disabled_at,new.disabled_by) is distinct from row(old.disabled_at,old.disabled_by))
        or (old.quarantined_at is not null and new.quarantined_at is distinct from old.quarantined_at) then
        raise exception 'external schedule intent and progress are irreversible' using errcode='23514';
    end if;
    if row(new.next_due_at,new.last_due_at,new.last_run_id,new.last_outcome)
        is distinct from row(old.next_due_at,old.last_due_at,old.last_run_id,old.last_outcome)
        and (old.disabled_at is not null or old.quarantined_at is not null
            or new.next_due_at <= old.next_due_at or new.last_due_at is distinct from
            new.next_due_at - case new.cadence when 'daily' then interval '86400 seconds' else interval '604800 seconds' end) then
        raise exception 'external schedule slot requires forward progress' using errcode='23514';
    end if;
    return new;
end $$;
create trigger external_schedule_guard before update on external_schedule
    for each row execute function app.guard_external_schedule();
alter table external_schedule enable row level security;
alter table external_schedule force row level security;
create policy external_schedule_select on external_schedule for select using (organization_id=app.scope_org() or app.scope_all());
create policy external_schedule_insert on external_schedule for insert with check (organization_id=app.scope_org());
create policy external_schedule_update on external_schedule for update using (organization_id=app.scope_org()) with check (organization_id=app.scope_org());
create policy external_schedule_delete on external_schedule for delete using (organization_id=app.scope_org());
grant select,insert,update,delete on external_schedule to {{app_role}};
