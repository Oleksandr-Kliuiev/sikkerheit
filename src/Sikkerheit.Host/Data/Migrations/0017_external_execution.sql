-- Managed jobs are server-approved, independent from operator upload, and keep budgets across worker retries.
do $$
declare c record;
begin
    for c in select conname from pg_constraint where conrelid='external_run'::regclass and contype='c' loop
        execute format('alter table external_run drop constraint %I',c.conname);
    end loop;
end $$;
alter table external_run add column execution_mode text not null default 'operator';
alter table external_run add constraint external_run_mode check (execution_mode in ('operator','managed'));
alter table external_run add constraint external_run_state check
    (state in ('awaiting_report','queued','running','completed','partial','failed','cancelled'));
alter table external_run add constraint external_run_digest check (report_sha256 is null or report_sha256 ~ '^[0-9a-f]{64}$');
alter table external_run add constraint external_run_receipt check (
    (execution_mode='operator' and state='awaiting_report' or execution_mode='managed' and state in ('queued','running'))
        and completed_at is null and received_at is null and source_kind is null and report_sha256 is null and report is null
    or state in ('completed','partial','failed','cancelled') and completed_at is not null and received_at is not null
        and source_kind is not null and source_kind=case execution_mode when 'operator' then 'operator_provided' else 'managed_runner' end
        and report_sha256 is not null and report is not null
    or execution_mode='managed' and state in ('failed','cancelled') and completed_at is not null
        and received_at is null and source_kind is null and report_sha256 is null and report is null
);
alter table external_run add constraint external_run_time check
    (completed_at is null or completed_at>=created_at and (received_at is null or completed_at<=received_at));

create or replace function app.guard_external_run() returns trigger language plpgsql as $$
begin
    if old.state not in ('awaiting_report','queued','running')
        or row(new.organization_id,new.id,new.scope_id,new.scope_revision,new.created_at,new.requested_by,new.execution_mode)
           is distinct from row(old.organization_id,old.id,old.scope_id,old.scope_revision,old.created_at,old.requested_by,old.execution_mode)
        or old.execution_mode='managed' and (new.state='awaiting_report' or new.state='queued'
            or new.report is not null and old.state<>'running') then
        raise exception 'external run receipt is immutable' using errcode='23514';
    end if;
    return new;
end $$;

create table external_execution (
    organization_id uuid not null,
    run_id uuid not null,
    created_at timestamptz not null,
    runner_id text not null check (runner_id ~ '^[a-z][a-z0-9_.-]{0,63}$'),
    image_id text not null check (image_id ~ '^sha256:[0-9a-f]{64}$'),
    approval_sha256 text not null check (approval_sha256 ~ '^[0-9a-f]{64}$'),
    state text not null check (state in ('queued','running','completed','partial','failed','cancelled')),
    job_id uuid,
    lease_token bigint check (lease_token>0),
    started_at timestamptz,
    deadline_at timestamptz,
    finished_at timestamptz,
    reason_code text check (reason_code in ('scope_inactive','organization_inactive','approval_removed',
        'execution_budget','execution_deadline','normalizer_failed','cancelled')),
    dns_requests integer not null default 0 check (dns_requests between 0 and 256),
    policy_requests integer not null default 0 check (policy_requests between 0 and 1),
    normalizations integer not null default 0 check (normalizations between 0 and 32),
    manifest jsonb check (manifest is null or jsonb_typeof(manifest)='object' and octet_length(manifest::text)<=131072),
    primary key (organization_id,run_id),
    foreign key (organization_id,run_id) references external_run(organization_id,id) on delete cascade,
    check ((job_id is null)=(lease_token is null)),
    check ((started_at is null)=(deadline_at is null)),
    check (started_at is null or started_at>=created_at and deadline_at>started_at and deadline_at<=started_at+interval '90 seconds'),
    check (state<>'running' or job_id is not null and started_at is not null),
    check ((state in ('queued','running'))=(finished_at is null)),
    check (finished_at is null or finished_at>=created_at),
    check (manifest is null or state in ('completed','partial','failed','cancelled') and started_at is not null)
);
create index external_execution_active on external_execution(organization_id,state) where state in ('queued','running');

create function app.guard_external_execution() returns trigger language plpgsql as $$
begin
    if old.state not in ('queued','running')
        or row(new.organization_id,new.run_id,new.created_at,new.runner_id,new.image_id,new.approval_sha256)
            is distinct from row(old.organization_id,old.run_id,old.created_at,old.runner_id,old.image_id,old.approval_sha256)
        or new.dns_requests<old.dns_requests or new.policy_requests<old.policy_requests or new.normalizations<old.normalizations
        or old.job_id is not null and (new.job_id is distinct from old.job_id or new.lease_token<old.lease_token)
        or old.started_at is not null and row(new.started_at,new.deadline_at) is distinct from row(old.started_at,old.deadline_at)
        or old.state='running' and new.state='queued' then
        raise exception 'external execution identity and budgets are immutable' using errcode='23514';
    end if;
    return new;
end $$;
create trigger external_execution_immutable before update on external_execution
    for each row execute function app.guard_external_execution();

create table external_budget (
    organization_id uuid not null references organization(id) on delete cascade,
    window_start timestamptz not null,
    operation text not null check (operation in ('start','dns','policy','normalize')),
    used integer not null check (used>=1 and used<=case operation when 'start' then 40 when 'dns' then 1024 when 'policy' then 20 else 128 end),
    primary key (organization_id,window_start,operation),
    check (window_start=(date_trunc('hour',window_start at time zone 'UTC') at time zone 'UTC'))
);
create function app.guard_external_budget() returns trigger language plpgsql as $$
begin
    if row(new.organization_id,new.window_start,new.operation) is distinct from row(old.organization_id,old.window_start,old.operation)
        or new.used<>old.used+1 then
        raise exception 'external budget cannot be reset' using errcode='23514';
    end if;
    return new;
end $$;
create trigger external_budget_monotonic before update on external_budget for each row execute function app.guard_external_budget();

do $$
declare target text;
begin
    foreach target in array array['external_execution','external_budget'] loop
        execute format('alter table %I enable row level security',target);
        execute format('alter table %I force row level security',target);
        execute format('create policy %I on %I for select using (organization_id=app.scope_org() or app.scope_all())',target||'_select',target);
        execute format('create policy %I on %I for insert with check (organization_id=app.scope_org())',target||'_insert',target);
        execute format('create policy %I on %I for update using (organization_id=app.scope_org()) with check (organization_id=app.scope_org())',target||'_update',target);
        execute format('create policy %I on %I for delete using (organization_id=app.scope_org())',target||'_delete',target);
        execute format('grant select,insert,update,delete on %I to {{app_role}}',target);
    end loop;
end $$;
