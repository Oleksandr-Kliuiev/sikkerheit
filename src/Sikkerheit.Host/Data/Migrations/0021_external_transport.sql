-- Transport reservations are charged before effects and survive retries/reclaim.
alter table external_execution add column tcp_connections integer not null default 0
    check (tcp_connections between 0 and 256);
alter table external_execution add column transfer_bytes bigint not null default 0
    check (transfer_bytes between 0 and 33554432);

create or replace function app.guard_external_execution() returns trigger language plpgsql as $$
begin
    if old.state not in ('queued','running')
        or row(new.organization_id,new.run_id,new.created_at,new.runner_id,new.image_id,new.approval_sha256)
            is distinct from row(old.organization_id,old.run_id,old.created_at,old.runner_id,old.image_id,old.approval_sha256)
        or new.dns_requests<old.dns_requests or new.policy_requests<old.policy_requests or new.normalizations<old.normalizations
        or new.tcp_connections<old.tcp_connections or new.transfer_bytes<old.transfer_bytes
        or old.job_id is not null and (new.job_id is distinct from old.job_id or new.lease_token<old.lease_token)
        or old.started_at is not null and row(new.started_at,new.deadline_at) is distinct from row(old.started_at,old.deadline_at)
        or old.state='running' and new.state='queued' then
        raise exception 'external execution identity and budgets are immutable' using errcode='23514';
    end if;
    return new;
end $$;

do $$
declare c record;
begin
    for c in select conname from pg_constraint where conrelid='external_budget'::regclass and contype='c' loop
        execute format('alter table external_budget drop constraint %I',c.conname);
    end loop;
end $$;
alter table external_budget add constraint external_budget_operation
    check (operation in ('start','dns','policy','normalize','tcp','bytes'));
alter table external_budget add constraint external_budget_used check (used>=1 and used<=case operation
    when 'start' then 40 when 'dns' then 1024 when 'policy' then 20 when 'normalize' then 128
    when 'tcp' then 1024 when 'bytes' then 134217728 end);
alter table external_budget add constraint external_budget_window
    check (window_start=(date_trunc('hour',window_start at time zone 'UTC') at time zone 'UTC'));

create or replace function app.guard_external_budget() returns trigger language plpgsql as $$
begin
    if row(new.organization_id,new.window_start,new.operation) is distinct from row(old.organization_id,old.window_start,old.operation)
        or new.used<=old.used or new.operation<>'bytes' and new.used<>old.used+1 then
        raise exception 'external budget cannot be reset' using errcode='23514';
    end if;
    return new;
end $$;
