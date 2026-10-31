alter table external_execution add column cancel_requested_at timestamptz;
alter table external_execution add column cancel_requested_by uuid;
alter table external_execution add constraint external_cancel_pair check
    ((cancel_requested_at is null)=(cancel_requested_by is null));
alter table external_execution add constraint external_cancel_time check
    (cancel_requested_at is null or cancel_requested_at>=created_at);

create function app.guard_external_cancel() returns trigger language plpgsql as $$
begin
    if row(new.cancel_requested_at,new.cancel_requested_by) is distinct from row(old.cancel_requested_at,old.cancel_requested_by)
        and (old.cancel_requested_at is not null or new.cancel_requested_at is null) then
        raise exception 'external cancellation is terminal' using errcode='23514';
    end if;
    return new;
end $$;
create trigger external_cancel_immutable before update on external_execution
    for each row execute function app.guard_external_cancel();
