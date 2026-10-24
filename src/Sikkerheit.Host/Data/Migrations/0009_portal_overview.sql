-- Overview across customers (05 «Отчёт и покрытие», «Подключение M365 и сбор»).

-- The numbers of the summary cards of a report, written from its snapshot together with the transition to ready.
-- Ready rows of earlier versions keep null: a ready row is immutable (report_ready_immutable), so the check is NOT VALID
-- and holds for every later transition to ready.
alter table report add column summary jsonb
    constraint report_summary_object check (summary is null or jsonb_typeof(summary) = 'object');
alter table report add constraint report_ready_summary check (state <> 'ready' or summary is not null) not valid;

-- The progress of a run exists only while it is running; whatever path leaves running (final transaction,
-- cancellation, closing an abandoned run) clears it in the database.
alter table collection_run add column progress jsonb;
alter table collection_run add constraint collection_run_progress
    check (progress is null or (state = 'running' and jsonb_typeof(progress) = 'object'));

create function app.collection_run_progress_clear() returns trigger
    language plpgsql
    as $$
begin
    if new.state <> 'running' then
        new.progress := null;
    end if;
    return new;
end $$;
create trigger collection_run_progress_clear before update on collection_run
    for each row execute function app.collection_run_progress_clear();
