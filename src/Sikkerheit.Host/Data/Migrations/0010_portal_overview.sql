-- Overview across customers (05 «Отчёт и покрытие», «Подключение M365 и сбор»). Expand only: the previous service
-- (0009) runs on this schema unchanged, so a rollback returns the previous app without restoring the database.

-- The numbers of the summary cards of a report, written from its snapshot together with the transition to ready. Ready
-- rows of earlier versions keep null; the previous service writes ready without it, so the rule «ready only with a
-- summary» is the service's until a later contract migration, after the previous service is no rollback target.
alter table report add column summary jsonb
    constraint report_summary_object check (summary is null or jsonb_typeof(summary) = 'object');

-- The progress of a run exists only while it is running; whatever path leaves running (final transaction,
-- cancellation, closing an abandoned run) clears it in the database. The previous service never writes it.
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
