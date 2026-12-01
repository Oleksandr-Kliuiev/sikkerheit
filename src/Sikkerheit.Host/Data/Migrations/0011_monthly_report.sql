-- Additive upgrade: old binaries continue inserting weekly reports through the default.
alter table report add column kind text not null default 'weekly'
    constraint report_kind check (kind in ('weekly', 'monthly'));
alter table report drop constraint report_organization_id_period_start_language_key;
alter table report add constraint report_kind_period_language_key unique (organization_id, kind, period_start, language);
