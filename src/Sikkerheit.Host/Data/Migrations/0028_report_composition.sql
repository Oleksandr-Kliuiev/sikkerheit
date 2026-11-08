-- Reports made of blocks (05 «Состав отчёта»): a composition on the report, later versions as corrections, named templates and the
-- template of a customer's scheduled weekly report. Additive: older binaries keep inserting version 1 through the defaults.
alter table report add column version integer not null default 1
    constraint report_version_positive check (version >= 1);
alter table report add column replaces_report_id uuid;
alter table report add column composition jsonb
    constraint report_composition_object check (composition is null or jsonb_typeof(composition) = 'object');
alter table report drop constraint report_kind_period_language_key;
alter table report add constraint report_kind_period_language_version_key
    unique (organization_id, kind, period_start, language, version);
-- A correction is a later version that names the ready report it replaces; only a person can ask for one, so the scheduled
-- weekly job can never add a second version by itself.
alter table report add constraint report_correction_by_person
    check ((version = 1) = (replaces_report_id is null) and (version = 1 or created_by is not null));

-- Named compositions for one report kind, shared by all customers and holding no customer data. Built-in templates live in code.
create table report_template (
    id uuid primary key,
    kind text not null check (kind in ('weekly', 'monthly')),
    name text not null check (length(name) between 1 and 80),
    description text not null check (length(description) <= 500),
    composition jsonb not null check (jsonb_typeof(composition) = 'object'),
    archived boolean not null default false,
    revision integer not null default 1 check (revision >= 1),
    created_at timestamptz not null,
    created_by uuid not null,
    updated_at timestamptz not null
);
create unique index report_template_name on report_template (kind, lower(name)) where not archived;
grant select, insert, update on report_template to {{app_role}};

alter table organization add column weekly_report_template_id uuid references report_template (id);
