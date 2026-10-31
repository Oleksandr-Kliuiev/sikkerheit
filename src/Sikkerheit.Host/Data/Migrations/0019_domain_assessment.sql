-- Assessment owns domain subjects and the context of the last confirmed failure.
alter table subject drop constraint subject_type_check;
alter table subject add constraint subject_type_check check (type in ('tenant','user','device','volume','organization','domain'));
alter table assessment add column source_binding text check (source_binding ~ '^[0-9a-f]{64}$');
alter table finding add column source_binding text check (source_binding ~ '^[0-9a-f]{64}$');
create index external_run_scope_terminal on external_run(organization_id,scope_id,scope_revision,created_at desc,id desc)
    where state in ('completed','partial','failed','cancelled');
