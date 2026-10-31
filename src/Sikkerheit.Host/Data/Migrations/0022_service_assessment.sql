-- External service subjects use the stable asset UUID, independently of device/M365 identities.
alter table subject drop constraint subject_type_check;
alter table subject add constraint subject_type_check
    check (type in ('tenant','user','device','volume','organization','domain','service'));
