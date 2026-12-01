-- Organization-wide checks can report devices that have never enrolled in Sikkerheit.
alter table subject drop constraint subject_type_check;
alter table subject add constraint subject_type_check check (type in ('tenant','user','device','volume','organization'));
