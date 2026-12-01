-- psql initialization: no passwords in arguments, generated SQL files or shell tracing.
\set owner_password `cat /run/sikkerheit-db/owner-password`
\set app_password `cat /run/sikkerheit-db/app-password`
create role sikkerheit_owner login password :'owner_password' nosuperuser nocreatedb nocreaterole nobypassrls;
create role sikkerheit_app login password :'app_password' nosuperuser nocreatedb nocreaterole nobypassrls;
create database sikkerheit owner sikkerheit_owner;
revoke all on database sikkerheit from public;
grant connect on database sikkerheit to sikkerheit_app, sikkerheit_owner;
\connect sikkerheit
revoke create on schema public from public;
