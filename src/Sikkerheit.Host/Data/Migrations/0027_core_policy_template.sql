-- The built-in «Kjerne» template: a library row, because bulk apply and its receipts refer to a stored revision. Its content
-- names no checks; the server takes the set from the catalog when the template is applied (scope=core, 05 «Политика клиента»).
insert into policy_template (id, current_revision) values ('ffffffff-0000-4000-8000-000000000001', 1) on conflict do nothing;
insert into policy_template_revision (template_id, revision, name, description, content, archived, created_at, created_by)
values ('ffffffff-0000-4000-8000-000000000001', 1, 'Kjerne',
        'Slår på de 18 kontrollene og dataene de trenger, og slår av alt annet. Åpne problemer på kontroller som slås av, lukkes. Innstillingene for hver kontroll beholdes.',
        '{"scope":"core","activeCheckIds":[],"checks":{}}', false, now(), '00000000-0000-0000-0000-000000000000')
on conflict do nothing;
