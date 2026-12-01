-- A manually reviewed reference belongs to the finding, not the PSA delivery outbox.
-- Existing finding RLS, export, deletion and retention apply to these columns.
alter table finding add column atera_ticket_url text;
alter table finding add column atera_ticket_linked_at timestamptz;
alter table finding add column atera_ticket_linked_by uuid;
alter table finding add constraint finding_atera_link_complete check (
    (atera_ticket_url is null and atera_ticket_linked_at is null and atera_ticket_linked_by is null)
    or (atera_ticket_url is not null and length(atera_ticket_url) between 1 and 1000
        and atera_ticket_linked_at is not null and atera_ticket_linked_by is not null));
