-- One immutable delivery identity per opening episode, with an explicit uncertain state after ambiguous POSTs.
create table atera_ticket_delivery (
    organization_id uuid not null references organization(id),
    id uuid not null,
    finding_id uuid not null,
    opening_event_id uuid not null,
    customer_id bigint not null check (customer_id > 0),
    technician_id bigint,
    title text not null check (length(title) between 1 and 250),
    state text not null check (state in ('pending', 'sending', 'created', 'uncertain', 'failed')),
    ticket_id bigint,
    created_at timestamptz not null,
    updated_at timestamptz not null,
    primary key (organization_id, id),
    unique (organization_id, opening_event_id),
    foreign key (organization_id, finding_id) references finding(organization_id, id) on delete cascade,
    foreign key (organization_id, opening_event_id) references finding_event(organization_id, id) on delete cascade,
    check ((state = 'created') = (ticket_id is not null))
);
alter table atera_ticket_delivery enable row level security;
alter table atera_ticket_delivery force row level security;
create policy atera_ticket_delivery_select on atera_ticket_delivery for select
    using (organization_id = app.scope_org() or app.scope_all());
create policy atera_ticket_delivery_insert on atera_ticket_delivery for insert
    with check (organization_id = app.scope_org());
create policy atera_ticket_delivery_update on atera_ticket_delivery for update
    using (organization_id = app.scope_org()) with check (organization_id = app.scope_org());
create policy atera_ticket_delivery_delete on atera_ticket_delivery for delete
    using (organization_id = app.scope_org());
grant select, insert, update, delete on atera_ticket_delivery to {{app_role}};
