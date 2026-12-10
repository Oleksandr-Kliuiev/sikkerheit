-- Install invitations without a link yet (owner decision 2026-12-02): a customer's employee list is loaded in advance
-- as «Ikke sendt»; the link, and with it the validity, starts only when the technician sends it. A draft has neither a
-- token hash nor a link time nor an expiry; an invitation with a link has all three.
alter table install_invitation alter column token_hash drop not null;
alter table install_invitation alter column link_issued_at drop not null;
alter table install_invitation alter column expires_at drop not null;
alter table install_invitation add constraint install_invitation_link_whole
  check ((token_hash is null) = (link_issued_at is null) and (token_hash is null) = (expires_at is null));
