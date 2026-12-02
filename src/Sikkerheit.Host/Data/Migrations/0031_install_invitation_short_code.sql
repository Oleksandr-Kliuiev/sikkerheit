-- A short code beside the long link (owner request 2026-12-02): an SMS can carry sikkerheit.vardahei.tech/k/XXXX-XXXX,
-- which an employee types into the browser of the work PC. Like the token, only a SHA-256 is stored, the code is shown
-- once and is replaced together with the token. Links issued before this migration keep their token without a code.
alter table install_invitation add column short_code_hash text null unique check (short_code_hash ~ '^[a-f0-9]{64}$');
alter table install_invitation add constraint install_invitation_code_needs_link
  check (short_code_hash is null or token_hash is not null);
