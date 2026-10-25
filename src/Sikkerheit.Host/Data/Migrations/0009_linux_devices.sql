-- Additive platform support. Existing identity and signed enrollment semantics are unchanged.
ALTER TABLE device DROP CONSTRAINT device_platform;
ALTER TABLE device ADD CONSTRAINT device_platform CHECK (platform IN ('windows', 'macos', 'linux'));
