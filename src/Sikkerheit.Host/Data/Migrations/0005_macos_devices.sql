-- Old installations remain Windows. Platform is fixed by the signed enrollment.
ALTER TABLE device ADD COLUMN platform text NOT NULL DEFAULT 'windows'
  CONSTRAINT device_platform CHECK (platform IN ('windows', 'macos'));
