-- Additive metadata; old agent messages retain an explicit unknown capability state.
ALTER TABLE device ADD COLUMN supported_check_ids jsonb NULL
  CONSTRAINT device_supported_checks_array CHECK (supported_check_ids IS NULL OR jsonb_typeof(supported_check_ids)='array');
ALTER TABLE device ADD COLUMN capabilities_observed_at timestamptz NULL;
