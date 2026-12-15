-- Existing device credentials are deliberately expired and have no profile.
-- An administrator must issue fresh, profile-scoped credentials after rollout.
ALTER TABLE fx1_devices
  ADD COLUMN IF NOT EXISTS profile text NOT NULL DEFAULT 'legacy';

ALTER TABLE fx1_devices
  ADD COLUMN IF NOT EXISTS expires_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE fx1_devices
  DROP CONSTRAINT IF EXISTS fx1_devices_profile_check;
ALTER TABLE fx1_devices
  ADD CONSTRAINT fx1_devices_profile_check
  CHECK (profile IN ('windows_workstation', 'kali_development', 'iphone_mobile', 'legacy'));

CREATE INDEX IF NOT EXISTS fx1_devices_active_expiry_idx
  ON fx1_devices(account_id, expires_at)
  WHERE revoked_at IS NULL;
