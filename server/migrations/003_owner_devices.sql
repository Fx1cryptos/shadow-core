-- Existing rows remain unbound. Never infer an owner from a login or a device label.
ALTER TABLE fx1_accounts
  ADD COLUMN heart_owner_id text,
  ADD CONSTRAINT fx1_heart_owner_check CHECK (
    heart_owner_id IS NULL OR char_length(btrim(heart_owner_id)) BETWEEN 1 AND 256
  );

ALTER TABLE fx1_devices
  ADD COLUMN platform text,
  ADD COLUMN enrollment_expires_at timestamptz,
  ADD CONSTRAINT fx1_device_platform_check CHECK (
    platform IN ('windows', 'kali-wsl2', 'iphone', 'itel-android', 'samsung-ue37d6500')
  );

CREATE INDEX fx1_device_activity_idx ON fx1_devices (account_id, last_seen_at DESC)
  WHERE revoked_at IS NULL;
CREATE INDEX fx1_heart_event_idx ON fx1_learning_events (account_id, device_id, created_at DESC)
  WHERE action = 'heart.beat';
