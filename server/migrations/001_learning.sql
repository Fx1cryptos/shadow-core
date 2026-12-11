CREATE TABLE IF NOT EXISTS fx1_accounts (
  account_id text PRIMARY KEY CHECK (account_id ~ '^fx1_[a-f0-9]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS fx1_devices (
  account_id text NOT NULL REFERENCES fx1_accounts(account_id),
  device_id uuid NOT NULL,
  label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
  credential_hash char(64) NOT NULL CHECK (credential_hash ~ '^[a-f0-9]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz,
  revoked_at timestamptz,
  PRIMARY KEY (account_id, device_id),
  UNIQUE (account_id, credential_hash)
);

CREATE TABLE IF NOT EXISTS fx1_learning_records (
  account_id text NOT NULL REFERENCES fx1_accounts(account_id),
  record_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('lesson', 'correction', 'observation')),
  status text NOT NULL CHECK (status IN ('proposed', 'approved', 'rejected')),
  title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 160),
  content text NOT NULL CHECK (char_length(content) BETWEEN 1 AND 32000),
  source_type text NOT NULL CHECK (source_type IN (
    'owner_lesson', 'uploaded_text', 'answer_correction', 'manual_observation'
  )),
  source_name text NOT NULL CHECK (char_length(source_name) BETWEEN 1 AND 255),
  source_sha256 char(64) NOT NULL CHECK (source_sha256 ~ '^[a-f0-9]{64}$'),
  confidence real NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
  version integer NOT NULL CHECK (version > 0),
  supersedes_id uuid,
  created_by_device_id uuid NOT NULL,
  reviewed_by_device_id uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, record_id),
  FOREIGN KEY (account_id, created_by_device_id)
    REFERENCES fx1_devices(account_id, device_id),
  FOREIGN KEY (account_id, reviewed_by_device_id)
    REFERENCES fx1_devices(account_id, device_id),
  FOREIGN KEY (account_id, supersedes_id)
    REFERENCES fx1_learning_records(account_id, record_id)
);

CREATE INDEX IF NOT EXISTS fx1_learning_owner_status_idx
  ON fx1_learning_records(account_id, status, updated_at DESC);
CREATE INDEX IF NOT EXISTS fx1_learning_owner_kind_idx
  ON fx1_learning_records(account_id, kind, created_at DESC);

CREATE TABLE IF NOT EXISTS fx1_learning_feedback (
  account_id text NOT NULL REFERENCES fx1_accounts(account_id),
  feedback_id uuid NOT NULL,
  device_id uuid NOT NULL,
  category text NOT NULL CHECK (category IN ('helpful', 'incorrect', 'incomplete')),
  note text NOT NULL CHECK (char_length(note) BETWEEN 1 AND 4000),
  correction_record_id uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, feedback_id),
  FOREIGN KEY (account_id, device_id) REFERENCES fx1_devices(account_id, device_id),
  FOREIGN KEY (account_id, correction_record_id)
    REFERENCES fx1_learning_records(account_id, record_id)
);

CREATE INDEX IF NOT EXISTS fx1_learning_feedback_owner_idx
  ON fx1_learning_feedback(account_id, created_at DESC);

CREATE TABLE IF NOT EXISTS fx1_learning_events (
  account_id text NOT NULL REFERENCES fx1_accounts(account_id),
  event_id uuid NOT NULL,
  device_id uuid,
  record_id uuid,
  action text NOT NULL CHECK (char_length(action) BETWEEN 1 AND 80),
  detail jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, event_id),
  FOREIGN KEY (account_id, device_id) REFERENCES fx1_devices(account_id, device_id),
  FOREIGN KEY (account_id, record_id)
    REFERENCES fx1_learning_records(account_id, record_id)
);

CREATE INDEX IF NOT EXISTS fx1_learning_events_owner_idx
  ON fx1_learning_events(account_id, created_at DESC);

CREATE TABLE IF NOT EXISTS fx1_brain_interactions (
  account_id text NOT NULL REFERENCES fx1_accounts(account_id),
  interaction_id uuid NOT NULL,
  device_id uuid NOT NULL,
  prompt text NOT NULL CHECK (char_length(prompt) BETWEEN 1 AND 12000),
  answer text NOT NULL CHECK (char_length(answer) BETWEEN 1 AND 32000),
  provider text NOT NULL CHECK (char_length(provider) BETWEEN 1 AND 80),
  model text NOT NULL CHECK (char_length(model) BETWEEN 1 AND 120),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, interaction_id),
  FOREIGN KEY (account_id, device_id) REFERENCES fx1_devices(account_id, device_id)
);

CREATE INDEX IF NOT EXISTS fx1_brain_interactions_owner_idx
  ON fx1_brain_interactions(account_id, created_at DESC);

DO $$
DECLARE
  table_name text;
BEGIN
  FOREACH table_name IN ARRAY ARRAY[
    'fx1_accounts',
    'fx1_devices',
    'fx1_learning_records',
    'fx1_learning_feedback',
    'fx1_learning_events',
    'fx1_brain_interactions'
  ]
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', table_name);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', table_name);
    EXECUTE format('DROP POLICY IF EXISTS fx1_account_isolation ON %I', table_name);
    EXECUTE format(
      'CREATE POLICY fx1_account_isolation ON %I USING (account_id = current_setting(''app.fx1_account_id'', true)) WITH CHECK (account_id = current_setting(''app.fx1_account_id'', true))',
      table_name
    );
  END LOOP;
END
$$;
