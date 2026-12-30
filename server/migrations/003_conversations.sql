CREATE TABLE IF NOT EXISTS fx1_conversations (
  account_id text NOT NULL REFERENCES fx1_accounts(account_id),
  conversation_id uuid NOT NULL,
  title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 160),
  status text NOT NULL CHECK (status IN ('active', 'archived')),
  created_by_device_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  PRIMARY KEY (account_id, conversation_id),
  FOREIGN KEY (account_id, created_by_device_id)
    REFERENCES fx1_devices(account_id, device_id)
);

CREATE INDEX IF NOT EXISTS fx1_conversations_owner_updated_idx
  ON fx1_conversations(account_id, updated_at DESC, conversation_id DESC);

CREATE TABLE IF NOT EXISTS fx1_conversation_requests (
  account_id text NOT NULL REFERENCES fx1_accounts(account_id),
  request_id uuid NOT NULL,
  conversation_id uuid NOT NULL,
  device_id uuid NOT NULL,
  request_fingerprint char(64) NOT NULL CHECK (request_fingerprint ~ '^[a-f0-9]{64}$'),
  status text NOT NULL CHECK (status IN ('processing', 'completed', 'failed')),
  response_payload jsonb,
  started_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  PRIMARY KEY (account_id, request_id),
  FOREIGN KEY (account_id, conversation_id)
    REFERENCES fx1_conversations(account_id, conversation_id),
  FOREIGN KEY (account_id, device_id)
    REFERENCES fx1_devices(account_id, device_id),
  CHECK ((status = 'completed') = (response_payload IS NOT NULL)),
  CHECK ((status = 'processing') = (completed_at IS NULL))
);

CREATE INDEX IF NOT EXISTS fx1_conversation_requests_active_idx
  ON fx1_conversation_requests(account_id, conversation_id, started_at)
  WHERE status = 'processing';

CREATE TABLE IF NOT EXISTS fx1_conversation_messages (
  account_id text NOT NULL REFERENCES fx1_accounts(account_id),
  conversation_id uuid NOT NULL,
  message_id uuid NOT NULL,
  request_id uuid NOT NULL,
  sequence bigint NOT NULL CHECK (sequence > 0),
  role text NOT NULL CHECK (role IN ('user', 'assistant')),
  content text NOT NULL CHECK (char_length(content) BETWEEN 1 AND 32000),
  device_id uuid NOT NULL,
  provider text,
  model text,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, message_id),
  UNIQUE (account_id, conversation_id, sequence),
  UNIQUE (account_id, request_id, role),
  FOREIGN KEY (account_id, conversation_id)
    REFERENCES fx1_conversations(account_id, conversation_id),
  FOREIGN KEY (account_id, request_id)
    REFERENCES fx1_conversation_requests(account_id, request_id),
  FOREIGN KEY (account_id, device_id)
    REFERENCES fx1_devices(account_id, device_id),
  CHECK ((role = 'assistant') OR (provider IS NULL AND model IS NULL)),
  CHECK ((role = 'user') OR (provider IS NOT NULL AND model IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS fx1_conversation_messages_history_idx
  ON fx1_conversation_messages(account_id, conversation_id, sequence DESC);

DO $$
DECLARE
  table_name text;
BEGIN
  FOREACH table_name IN ARRAY ARRAY[
    'fx1_conversations',
    'fx1_conversation_requests',
    'fx1_conversation_messages'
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
