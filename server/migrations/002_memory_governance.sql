ALTER TABLE fx1_learning_records
  DROP CONSTRAINT IF EXISTS fx1_learning_records_kind_check;
ALTER TABLE fx1_learning_records
  ADD CONSTRAINT fx1_learning_records_kind_check
  CHECK (kind IN ('lesson', 'correction', 'observation', 'instruction'));

ALTER TABLE fx1_learning_records
  DROP CONSTRAINT IF EXISTS fx1_learning_records_source_type_check;
ALTER TABLE fx1_learning_records
  ADD CONSTRAINT fx1_learning_records_source_type_check
  CHECK (source_type IN (
    'owner_lesson', 'uploaded_text', 'answer_correction', 'manual_observation', 'owner_instruction'
  ));

ALTER TABLE fx1_learning_records
  ADD COLUMN IF NOT EXISTS category text NOT NULL DEFAULT 'general';
ALTER TABLE fx1_learning_records
  ADD COLUMN IF NOT EXISTS deleted_at timestamptz;
ALTER TABLE fx1_learning_records
  DROP CONSTRAINT IF EXISTS fx1_learning_records_category_check;
ALTER TABLE fx1_learning_records
  ADD CONSTRAINT fx1_learning_records_category_check
  CHECK (category ~ '^[a-z0-9][a-z0-9 _-]{0,39}$');

CREATE INDEX IF NOT EXISTS fx1_learning_active_owner_category_idx
  ON fx1_learning_records(account_id, category, updated_at DESC)
  WHERE deleted_at IS NULL;
