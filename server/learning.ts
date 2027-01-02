import { configuredOwner } from './ownerPolicy.ts';
import crypto from 'node:crypto';
import type { PoolClient } from 'pg';
import { NeonStoreUnavailableError, withAccountTransaction } from './neonStore.ts';

export const approvedLineage = `WITH RECURSIVE approved_lineage AS (
      SELECT record_id, supersedes_id, kind = 'instruction' AS is_instruction
        FROM fx1_learning_records
       WHERE account_id = $1 AND status = 'approved' AND supersedes_id IS NULL
      UNION ALL
      SELECT child.record_id, child.supersedes_id, parent.is_instruction OR child.kind = 'instruction'
        FROM fx1_learning_records child
        JOIN approved_lineage parent ON child.supersedes_id = parent.record_id
       WHERE child.account_id = $1 AND child.status = 'approved'
    ), superseded AS (
      SELECT DISTINCT supersedes_id AS record_id
        FROM approved_lineage
       WHERE supersedes_id IS NOT NULL
    ) `;

const DEVICE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43,128}$/;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const MAX_LEARNING_CONTENT = 32_000;

export type LearningKind = 'lesson' | 'correction' | 'observation' | 'instruction';
export type LearningStatus = 'proposed' | 'approved' | 'rejected';

export class LearningRequestError extends Error {
  readonly status: 400 | 401 | 403 | 404 | 409 | 413;

  constructor(
    message: string,
    status: 400 | 401 | 403 | 404 | 409 | 413,
  ) {
    super(message);
    this.name = 'LearningRequestError';
    this.status = status;
  }
}

export interface DeviceCredential {
  recheck?: () => void;
  accountId: string;
  deviceId: string;
  deviceToken: string;
}

export type AccountTransactionRunner = <T>(
  accountId: string,
  operation: (client: PoolClient) => Promise<T>,
) => Promise<T>;

export interface LearningRecord {
  recordId: string;
  kind: LearningKind;
  status: LearningStatus;
  title: string;
  content: string;
  sourceType: string;
  sourceName: string;
  sourceSha256: string;
  confidence: number;
  version: number;
  supersedesId: string | null;
  createdByDeviceId: string;
  reviewedByDeviceId: string | null;
  createdAt: string;
  updatedAt: string;
  category: string;
  deletedAt: string | null;
}

export interface RegisteredDevice {
  deviceId: string;
  label: string;
  createdAt: string;
  lastSeenAt: string | null;
  revokedAt: string | null;
}

export interface ApprovedKnowledge {
  recordId: string;
  title: string;
  content: string;
  sourceName: string;
  sourceSha256: string;
  confidence: number;
  version: number;
  kind?: LearningKind;
  category?: string;
}

// Device authentication establishes no operator ownership. Only constant
// compatibility fields are safe to serialize across an account.
export interface LearningSnapshot {
  records: [];
  devices: [];
  events: [];
  feedback: [];
  interactions: [];
}

export interface CreateLearningInput {
  kind: LearningKind;
  title: string;
  content: string;
  sourceName: string;
  uploaded?: boolean;
  category?: string;
  confidence: number;
  supersedesId?: string;
}

export interface BrainInteractionInput {
  prompt: string;
  answer: string;
  provider: string;
  model: string;
  requestId?: string;
}

export function isUuid(value: unknown): value is string {
  return typeof value === 'string' && UUID_PATTERN.test(value);
}

function requiredText(value: unknown, label: string, maximum: number): string {
  if (typeof value !== 'string') throw new LearningRequestError(`${label} is required.`, 400);
  const clean = value.trim();
  if (!clean || clean.length > maximum) {
    throw new LearningRequestError(`${label} must contain between 1 and ${maximum} characters.`, 400);
  }
  return clean;
}

function requireDeviceCredential(credential: DeviceCredential): void {
  if (typeof credential.deviceToken !== 'string' || !isUuid(credential.deviceId) || !DEVICE_TOKEN_PATTERN.test(credential.deviceToken)) {
    throw new LearningRequestError('A registered device credential is required.', 401);
  }
}

function tokenHash(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

export async function authenticateDevice(
  client: PoolClient,
  credential: DeviceCredential,
): Promise<void> {
  credential.recheck?.();
  requireDeviceCredential(credential);
  const result = await client.query(
    `UPDATE fx1_devices
       SET last_seen_at = now()
     WHERE account_id = $1 AND device_id = $2
       AND credential_hash = $3 AND revoked_at IS NULL
       AND ((to_jsonb(fx1_devices)->>'enrollment_expires_at')::timestamptz IS NULL
            OR (to_jsonb(fx1_devices)->>'enrollment_expires_at')::timestamptz > clock_timestamp())
       AND EXISTS (
         SELECT 1 FROM fx1_accounts a WHERE a.account_id = $1
           AND (to_jsonb(a)->>'heart_owner_id' IS NULL OR to_jsonb(a)->>'heart_owner_id' = $4)
       )
     RETURNING device_id`,
    [credential.accountId, credential.deviceId, tokenHash(credential.deviceToken), configuredOwner(credential.accountId)],
  );
  credential.recheck?.();
  if (!result.rowCount) throw new LearningRequestError('Registered device is invalid or revoked.', 401);
}

export function appendEvent(
  client: PoolClient,
  accountId: string,
  deviceId: string | null,
  action: string,
  detail: Record<string, unknown> = {},
  recordId: string | null = null,
): Promise<unknown> {
  return client.query(
    `INSERT INTO fx1_learning_events
       (account_id, event_id, device_id, record_id, action, detail)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
    [accountId, crypto.randomUUID(), deviceId, recordId, action, JSON.stringify(detail)],
  );
}

function mapRecord(row: Record<string, unknown>): LearningRecord {
  return {
    recordId: String(row.record_id),
    kind: row.kind as LearningKind,
    status: row.status as LearningStatus,
    title: String(row.title),
    content: String(row.content),
    sourceType: String(row.source_type),
    sourceName: String(row.source_name),
    sourceSha256: String(row.source_sha256).trim(),
    confidence: Number(row.confidence),
    version: Number(row.version),
    supersedesId: row.supersedes_id ? String(row.supersedes_id) : null,
    createdByDeviceId: String(row.created_by_device_id),
    reviewedByDeviceId: row.reviewed_by_device_id ? String(row.reviewed_by_device_id) : null,
    createdAt: new Date(String(row.created_at)).toISOString(),
    updatedAt: new Date(String(row.updated_at)).toISOString(),
    category: String(row.category ?? 'general'),
    deletedAt: row.deleted_at ? new Date(String(row.deleted_at)).toISOString() : null,
  };
}

function rejectSensitive(...fields: string[]) {
  const sensitive = /-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer\s+\S+|\b(?:password|api[_-]?key|deviceToken|access_token)\s*["']?\s*[:=]|\bsk-[\w-]{16,}|file:\/\/|(?:\/home\/|\/Users\/|[a-z]:\\Users\\)/i;
  if (fields.some(text => sensitive.test(text))) {
    throw new LearningRequestError('Sensitive learning material is not accepted.', 400);
  }
}

function validateCreateInput(input: CreateLearningInput): {
  kind: LearningKind;
  title: string;
  content: string;
  sourceName: string;
  sourceType: string;
  confidence: number;
  supersedesId: string | null;
  category: string;
} {
  if (!['lesson', 'correction', 'observation', 'instruction'].includes(input.kind)) {
    throw new LearningRequestError('Unsupported learning record type.', 400);
  }
  if (typeof input.confidence !== 'number' || !Number.isFinite(input.confidence) ||
      input.confidence < 0 || input.confidence > 1) {
    throw new LearningRequestError('Confidence must be a number from 0 to 1.', 400);
  }
  const content = requiredText(input.content, 'Content', MAX_LEARNING_CONTENT);
  const title = requiredText(input.title, 'Title', 160);
  const sourceName = requiredText(input.sourceName, 'Source name', 255);
  rejectSensitive(content, title, sourceName);
  const supersedesId = input.supersedesId ? requiredText(input.supersedesId, 'Version reference', 36) : null;
  if (supersedesId && !isUuid(supersedesId)) {
    throw new LearningRequestError('Version reference is invalid.', 400);
  }
  if (supersedesId && input.kind !== 'correction') {
    throw new LearningRequestError('Only a correction can create a revised knowledge version.', 400);
  }
  const sourceType = input.kind === 'lesson'
    ? input.uploaded ? 'uploaded_text' : 'owner_lesson'
    : input.kind === 'correction' ? 'answer_correction'
      : input.kind === 'instruction' ? 'owner_instruction' : 'manual_observation';
  const category = input.category?.trim().toLowerCase() ?? 'general';
  if (!/^[a-z0-9][a-z0-9 _-]{0,39}$/.test(category)) {
    throw new LearningRequestError('Category must use 1 to 40 letters, numbers, spaces, underscores, or hyphens.', 400);
  }
  return {
    kind: input.kind,
    title,
    content,
    sourceName,
    sourceType,
    confidence: input.confidence,
    category,
    supersedesId,
  };
}

async function insertLearningRecord(
  client: PoolClient,
  credential: DeviceCredential,
  input: ReturnType<typeof validateCreateInput>,
): Promise<LearningRecord> {
  let version = 1;
  let kind = input.kind;
  let sourceType = input.sourceType;
  if (input.supersedesId) {
    version = await nextLearningVersion(client, credential.accountId, input.supersedesId);
    // A correction is the transport type for every revision, but it must not
    // erase the semantic purpose of an instruction in its approved ancestry.
    const purpose = await client.query(
      `WITH RECURSIVE ancestors AS (
         SELECT record_id, supersedes_id, kind
           FROM fx1_learning_records
          WHERE account_id = $1 AND record_id = $2 AND status = 'approved'
         UNION
         SELECT parent.record_id, parent.supersedes_id, parent.kind
           FROM fx1_learning_records parent
           JOIN ancestors child ON child.supersedes_id = parent.record_id
          WHERE parent.account_id = $1 AND parent.status = 'approved'
       )
       SELECT EXISTS (SELECT 1 FROM ancestors WHERE kind = 'instruction') AS persistent_instruction`,
      [credential.accountId, input.supersedesId],
    );
    if (purpose.rows[0]?.persistent_instruction === true) {
      kind = 'instruction';
      sourceType = 'owner_instruction';
    }
  }

  const recordId = crypto.randomUUID();
  const sourceSha256 = crypto.createHash('sha256').update(input.content, 'utf8').digest('hex');
  const hasCategory = input.category !== 'general';
  const result = await client.query(
    `INSERT INTO fx1_learning_records
       (account_id, record_id, kind, status, title, content, source_type, source_name,
        source_sha256, confidence, version, supersedes_id, created_by_device_id${hasCategory ? ', category' : ''})
     VALUES ($1, $2, $3, 'proposed', $4, $5, $6, $7, $8, $9, $10, $11, $12${hasCategory ? ', $13' : ''})
     RETURNING *`,
    [
      credential.accountId, recordId, kind, input.title, input.content,
      sourceType, input.sourceName, sourceSha256, input.confidence,
      version, input.supersedesId, credential.deviceId,
      ...(hasCategory ? [input.category] : []),
    ],
  );
  await appendEvent(client, credential.accountId, credential.deviceId, 'knowledge.proposed', {
    kind,
    sourceType,
    confidence: input.confidence,
    version,
  }, recordId);
  return mapRecord(result.rows[0]);
}

export async function nextLearningVersion(
  client: Pick<PoolClient, 'query'>,
  accountId: string,
  supersedesId: string,
): Promise<number> {
  const previous = await client.query(
    `SELECT version, status
       FROM fx1_learning_records
      WHERE account_id = $1 AND record_id = $2
        AND (to_jsonb(fx1_learning_records)->>'deleted_at') IS NULL
      FOR UPDATE`,
    [accountId, supersedesId],
  );
  if (!previous.rowCount || previous.rows[0].status !== 'approved') {
    throw new LearningRequestError('Only existing approved knowledge can be revised.', 409);
  }
  // Ignore deleted proposals when checking for an existing correction, but
  // follow approved descendants through tombstones to prevent stale branching.
  const existingRevision = await client.query(
    `WITH RECURSIVE descendants AS (
       SELECT record_id, supersedes_id, status,
              to_jsonb(fx1_learning_records)->>'deleted_at' AS deleted_at
         FROM fx1_learning_records
        WHERE account_id = $1 AND supersedes_id = $2
       UNION
       SELECT child.record_id, child.supersedes_id, child.status,
              to_jsonb(child)->>'deleted_at' AS deleted_at
         FROM fx1_learning_records child
         JOIN descendants parent ON child.supersedes_id = parent.record_id
        WHERE child.account_id = $1
     )
     SELECT 1 FROM descendants
      WHERE deleted_at IS NULL AND status IN ('proposed', 'approved')
      LIMIT 1`,
    [accountId, supersedesId],
  );
  if (existingRevision.rowCount) {
    throw new LearningRequestError('This approved version already has a proposed or active approved correction.', 409);
  }
  return Number(previous.rows[0].version) + 1;
}

export async function revokeDevice(
  credential: DeviceCredential,
  targetDeviceId: string,
): Promise<void> {
  if (!isUuid(targetDeviceId)) throw new LearningRequestError('Device identifier is invalid.', 400);
  await withAccountTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential);
    const result = await client.query(
      `UPDATE fx1_devices SET revoked_at = now()
        WHERE account_id = $1 AND device_id = $2 AND revoked_at IS NULL
        RETURNING device_id`,
      [credential.accountId, targetDeviceId],
    );
    if (!result.rowCount) throw new LearningRequestError('Active device not found.', 404);
    await appendEvent(client, credential.accountId, credential.deviceId, 'device.revoked', {
      targetDeviceId,
    });
    credential.recheck?.();
  });
}

export async function createLearningRecord(
  credential: DeviceCredential,
  input: CreateLearningInput,
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<LearningRecord> {
  const validated = validateCreateInput(input);
  return runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential);
    const record = await insertLearningRecord(client, credential, validated);
    credential.recheck?.();
    return record;
  });
}

export async function reviewLearningRecord(
  credential: DeviceCredential,
  recordId: string,
  decision: 'approve' | 'reject',
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<LearningRecord> {
  if (!isUuid(recordId) || !['approve', 'reject'].includes(decision)) {
    throw new LearningRequestError('Knowledge review request is invalid.', 400);
  }
  return runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential);
    const status: LearningStatus = decision === 'approve' ? 'approved' : 'rejected';
    const result = await client.query(
      `UPDATE fx1_learning_records
          SET status = $3, reviewed_by_device_id = $4, updated_at = now()
        WHERE account_id = $1 AND record_id = $2 AND status = 'proposed'
          AND (to_jsonb(fx1_learning_records)->>'deleted_at') IS NULL
          AND (supersedes_id IS NULL OR EXISTS (
            SELECT 1 FROM fx1_learning_records parent
             WHERE parent.account_id = $1 AND parent.record_id = fx1_learning_records.supersedes_id
               AND parent.status = 'approved' AND (to_jsonb(parent)->>'deleted_at') IS NULL
             FOR UPDATE
          ))
        RETURNING *`,
      [credential.accountId, recordId, status, credential.deviceId],
    );
    if (!result.rowCount) throw new LearningRequestError('Proposed knowledge is unavailable or already reviewed.', 409);
    const record = mapRecord(result.rows[0]);
    await appendEvent(client, credential.accountId, credential.deviceId,
      decision === 'approve' ? 'knowledge.approved' : 'knowledge.rejected', {
      version: record.version,
    }, recordId);
    credential.recheck?.();
    return record;
  });
}

export async function submitFeedback(params: {
  credential: DeviceCredential;
  category: 'helpful' | 'incorrect' | 'incomplete';
  note: string;
  correction?: CreateLearningInput;
}): Promise<{ feedbackId: string; correction: LearningRecord | null }> {
  if (!['helpful', 'incorrect', 'incomplete'].includes(params.category)) {
    throw new LearningRequestError('Feedback category is invalid.', 400);
  }
  const note = requiredText(params.note, 'Feedback', 4_000);
  rejectSensitive(note);
  if (params.correction && !['incorrect', 'incomplete'].includes(params.category)) {
    throw new LearningRequestError('A correction requires incorrect or incomplete feedback.', 400);
  }
  const correctionInput = params.correction
    ? validateCreateInput({ ...params.correction, kind: 'correction' })
    : null;

  return withAccountTransaction(params.credential.accountId, async (client) => {
    await authenticateDevice(client, params.credential);
    const correction = correctionInput
      ? await insertLearningRecord(client, params.credential, correctionInput)
      : null;
    const feedbackId = crypto.randomUUID();
    await client.query(
      `INSERT INTO fx1_learning_feedback
         (account_id, feedback_id, device_id, category, note, correction_record_id)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [params.credential.accountId, feedbackId, params.credential.deviceId, params.category, note, correction?.recordId || null],
    );
    await appendEvent(client, params.credential.accountId, params.credential.deviceId, 'feedback.submitted', {
      category: params.category,
      hasCorrection: Boolean(correction),
    }, correction?.recordId || null);
    params.credential.recheck?.();
    return { feedbackId, correction };
  });
}

export async function loadLearningSnapshot(
  credential: DeviceCredential,
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<LearningSnapshot> {
  return runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential);
    return { records: [], devices: [], events: [], feedback: [], interactions: [] };
  });
}

export async function loadApprovedKnowledge(
  credential: DeviceCredential,
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<ApprovedKnowledge[]> {
  return runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential);
    // 001 has no tombstone column. On 002 use the native predicate;
    // never retry a failed read with a weaker query.
    const schema = await client.query(`SELECT EXISTS (
      SELECT FROM pg_catalog.pg_attribute
      WHERE attrelid = 'fx1_learning_records'::regclass AND attname = 'deleted_at'
        AND attnum > 0 AND NOT attisdropped
    ) AS tombstones`);
    const deletionGuard = schema.rows[0]?.tombstones === false
      ? "(to_jsonb(fx1_learning_records)->>'deleted_at') IS NULL"
      : 'deleted_at IS NULL';
    // Follow approved ancestry through deleted tombstones. A deleted middle
    // revision must never make an older approved predecessor reappear.
    const selectColumns = `record_id, title, content, source_name, source_sha256, confidence, version,
              COALESCE(to_jsonb(fx1_learning_records)->>'category', 'general') AS category, updated_at`;
    const retrieval = await client.query(
      `${approvedLineage}
       , instructions AS (
         SELECT ${selectColumns}, 'instruction'::text AS kind, 'instruction'::text AS retrieval_bucket
           FROM fx1_learning_records
          WHERE account_id = $1 AND status = 'approved'
            AND record_id IN (SELECT record_id FROM approved_lineage WHERE is_instruction)
            AND ${deletionGuard}
            AND NOT EXISTS (SELECT 1 FROM superseded WHERE superseded.record_id = fx1_learning_records.record_id)
          ORDER BY updated_at DESC, record_id LIMIT 10
       ), reference_items AS (
         SELECT ${selectColumns}, kind, 'reference'::text AS retrieval_bucket
           FROM fx1_learning_records
          WHERE account_id = $1 AND status = 'approved'
            AND record_id IN (SELECT record_id FROM approved_lineage WHERE NOT is_instruction)
            AND ${deletionGuard}
            AND NOT EXISTS (SELECT 1 FROM superseded WHERE superseded.record_id = fx1_learning_records.record_id)
          ORDER BY updated_at DESC, record_id LIMIT 20
       )
       SELECT * FROM instructions
       UNION ALL
       SELECT * FROM reference_items
       ORDER BY retrieval_bucket, updated_at DESC, record_id`,
      [credential.accountId],
    );
    const mapRows = (rows: Array<Record<string, unknown>>, limit: number): ApprovedKnowledge[] => {
      let remaining = limit;
      const items: ApprovedKnowledge[] = [];
      for (const row of rows) {
        if (remaining <= 0) break;
        const content = String(row.content).slice(0, remaining);
        remaining -= content.length;
        items.push({
          recordId: String(row.record_id),
          title: String(row.title),
          content,
          sourceName: String(row.source_name),
          sourceSha256: String(row.source_sha256).trim(),
          confidence: Number(row.confidence),
          version: Number(row.version),
          kind: row.kind as LearningKind,
          category: String(row.category ?? 'general'),
        });
      }
      return items;
    };
    // Owner instructions have their own bounded retrieval budget and cannot be
    // displaced by reference notes filling the reference window.
    const items = [
      ...mapRows(retrieval.rows.filter((row) => row.retrieval_bucket === 'instruction'), 8_000),
      ...mapRows(retrieval.rows.filter((row) => row.retrieval_bucket === 'reference'), 16_000),
    ];
    credential.recheck?.();
    return items;
  });
}

export async function deleteLearningRecord(
  credential: DeviceCredential,
  recordId: string,
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<void> {
  if (!isUuid(recordId)) throw new LearningRequestError('Knowledge record identifier is invalid.', 400);
  await runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential);
    const result = await client.query(
      `UPDATE fx1_learning_records
          SET title = '[deleted]', content = '[deleted]', source_name = '[deleted]',
              deleted_at = now(), updated_at = now()
        WHERE account_id = $1 AND record_id = $2 AND deleted_at IS NULL
        RETURNING source_sha256`,
      [credential.accountId, recordId],
    );
    if (!result.rowCount) throw new LearningRequestError('Knowledge record was not found or is already deleted.', 404);
    await appendEvent(client, credential.accountId, credential.deviceId, 'knowledge.deleted', {
      recordId,
      sourceSha256: String(result.rows[0].source_sha256).trim(),
    }, recordId);
    credential.recheck?.();
  });
}

export async function saveBrainInteraction(
  credential: DeviceCredential,
  interaction: BrainInteractionInput,
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<string> {
  const prompt = requiredText(interaction.prompt, 'Prompt', 12_000);
  const answer = requiredText(interaction.answer, 'Answer', 32_000);
  const provider = requiredText(interaction.provider, 'Provider', 80);
  const model = requiredText(interaction.model, 'Model', 120);
  return runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential);
    const interactionId = crypto.randomUUID();
    await client.query(
      `INSERT INTO fx1_brain_interactions
         (account_id, interaction_id, device_id, prompt, answer, provider, model)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [credential.accountId, interactionId, credential.deviceId, prompt, answer, provider, model],
    );
    await appendEvent(client, credential.accountId, credential.deviceId, 'brain.query', {
      ...(interaction.requestId ? { requestId: requiredText(interaction.requestId, 'Request ID', 64) } : {}),
      provider,
      model,
      promptSha256: crypto.createHash('sha256').update(prompt, 'utf8').digest('hex'),
    });
    credential.recheck?.();
    return interactionId;
  });
}

export function isNeonUnavailable(error: unknown): boolean {
  return error instanceof NeonStoreUnavailableError;
}
