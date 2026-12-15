import crypto from 'node:crypto';
import type { PoolClient } from 'pg';
import { NeonStoreUnavailableError, withAccountTransaction } from './neonStore.ts';
import {
  deviceProfileAllows,
  issueDeviceToken,
  isDeviceProfile,
  permissionsForDeviceProfile,
  type DevicePermission,
  type DeviceProfile,
} from './deviceIdentity.ts';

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
  profile: DeviceProfile | 'legacy';
  permissions: DevicePermission[];
  expiresAt: string;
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
  kind: LearningKind;
  category: string;
}

export interface LearningSnapshot {
  records: LearningRecord[];
  devices: RegisteredDevice[];
  events: Array<{ eventId: string; action: string; detail: Record<string, unknown>; createdAt: string }>;
  feedback: Array<{ feedbackId: string; category: string; note: string; correctionRecordId: string | null; createdAt: string }>;
  interactions: Array<{ interactionId: string; prompt: string; answer: string; provider: string; model: string; createdAt: string }>;
  metrics: {
    proposed: number;
    approved: number;
    rejected: number;
    corrections: number;
    observations: number;
    feedbackCount: number;
  };
}

export interface CreateLearningInput {
  kind: LearningKind;
  title: string;
  content: string;
  sourceName: string;
  uploaded?: boolean;
  confidence: number;
  category?: string;
  supersedesId?: string;
}

export interface BrainInteractionInput {
  prompt: string;
  answer: string;
  provider: string;
  model: string;
  requestId?: string;
}

function isUuid(value: string): boolean {
  return UUID_PATTERN.test(value);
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
  if (!isUuid(credential.deviceId) || !DEVICE_TOKEN_PATTERN.test(credential.deviceToken)) {
    throw new LearningRequestError('A registered device credential is required.', 401);
  }
}

function tokenHash(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

async function authenticateDevice(
  client: PoolClient,
  credential: DeviceCredential,
  permission: DevicePermission,
): Promise<void> {
  requireDeviceCredential(credential);
  const result = await client.query(
    `UPDATE fx1_devices
       SET last_seen_at = now()
     WHERE account_id = $1 AND device_id = $2
       AND credential_hash = $3 AND revoked_at IS NULL AND expires_at > now()
     RETURNING profile`,
    [credential.accountId, credential.deviceId, tokenHash(credential.deviceToken)],
  );
  if (!result.rowCount) throw new LearningRequestError('Registered device is invalid or revoked.', 401);
  if (!deviceProfileAllows(result.rows[0].profile, permission)) {
    throw new LearningRequestError('Device profile does not allow this operation.', 403);
  }
}

function appendEvent(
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

function validateCreateInput(input: CreateLearningInput): {
  kind: LearningKind;
  title: string;
  content: string;
  sourceName: string;
  sourceType: string;
  confidence: number;
  category: string;
  supersedesId: string | null;
} {
  if (!['lesson', 'correction', 'observation', 'instruction'].includes(input.kind)) {
    throw new LearningRequestError('Unsupported learning record type.', 400);
  }
  if (typeof input.confidence !== 'number' || !Number.isFinite(input.confidence) ||
      input.confidence < 0 || input.confidence > 1) {
    throw new LearningRequestError('Confidence must be a number from 0 to 1.', 400);
  }
  const content = requiredText(input.content, 'Content', MAX_LEARNING_CONTENT);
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
  const category = typeof input.category === 'string' ? input.category.trim().toLowerCase() : 'general';
  if (!/^[a-z0-9][a-z0-9 _-]{0,39}$/.test(category)) {
    throw new LearningRequestError('Category must use 1 to 40 letters, numbers, spaces, underscores, or hyphens.', 400);
  }
  return {
    kind: input.kind,
    title: requiredText(input.title, 'Title', 160),
    content,
    sourceName: requiredText(input.sourceName, 'Source name', 255),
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
  if (input.supersedesId) {
    version = await nextLearningVersion(client, credential.accountId, input.supersedesId);
  }

  const recordId = crypto.randomUUID();
  const sourceSha256 = crypto.createHash('sha256').update(input.content, 'utf8').digest('hex');
  const result = await client.query(
    `INSERT INTO fx1_learning_records
       (account_id, record_id, kind, status, title, content, source_type, source_name,
        source_sha256, confidence, version, supersedes_id, created_by_device_id, category)
     VALUES ($1, $2, $3, 'proposed', $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
     RETURNING *`,
    [
      credential.accountId, recordId, input.kind, input.title, input.content,
      input.sourceType, input.sourceName, sourceSha256, input.confidence,
      version, input.supersedesId, credential.deviceId, input.category,
    ],
  );
  await appendEvent(client, credential.accountId, credential.deviceId, 'knowledge.proposed', {
    kind: input.kind,
    sourceType: input.sourceType,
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
      WHERE account_id = $1 AND record_id = $2 AND deleted_at IS NULL
      FOR UPDATE`,
    [accountId, supersedesId],
  );
  if (!previous.rowCount || previous.rows[0].status !== 'approved') {
    throw new LearningRequestError('Only existing approved knowledge can be revised.', 409);
  }
  const existingRevision = await client.query(
    `SELECT 1
       FROM fx1_learning_records
      WHERE account_id = $1 AND supersedes_id = $2
      LIMIT 1`,
    [accountId, supersedesId],
  );
  if (existingRevision.rowCount) {
    throw new LearningRequestError('This approved version already has a proposed or saved correction.', 409);
  }
  return Number(previous.rows[0].version) + 1;
}

const DEVICE_CREDENTIAL_TTL_MS = 90 * 24 * 60 * 60 * 1000;
const ACCOUNT_ID_PATTERN = /^fx1_[a-f0-9]{64}$/;

function mapRegisteredDevice(row: Record<string, unknown>): RegisteredDevice {
  const profile = isDeviceProfile(row.profile) ? row.profile : 'legacy';
  return {
    deviceId: String(row.device_id),
    label: String(row.label),
    profile,
    permissions: isDeviceProfile(profile) ? [...permissionsForDeviceProfile(profile)] : [],
    expiresAt: new Date(String(row.expires_at)).toISOString(),
    createdAt: new Date(String(row.created_at)).toISOString(),
    lastSeenAt: row.last_seen_at ? new Date(String(row.last_seen_at)).toISOString() : null,
    revokedAt: row.revoked_at ? new Date(String(row.revoked_at)).toISOString() : null,
  };
}

export async function enrollDevice(params: {
  accountId: string;
  label: string;
  profile: DeviceProfile;
  authorizedByOperatorId: string;
}, runTransaction: AccountTransactionRunner = withAccountTransaction): Promise<{
  device: RegisteredDevice;
  deviceToken: string;
}> {
  if (!ACCOUNT_ID_PATTERN.test(params.accountId) || !isDeviceProfile(params.profile)) {
    throw new LearningRequestError('Device enrollment details are invalid.', 400);
  }
  const label = requiredText(params.label, 'Device name', 80);
  const deviceId = crypto.randomUUID();
  const deviceToken = issueDeviceToken();
  const expiresAt = new Date(Date.now() + DEVICE_CREDENTIAL_TTL_MS).toISOString();
  const device = await runTransaction(params.accountId, async (client) => {
    const created = await client.query(
      `INSERT INTO fx1_devices (account_id, device_id, label, credential_hash, profile, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING device_id, label, profile, expires_at, created_at, last_seen_at, revoked_at`,
      [params.accountId, deviceId, label, tokenHash(deviceToken), params.profile, expiresAt],
    );
    await appendEvent(client, params.accountId, deviceId, 'device.enrolled', {
      profile: params.profile,
      authorizedByOperatorId: requiredText(params.authorizedByOperatorId, 'Administrator', 128),
      expiresAt,
    });
    return mapRegisteredDevice(created.rows[0]);
  });
  return { device, deviceToken };
}

export async function loadAccountDevices(
  accountId: string,
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<RegisteredDevice[]> {
  if (!ACCOUNT_ID_PATTERN.test(accountId)) {
    throw new LearningRequestError('Account identifier is invalid.', 400);
  }
  return runTransaction(accountId, async (client) => {
    const result = await client.query(
      `SELECT device_id, label, profile, expires_at, created_at, last_seen_at, revoked_at
         FROM fx1_devices WHERE account_id = $1
        ORDER BY created_at DESC LIMIT 100`,
      [accountId],
    );
    return result.rows.map(mapRegisteredDevice);
  });
}

export async function rotateDeviceToken(params: {
  accountId: string;
  deviceId: string;
  authorizedByOperatorId: string;
}, runTransaction: AccountTransactionRunner = withAccountTransaction): Promise<{
  device: RegisteredDevice;
  deviceToken: string;
}> {
  if (!ACCOUNT_ID_PATTERN.test(params.accountId) || !isUuid(params.deviceId)) {
    throw new LearningRequestError('Device rotation request is invalid.', 400);
  }
  const deviceToken = issueDeviceToken();
  const expiresAt = new Date(Date.now() + DEVICE_CREDENTIAL_TTL_MS).toISOString();
  const device = await runTransaction(params.accountId, async (client) => {
    const result = await client.query(
      `UPDATE fx1_devices
          SET credential_hash = $3, expires_at = $4, last_seen_at = NULL
        WHERE account_id = $1 AND device_id = $2 AND revoked_at IS NULL
        RETURNING device_id, label, profile, expires_at, created_at, last_seen_at, revoked_at`,
      [params.accountId, params.deviceId, tokenHash(deviceToken), expiresAt],
    );
    if (!result.rowCount) throw new LearningRequestError('Active device not found.', 404);
    await appendEvent(client, params.accountId, params.deviceId, 'device.token_rotated', {
      authorizedByOperatorId: requiredText(params.authorizedByOperatorId, 'Administrator', 128),
      expiresAt,
    });
    return mapRegisteredDevice(result.rows[0]);
  });
  return { device, deviceToken };
}

export async function revokeDevice(params: {
  accountId: string;
  deviceId: string;
  authorizedByOperatorId: string;
}, runTransaction: AccountTransactionRunner = withAccountTransaction): Promise<void> {
  if (!ACCOUNT_ID_PATTERN.test(params.accountId) || !isUuid(params.deviceId)) {
    throw new LearningRequestError('Device revocation request is invalid.', 400);
  }
  await runTransaction(params.accountId, async (client) => {
    const result = await client.query(
      `UPDATE fx1_devices SET revoked_at = now()
        WHERE account_id = $1 AND device_id = $2 AND revoked_at IS NULL
        RETURNING device_id`,
      [params.accountId, params.deviceId],
    );
    if (!result.rowCount) throw new LearningRequestError('Active device not found.', 404);
    await appendEvent(client, params.accountId, params.deviceId, 'device.revoked', {
      authorizedByOperatorId: requiredText(params.authorizedByOperatorId, 'Administrator', 128),
    });
  });
}

export async function createLearningRecord(
  credential: DeviceCredential,
  input: CreateLearningInput,
): Promise<LearningRecord> {
  const validated = validateCreateInput(input);
  return withAccountTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential, validated.kind === 'correction' ? 'learning:correct' : 'learning:propose');
    return insertLearningRecord(client, credential, validated);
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
    await authenticateDevice(client, credential, 'learning:review');
    const status: LearningStatus = decision === 'approve' ? 'approved' : 'rejected';
    const result = await client.query(
      `UPDATE fx1_learning_records
          SET status = $3, reviewed_by_device_id = $4, updated_at = now()
        WHERE account_id = $1 AND record_id = $2 AND status = 'proposed' AND deleted_at IS NULL
        RETURNING *`,
      [credential.accountId, recordId, status, credential.deviceId],
    );
    if (!result.rowCount) throw new LearningRequestError('Proposed knowledge is unavailable or already reviewed.', 409);
    const record = mapRecord(result.rows[0]);
    await appendEvent(client, credential.accountId, credential.deviceId,
      decision === 'approve' ? 'knowledge.approved' : 'knowledge.rejected', {
      version: record.version,
    }, recordId);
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
  if (params.correction && !['incorrect', 'incomplete'].includes(params.category)) {
    throw new LearningRequestError('A correction requires incorrect or incomplete feedback.', 400);
  }
  const correctionInput = params.correction
    ? validateCreateInput({ ...params.correction, kind: 'correction' })
    : null;

  return withAccountTransaction(params.credential.accountId, async (client) => {
    await authenticateDevice(client, params.credential, correctionInput ? 'learning:correct' : 'learning:propose');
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
    return { feedbackId, correction };
  });
}

export async function loadLearningSnapshot(
  credential: DeviceCredential,
): Promise<LearningSnapshot> {
  return withAccountTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential, 'learning:read');
    const records = await client.query(
      `SELECT * FROM fx1_learning_records
        WHERE account_id = $1 AND deleted_at IS NULL ORDER BY updated_at DESC LIMIT 100`,
      [credential.accountId],
    );
    const devices = await client.query(
      `SELECT device_id, label, profile, expires_at, created_at, last_seen_at, revoked_at
         FROM fx1_devices WHERE account_id = $1
        ORDER BY created_at DESC LIMIT 100`,
      [credential.accountId],
    );
    const events = await client.query(
      `SELECT event_id, action, detail, created_at FROM fx1_learning_events
        WHERE account_id = $1 ORDER BY created_at DESC LIMIT 100`,
      [credential.accountId],
    );
    const feedback = await client.query(
      `SELECT feedback_id, category, note, correction_record_id, created_at
         FROM fx1_learning_feedback WHERE account_id = $1
        ORDER BY created_at DESC LIMIT 100`,
      [credential.accountId],
    );
    const interactions = await client.query(
      `SELECT interaction_id, prompt, answer, provider, model, created_at
         FROM fx1_brain_interactions WHERE account_id = $1
        ORDER BY created_at DESC LIMIT 20`,
      [credential.accountId],
    );
    const metrics = await client.query(
      `SELECT
           count(*) FILTER (WHERE status = 'proposed' AND deleted_at IS NULL)::int AS proposed,
           count(*) FILTER (WHERE status = 'approved' AND deleted_at IS NULL)::int AS approved,
           count(*) FILTER (WHERE status = 'rejected' AND deleted_at IS NULL)::int AS rejected,
           count(*) FILTER (WHERE kind = 'correction' AND deleted_at IS NULL)::int AS corrections,
           count(*) FILTER (WHERE kind = 'observation' AND deleted_at IS NULL)::int AS observations,
           (SELECT count(*)::int FROM fx1_learning_feedback WHERE account_id = $1) AS feedback_count
         FROM fx1_learning_records WHERE account_id = $1`,
        [credential.accountId],
    );
    return {
      records: records.rows.map(mapRecord),
      devices: devices.rows.map(mapRegisteredDevice),
      events: events.rows.map((row) => ({
        eventId: String(row.event_id),
        action: String(row.action),
        detail: (row.detail && typeof row.detail === 'object' ? row.detail : {}) as Record<string, unknown>,
        createdAt: new Date(String(row.created_at)).toISOString(),
      })),
      feedback: feedback.rows.map((row) => ({
        feedbackId: String(row.feedback_id),
        category: String(row.category),
        note: String(row.note),
        correctionRecordId: row.correction_record_id ? String(row.correction_record_id) : null,
        createdAt: new Date(String(row.created_at)).toISOString(),
      })),
      interactions: interactions.rows.map((row) => ({
        interactionId: String(row.interaction_id),
        prompt: String(row.prompt),
        answer: String(row.answer),
        provider: String(row.provider),
        model: String(row.model),
        createdAt: new Date(String(row.created_at)).toISOString(),
      })),
      metrics: {
        proposed: Number(metrics.rows[0].proposed),
        approved: Number(metrics.rows[0].approved),
        rejected: Number(metrics.rows[0].rejected),
        corrections: Number(metrics.rows[0].corrections),
        observations: Number(metrics.rows[0].observations),
        feedbackCount: Number(metrics.rows[0].feedback_count),
      },
    };
  });
}

export async function loadApprovedKnowledge(
  credential: DeviceCredential,
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<ApprovedKnowledge[]> {
  return runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential, 'learning:read');
    const result = await client.query(
      `SELECT record_id, title, content, source_name, source_sha256, confidence, version, kind, category
         FROM fx1_learning_records
        WHERE account_id = $1 AND status = 'approved' AND deleted_at IS NULL
          AND NOT EXISTS (
            SELECT 1 FROM fx1_learning_records AS successor
             WHERE successor.account_id = fx1_learning_records.account_id
               AND successor.supersedes_id = fx1_learning_records.record_id
               AND successor.status = 'approved'
               AND successor.deleted_at IS NULL
          )
        ORDER BY updated_at DESC LIMIT 20`,
      [credential.accountId],
    );
    let remaining = 16_000;
    const items: ApprovedKnowledge[] = [];
    for (const row of result.rows) {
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
  });
}

export async function deleteLearningRecord(
  credential: DeviceCredential,
  recordId: string,
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<void> {
  if (!isUuid(recordId)) throw new LearningRequestError('Knowledge record identifier is invalid.', 400);
  await runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential, 'learning:delete');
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
    await authenticateDevice(client, credential, 'brain:query');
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
    return interactionId;
  });
}

export function isNeonUnavailable(error: unknown): boolean {
  return error instanceof NeonStoreUnavailableError;
}
