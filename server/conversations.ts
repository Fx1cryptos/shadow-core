import crypto from 'node:crypto';
import type { PoolClient } from 'pg';
import { LearningRequestError, type AccountTransactionRunner, type DeviceCredential } from './learning.ts';
import { withAccountTransaction } from './neonStore.ts';

const ACCOUNT_ID_PATTERN = /^fx1_[a-f0-9]{64}$/;
const DEVICE_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const REQUEST_ID_PATTERN = DEVICE_ID_PATTERN;
const DEVICE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43,128}$/;
const MAX_PROMPT_LENGTH = 12_000;
const MAX_ANSWER_LENGTH = 32_000;
const MAX_HISTORY_MESSAGES = 12;
const MAX_HISTORY_CONTEXT_LENGTH = 10_000;
const PROCESSING_STALE_MS = 2 * 60 * 1000;

export type ConversationRole = 'user' | 'assistant';
export interface ConversationMessage {
  messageId: string;
  sequence: number;
  role: ConversationRole;
  content: string;
  deviceId: string;
  provider: string | null;
  model: string | null;
  createdAt: string;
}

export interface ConversationSummary {
  conversationId: string;
  title: string;
  status: 'active' | 'archived';
  createdAt: string;
  updatedAt: string;
  expiresAt: string | null;
}

export interface BrainResponsePayload {
  interactionId: string;
  requestId: string;
  conversationId: string;
  message: Record<string, unknown>;
}

export type BeginConversationRequestResult =
  | { state: 'started'; conversationId: string; history: Array<Pick<ConversationMessage, 'role' | 'content'>> }
  | { state: 'completed'; response: BrainResponsePayload }
  | { state: 'failed' };

function badRequest(message: string): never {
  throw new LearningRequestError(message, 400);
}

function requiredText(value: unknown, label: string, maximum: number): string {
  if (typeof value !== 'string') return badRequest(`${label} is required.`);
  const clean = value.trim();
  if (!clean || clean.length > maximum) return badRequest(`${label} must contain between 1 and ${maximum} characters.`);
  return clean;
}

function validateCredential(credential: DeviceCredential): void {
  if (!ACCOUNT_ID_PATTERN.test(credential.accountId) || !DEVICE_ID_PATTERN.test(credential.deviceId) ||
      !DEVICE_TOKEN_PATTERN.test(credential.deviceToken)) {
    throw new LearningRequestError('Registered device credentials are invalid or revoked.', 401);
  }
}

async function authenticateDevice(client: PoolClient, credential: DeviceCredential): Promise<void> {
  validateCredential(credential);
  const tokenHash = crypto.createHash('sha256').update(credential.deviceToken, 'utf8').digest('hex');
  const result = await client.query(
    `UPDATE fx1_devices SET last_seen_at = now()
      WHERE account_id = $1 AND device_id = $2 AND credential_hash = $3 AND revoked_at IS NULL
      RETURNING device_id`,
    [credential.accountId, credential.deviceId, tokenHash],
  );
  if (!result.rowCount) throw new LearningRequestError('Registered device credentials are invalid or revoked.', 401);
}

async function appendConversationEvent(
  client: PoolClient,
  credential: DeviceCredential,
  action: string,
  conversationId: string,
  detail: Record<string, unknown> = {},
): Promise<void> {
  await client.query(
    `INSERT INTO fx1_learning_events (account_id, event_id, device_id, action, detail)
     VALUES ($1, $2, $3, $4, $5::jsonb)`,
    [credential.accountId, crypto.randomUUID(), credential.deviceId, action,
      JSON.stringify({ conversationId, ...detail })],
  );
}

function validUuid(value: unknown): value is string {
  return typeof value === 'string' && DEVICE_ID_PATTERN.test(value);
}

function mapConversation(row: Record<string, unknown>): ConversationSummary {
  return {
    conversationId: String(row.conversation_id),
    title: String(row.title),
    status: row.status as ConversationSummary['status'],
    createdAt: new Date(String(row.created_at)).toISOString(),
    updatedAt: new Date(String(row.updated_at)).toISOString(),
    expiresAt: row.expires_at ? new Date(String(row.expires_at)).toISOString() : null,
  };
}

function mapMessage(row: Record<string, unknown>): ConversationMessage {
  return {
    messageId: String(row.message_id),
    sequence: Number(row.sequence),
    role: row.role as ConversationRole,
    content: String(row.content),
    deviceId: String(row.device_id),
    provider: row.provider ? String(row.provider) : null,
    model: row.model ? String(row.model) : null,
    createdAt: new Date(String(row.created_at)).toISOString(),
  };
}

async function lockConversation(
  client: PoolClient,
  accountId: string,
  conversationId: string,
): Promise<Record<string, unknown>> {
  const result = await client.query(
    `SELECT conversation_id, title, status, created_at, updated_at, expires_at
       FROM fx1_conversations
      WHERE account_id = $1 AND conversation_id = $2
      FOR UPDATE`,
    [accountId, conversationId],
  );
  if (!result.rowCount) throw new LearningRequestError('Conversation is unavailable.', 404);
  const row = result.rows[0];
  if (row.expires_at && Date.parse(String(row.expires_at)) <= Date.now()) {
    throw new LearningRequestError('Conversation has expired.', 410);
  }
  return row;
}

async function nextSequence(client: PoolClient, accountId: string, conversationId: string): Promise<number> {
  const result = await client.query(
    `SELECT COALESCE(MAX(sequence), 0) + 1 AS next_sequence
       FROM fx1_conversation_messages WHERE account_id = $1 AND conversation_id = $2`,
    [accountId, conversationId],
  );
  return Number(result.rows[0]?.next_sequence || 1);
}

export async function createConversation(
  credential: DeviceCredential,
  title: string | undefined,
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<ConversationSummary> {
  const cleanTitle = title === undefined ? 'New conversation' : requiredText(title, 'Title', 160);
  return runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential);
    const conversationId = crypto.randomUUID();
    const inserted = await client.query(
      `INSERT INTO fx1_conversations
         (account_id, conversation_id, title, status, created_by_device_id)
       VALUES ($1, $2, $3, 'active', $4)
       RETURNING conversation_id, title, status, created_at, updated_at, expires_at`,
      [credential.accountId, conversationId, cleanTitle, credential.deviceId],
    );
    await appendConversationEvent(client, credential, 'conversation.created', conversationId);
    return mapConversation(inserted.rows[0]);
  });
}

export async function listConversations(
  credential: DeviceCredential,
  params: {
    limit?: number;
    before?: { updatedAt: string; conversationId: string };
  } = {},
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<{ conversations: ConversationSummary[]; nextBefore: { updatedAt: string; conversationId: string } | null }> {
  const limit = params.limit ?? 25;
  if (!Number.isInteger(limit) || limit < 1 || limit > 50) badRequest('limit must be an integer from 1 to 50.');
  let beforeAt: string | null = null;
  let beforeId: string | null = null;
  if (params.before) {
    const date = Date.parse(params.before.updatedAt);
    if (!Number.isFinite(date) || !validUuid(params.before.conversationId)) badRequest('Pagination cursor is invalid.');
    beforeAt = new Date(date).toISOString();
    beforeId = params.before.conversationId;
  }
  return runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential);
    const result = await client.query(
      `SELECT conversation_id, title, status, created_at, updated_at, expires_at
         FROM fx1_conversations
        WHERE account_id = $1 AND ($2::timestamptz IS NULL OR (updated_at, conversation_id) < ($2::timestamptz, $3::uuid))
        ORDER BY updated_at DESC, conversation_id DESC LIMIT $4`,
      [credential.accountId, beforeAt, beforeId, limit + 1],
    );
    const hasMore = result.rows.length > limit;
    const conversations = result.rows.slice(0, limit).map(mapConversation);
    const last = conversations.at(-1);
    if (last) await appendConversationEvent(client, credential, 'conversation.listed', last.conversationId, { count: conversations.length });
    return {
      conversations,
      nextBefore: hasMore && last ? { updatedAt: last.updatedAt, conversationId: last.conversationId } : null,
    };
  });
}

export async function loadConversationHistory(
  credential: DeviceCredential,
  conversationId: string,
  params: { limit?: number; beforeSequence?: number } = {},
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<{ conversation: ConversationSummary; messages: ConversationMessage[]; nextBeforeSequence: number | null }> {
  if (!validUuid(conversationId)) badRequest('Conversation identifier is invalid.');
  const limit = params.limit ?? 50;
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) badRequest('limit must be an integer from 1 to 100.');
  const before = params.beforeSequence ?? null;
  if (before !== null && (!Number.isSafeInteger(before) || before < 1)) badRequest('History cursor is invalid.');
  return runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential);
    const row = await lockConversation(client, credential.accountId, conversationId);
    const result = await client.query(
      `SELECT message_id, sequence, role, content, device_id, provider, model, created_at
         FROM fx1_conversation_messages
        WHERE account_id = $1 AND conversation_id = $2 AND ($3::bigint IS NULL OR sequence < $3)
        ORDER BY sequence DESC LIMIT $4`,
      [credential.accountId, conversationId, before, limit + 1],
    );
    const hasMore = result.rows.length > limit;
    const messages = result.rows.slice(0, limit).map(mapMessage).reverse();
    await appendConversationEvent(client, credential, 'conversation.history_read', conversationId, { count: messages.length });
    return {
      conversation: mapConversation(row),
      messages,
      nextBeforeSequence: hasMore ? messages[0]?.sequence ?? null : null,
    };
  });
}

export async function archiveConversation(
  credential: DeviceCredential,
  conversationId: string,
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<ConversationSummary> {
  if (!validUuid(conversationId)) badRequest('Conversation identifier is invalid.');
  return runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential);
    const conversation = await lockConversation(client, credential.accountId, conversationId);
    const active = await client.query(
      `SELECT request_id FROM fx1_conversation_requests
        WHERE account_id = $1 AND conversation_id = $2 AND status = 'processing'
        LIMIT 1`,
      [credential.accountId, conversationId],
    );
    if (active.rowCount) throw new LearningRequestError('Conversation has a request in progress.', 409);
    if (conversation.status !== 'archived') {
      const updated = await client.query(
        `UPDATE fx1_conversations SET status = 'archived', updated_at = now()
          WHERE account_id = $1 AND conversation_id = $2
          RETURNING conversation_id, title, status, created_at, updated_at, expires_at`,
        [credential.accountId, conversationId],
      );
      await appendConversationEvent(client, credential, 'conversation.archived', conversationId);
      return mapConversation(updated.rows[0]);
    }
    return mapConversation(conversation);
  });
}

export async function beginConversationRequest(
  credential: DeviceCredential,
  params: { requestId: string; conversationId?: string; prompt: string; preferredProvider?: string },
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<BeginConversationRequestResult> {
  if (!validUuid(params.requestId)) badRequest('A valid requestId is required.');
  if (params.conversationId !== undefined && !validUuid(params.conversationId)) badRequest('Conversation identifier is invalid.');
  const prompt = requiredText(params.prompt, 'Prompt', MAX_PROMPT_LENGTH);
  const requestFingerprint = crypto.createHash('sha256').update(JSON.stringify({
    prompt,
    preferredProvider: params.preferredProvider ?? null,
  }), 'utf8').digest('hex');

  return runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential);
    const advisoryKey = `${credential.accountId}:${params.requestId}`;
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [advisoryKey]);

    const previous = await client.query(
      `SELECT conversation_id, request_fingerprint, status, response_payload, started_at
         FROM fx1_conversation_requests WHERE account_id = $1 AND request_id = $2 FOR UPDATE`,
      [credential.accountId, params.requestId],
    );
    if (previous.rowCount) {
      const record = previous.rows[0];
      if (String(record.request_fingerprint).trim() !== requestFingerprint ||
          (params.conversationId !== undefined && String(record.conversation_id) !== params.conversationId)) {
        throw new LearningRequestError('Idempotency key was already used with a different request.', 409);
      }
      if (record.status === 'completed' && isBrainResponsePayload(record.response_payload)) {
        return { state: 'completed', response: record.response_payload as BrainResponsePayload };
      }
      if (record.status === 'completed') {
        throw new LearningRequestError('Stored request result is unavailable.', 409);
      }
      if (record.status === 'processing' && Date.now() - Date.parse(String(record.started_at)) > PROCESSING_STALE_MS) {
        await client.query(
          `UPDATE fx1_conversation_requests SET status = 'failed', completed_at = now()
            WHERE account_id = $1 AND request_id = $2 AND status = 'processing'`,
          [credential.accountId, params.requestId],
        );
        await appendConversationEvent(client, credential, 'conversation.request_abandoned', String(record.conversation_id));
        return { state: 'failed' };
      }
      throw new LearningRequestError('Request is already in progress or has failed. Use a new requestId to continue.', 409);
    }

    const conversationId = params.conversationId ?? crypto.randomUUID();
    let conversation: Record<string, unknown>;
    if (params.conversationId) {
      conversation = await lockConversation(client, credential.accountId, conversationId);
      if (conversation.status !== 'active') throw new LearningRequestError('Conversation is archived.', 409);
    } else {
      const created = await client.query(
        `INSERT INTO fx1_conversations
           (account_id, conversation_id, title, status, created_by_device_id)
         VALUES ($1, $2, 'New conversation', 'active', $3)
         RETURNING conversation_id, title, status, created_at, updated_at, expires_at`,
        [credential.accountId, conversationId, credential.deviceId],
      );
      conversation = created.rows[0];
      await appendConversationEvent(client, credential, 'conversation.created', conversationId);
    }

    const pending = await client.query(
      `SELECT request_id, started_at FROM fx1_conversation_requests
        WHERE account_id = $1 AND conversation_id = $2 AND status = 'processing'
        ORDER BY started_at DESC LIMIT 1 FOR UPDATE`,
      [credential.accountId, conversationId],
    );
    if (pending.rowCount) {
      const pendingId = String(pending.rows[0].request_id);
      if (Date.now() - Date.parse(String(pending.rows[0].started_at)) > PROCESSING_STALE_MS) {
        await client.query(
          `UPDATE fx1_conversation_requests SET status = 'failed', completed_at = now()
            WHERE account_id = $1 AND request_id = $2 AND status = 'processing'`,
          [credential.accountId, pendingId],
        );
        await appendConversationEvent(client, credential, 'conversation.request_abandoned', conversationId);
      } else {
        throw new LearningRequestError('Conversation already has a request in progress.', 409);
      }
    }

    const historyResult = await client.query(
      `SELECT role, content FROM fx1_conversation_messages
        WHERE account_id = $1 AND conversation_id = $2
        ORDER BY sequence DESC LIMIT $3`,
      [credential.accountId, conversationId, MAX_HISTORY_MESSAGES],
    );
    let remaining = MAX_HISTORY_CONTEXT_LENGTH;
    const recentFirst = historyResult.rows.flatMap((row) => {
      const content = String(row.content);
      if (remaining <= 0) return [];
      const bounded = content.slice(-remaining);
      remaining -= bounded.length;
      return [{ role: row.role as ConversationRole, content: bounded }];
    });
    const history = recentFirst.reverse();

    await client.query(
      `INSERT INTO fx1_conversation_requests
         (account_id, request_id, conversation_id, device_id, request_fingerprint, status)
       VALUES ($1, $2, $3, $4, $5, 'processing')`,
      [credential.accountId, params.requestId, conversationId, credential.deviceId, requestFingerprint],
    );
    const sequence = await nextSequence(client, credential.accountId, conversationId);
    await client.query(
      `INSERT INTO fx1_conversation_messages
         (account_id, conversation_id, message_id, request_id, sequence, role, content, device_id)
       VALUES ($1, $2, $3, $4, $5, 'user', $6, $7)`,
      [credential.accountId, conversationId, crypto.randomUUID(), params.requestId, sequence, prompt, credential.deviceId],
    );
    await client.query(
      `UPDATE fx1_conversations SET updated_at = now() WHERE account_id = $1 AND conversation_id = $2`,
      [credential.accountId, conversationId],
    );
    await appendConversationEvent(client, credential, 'conversation.request_started', conversationId, {
      requestId: params.requestId,
      promptSha256: crypto.createHash('sha256').update(prompt, 'utf8').digest('hex'),
    });
    return { state: 'started', conversationId, history };
  });
}

export async function completeConversationRequest(
  credential: DeviceCredential,
  params: {
    requestId: string;
    conversationId: string;
    prompt: string;
    answer: string;
    provider: string;
    model: string;
    message: Record<string, unknown>;
  },
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<BrainResponsePayload> {
  const prompt = requiredText(params.prompt, 'Prompt', MAX_PROMPT_LENGTH);
  const answer = requiredText(params.answer, 'Answer', MAX_ANSWER_LENGTH);
  const provider = requiredText(params.provider, 'Provider', 80);
  const model = requiredText(params.model, 'Model', 120);
  if (!validUuid(params.requestId) || !validUuid(params.conversationId)) badRequest('Conversation request is invalid.');
  return runTransaction(credential.accountId, async (client) => {
    await authenticateDevice(client, credential);
    const requestIdentity = await client.query(
      `SELECT conversation_id FROM fx1_conversation_requests
        WHERE account_id = $1 AND request_id = $2`,
      [credential.accountId, params.requestId],
    );
    if (!requestIdentity.rowCount || String(requestIdentity.rows[0].conversation_id) !== params.conversationId) {
      throw new LearningRequestError('Conversation request is unavailable.', 404);
    }
    // Keep a consistent lock order with request reservation: conversation,
    // then request. This avoids deadlocks under overlapping retries.
    await lockConversation(client, credential.accountId, params.conversationId);
    const request = await client.query(
      `SELECT status FROM fx1_conversation_requests
        WHERE account_id = $1 AND request_id = $2 FOR UPDATE`,
      [credential.accountId, params.requestId],
    );
    if (request.rows[0].status !== 'processing') throw new LearningRequestError('Conversation request is no longer active.', 409);
    const conversation = await lockConversation(client, credential.accountId, params.conversationId);
    if (conversation.status !== 'active') throw new LearningRequestError('Conversation is archived.', 409);
    const interactionId = crypto.randomUUID();
    const sequence = await nextSequence(client, credential.accountId, params.conversationId);
    await client.query(
      `INSERT INTO fx1_conversation_messages
         (account_id, conversation_id, message_id, request_id, sequence, role, content, device_id, provider, model)
       VALUES ($1, $2, $3, $4, $5, 'assistant', $6, $7, $8, $9)`,
      [credential.accountId, params.conversationId, crypto.randomUUID(), params.requestId, sequence,
        answer, credential.deviceId, provider, model],
    );
    await client.query(
      `INSERT INTO fx1_brain_interactions
         (account_id, interaction_id, device_id, prompt, answer, provider, model)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [credential.accountId, interactionId, credential.deviceId, prompt, answer, provider, model],
    );
    const response: BrainResponsePayload = {
      interactionId,
      requestId: params.requestId,
      conversationId: params.conversationId,
      message: params.message,
    };
    await client.query(
      `UPDATE fx1_conversation_requests
          SET status = 'completed', response_payload = $3::jsonb, completed_at = now()
        WHERE account_id = $1 AND request_id = $2 AND status = 'processing'`,
      [credential.accountId, params.requestId, JSON.stringify(response)],
    );
    await client.query(
      `UPDATE fx1_conversations SET updated_at = now() WHERE account_id = $1 AND conversation_id = $2`,
      [credential.accountId, params.conversationId],
    );
    await appendConversationEvent(client, credential, 'conversation.response_completed', params.conversationId, {
      requestId: params.requestId,
      provider,
      model,
    });
    return response;
  });
}

function isBrainResponsePayload(value: unknown): value is BrainResponsePayload {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const candidate = value as Record<string, unknown>;
  return typeof candidate.interactionId === 'string' && typeof candidate.requestId === 'string' &&
    typeof candidate.conversationId === 'string' && typeof candidate.message === 'object' &&
    candidate.message !== null && !Array.isArray(candidate.message);
}

export async function failConversationRequest(
  credential: DeviceCredential,
  requestId: string,
  runTransaction: AccountTransactionRunner = withAccountTransaction,
): Promise<void> {
  if (!validUuid(requestId)) return;
  await runTransaction(credential.accountId, async (client) => {
    const result = await client.query(
      `UPDATE fx1_conversation_requests SET status = 'failed', completed_at = now()
        WHERE account_id = $1 AND request_id = $2 AND device_id = $3 AND status = 'processing'
        RETURNING conversation_id`,
      [credential.accountId, requestId, credential.deviceId],
    );
    if (result.rowCount) {
      await appendConversationEvent(client, credential, 'conversation.request_failed', String(result.rows[0].conversation_id), { requestId });
    }
  });
}
