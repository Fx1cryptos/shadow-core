import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import type { PoolClient } from 'pg';
import {
  archiveConversation,
  beginConversationRequest,
  completeConversationRequest,
  createConversation,
  failConversationRequest,
  listConversations,
  loadConversationHistory,
} from './conversations.ts';
import { LearningRequestError, type AccountTransactionRunner, type DeviceCredential } from './learning.ts';

type ConversationRow = {
  account_id: string;
  conversation_id: string;
  title: string;
  status: 'active' | 'archived';
  created_by_device_id: string;
  created_at: string;
  updated_at: string;
  expires_at: string | null;
};
type RequestRow = {
  account_id: string;
  request_id: string;
  conversation_id: string;
  device_id: string;
  request_fingerprint: string;
  status: 'processing' | 'completed' | 'failed';
  response_payload: unknown;
  started_at: string;
};
type MessageRow = {
  account_id: string;
  conversation_id: string;
  message_id: string;
  request_id: string;
  sequence: number;
  role: 'user' | 'assistant';
  content: string;
  device_id: string;
  provider: string | null;
  model: string | null;
  created_at: string;
};

const ACCOUNT_A = `fx1_${'a'.repeat(64)}`;
const ACCOUNT_B = `fx1_${'b'.repeat(64)}`;
const DEVICE_A = '123e4567-e89b-42d3-a456-426614174000';
const DEVICE_A2 = '123e4567-e89b-42d3-a456-426614174002';
const DEVICE_B = '123e4567-e89b-42d3-a456-426614174003';
const TOKEN_A = 'A'.repeat(43);
const TOKEN_A2 = 'B'.repeat(43);
const TOKEN_B = 'C'.repeat(43);

class FakeConversationDatabase {
  readonly devices = new Map<string, string>();
  readonly conversations = new Map<string, ConversationRow>();
  readonly requests = new Map<string, RequestRow>();
  readonly messages: MessageRow[] = [];
  readonly events: Array<{ accountId: string; action: string; detail: string }> = [];
  readonly queryCounts = new Map<string, number>();

  constructor() {
    this.devices.set(`${ACCOUNT_A}:${DEVICE_A}`, this.hash(TOKEN_A));
    this.devices.set(`${ACCOUNT_A}:${DEVICE_A2}`, this.hash(TOKEN_A2));
    this.devices.set(`${ACCOUNT_B}:${DEVICE_B}`, this.hash(TOKEN_B));
  }

  hash(token: string): string { return crypto.createHash('sha256').update(token).digest('hex'); }
  key(accountId: string, id: string): string { return `${accountId}:${id}`; }
  queryClient(): PoolClient {
    return { query: async (sql: string, values: unknown[] = []) => this.query(sql, values) } as unknown as PoolClient;
  }

  async query(sql: string, values: unknown[]): Promise<{ rows: any[]; rowCount: number }> {
    const normalized = sql.replace(/\s+/g, ' ').trim().toLowerCase();
    const key = normalized.split(' ').slice(0, 4).join(' ');
    this.queryCounts.set(key, (this.queryCounts.get(key) || 0) + 1);
    const none = () => ({ rows: [], rowCount: 0 });
    if (normalized.startsWith('update fx1_devices set last_seen_at')) {
      const [accountId, deviceId, tokenHash] = values as string[];
      return this.devices.get(`${accountId}:${deviceId}`) === tokenHash
        ? { rows: [{ device_id: deviceId }], rowCount: 1 }
        : none();
    }
    if (normalized.startsWith('select pg_advisory_xact_lock')) return { rows: [{ locked: null }], rowCount: 1 };
    if (normalized.startsWith('select conversation_id, request_fingerprint, status, response_payload, started_at')) {
      const row = this.requests.get(this.key(String(values[0]), String(values[1])));
      return row ? { rows: [{ ...row }], rowCount: 1 } : none();
    }
    if (normalized.startsWith('insert into fx1_conversations')) {
      const [accountId, conversationId, titleValue] = values as string[];
      const title = values.length === 3 ? 'New conversation' : titleValue;
      const status = 'active';
      const deviceId = values.length === 3 ? String(values[2]) : String(values[3]);
      const now = new Date().toISOString();
      const row: ConversationRow = {
        account_id: accountId, conversation_id: conversationId, title,
        status: status as ConversationRow['status'], created_by_device_id: deviceId,
        created_at: now, updated_at: now, expires_at: null,
      };
      this.conversations.set(this.key(accountId, conversationId), row);
      return { rows: [{ ...row }], rowCount: 1 };
    }
    if (normalized.startsWith('select conversation_id, title, status, created_at, updated_at, expires_at from fx1_conversations where account_id = $1 and conversation_id = $2')) {
      const row = this.conversations.get(this.key(String(values[0]), String(values[1])));
      return row ? { rows: [{ ...row }], rowCount: 1 } : none();
    }
    if (normalized.startsWith('select request_id, started_at from fx1_conversation_requests')) {
      const rows = [...this.requests.values()].filter((row) => row.account_id === values[0] &&
        row.conversation_id === values[1] && row.status === 'processing').sort((a, b) => b.started_at.localeCompare(a.started_at));
      return { rows: rows.slice(0, 1).map((row) => ({ request_id: row.request_id, started_at: row.started_at })), rowCount: Math.min(rows.length, 1) };
    }
    if (normalized.startsWith('select role, content from fx1_conversation_messages')) {
      const rows = this.messages.filter((row) => row.account_id === values[0] && row.conversation_id === values[1])
        .sort((a, b) => b.sequence - a.sequence).slice(0, Number(values[2]));
      return { rows: rows.map(({ role, content }) => ({ role, content })), rowCount: rows.length };
    }
    if (normalized.startsWith('insert into fx1_conversation_requests')) {
      const [accountId, requestId, conversationId, deviceId, fingerprint] = values as string[];
      const row: RequestRow = {
        account_id: accountId, request_id: requestId, conversation_id: conversationId,
        device_id: deviceId, request_fingerprint: fingerprint, status: 'processing',
        response_payload: null, started_at: new Date().toISOString(),
      };
      this.requests.set(this.key(accountId, requestId), row);
      return { rows: [], rowCount: 1 };
    }
    if (normalized.startsWith('select coalesce(max(sequence), 0) + 1 as next_sequence')) {
      const [accountId, conversationId] = values as string[];
      const max = this.messages.filter((row) => row.account_id === accountId && row.conversation_id === conversationId)
        .reduce((value, row) => Math.max(value, row.sequence), 0);
      return { rows: [{ next_sequence: max + 1 }], rowCount: 1 };
    }
    if (normalized.startsWith('insert into fx1_conversation_messages')) {
      const [accountId, conversationId, messageId, requestId, sequence, content, deviceId, provider, model] = values as any[];
      const role = normalized.includes("'assistant'") ? 'assistant' : 'user';
      const row: MessageRow = {
        account_id: accountId, conversation_id: conversationId, message_id: messageId,
        request_id: requestId, sequence: Number(sequence), role, content, device_id: deviceId,
        provider: role === 'assistant' ? provider : null, model: role === 'assistant' ? model : null,
        created_at: new Date().toISOString(),
      };
      this.messages.push(row);
      return { rows: [], rowCount: 1 };
    }
    if (normalized.startsWith('update fx1_conversations set updated_at')) {
      const row = this.conversations.get(this.key(String(values[0]), String(values[1])));
      if (row) row.updated_at = new Date().toISOString();
      return { rows: [], rowCount: row ? 1 : 0 };
    }
    if (normalized.startsWith('insert into fx1_learning_events')) {
      this.events.push({ accountId: String(values[0]), action: String(values[3]), detail: String(values[4]) });
      return { rows: [], rowCount: 1 };
    }
    if (normalized.startsWith('select conversation_id from fx1_conversation_requests')) {
      const row = this.requests.get(this.key(String(values[0]), String(values[1])));
      return row ? { rows: [{ conversation_id: row.conversation_id }], rowCount: 1 } : none();
    }
    if (normalized.startsWith('select status from fx1_conversation_requests')) {
      const row = this.requests.get(this.key(String(values[0]), String(values[1])));
      return row ? { rows: [{ status: row.status }], rowCount: 1 } : none();
    }
    if (normalized.startsWith('insert into fx1_brain_interactions')) return { rows: [], rowCount: 1 };
    if (normalized.startsWith('update fx1_conversation_requests set status = \'completed\'')) {
      const row = this.requests.get(this.key(String(values[0]), String(values[1])));
      if (row?.status === 'processing') {
        row.status = 'completed'; row.response_payload = JSON.parse(String(values[2]));
      }
      return { rows: [], rowCount: row?.status === 'completed' ? 1 : 0 };
    }
    if (normalized.startsWith('update fx1_conversation_requests set status = \'failed\'')) {
      const row = this.requests.get(this.key(String(values[0]), String(values[1])));
      if (row?.status === 'processing') row.status = 'failed';
      return { rows: row ? [{ conversation_id: row.conversation_id }] : [], rowCount: row?.status === 'failed' ? 1 : 0 };
    }
    if (normalized.startsWith('select message_id, sequence, role, content, device_id, provider, model, created_at')) {
      const [accountId, conversationId, before, limit] = values as any[];
      const rows = this.messages.filter((row) => row.account_id === accountId && row.conversation_id === conversationId &&
        (before === null || row.sequence < Number(before))).sort((a, b) => b.sequence - a.sequence).slice(0, Number(limit));
      return { rows: rows.map((row) => ({ ...row })), rowCount: rows.length };
    }
    if (normalized.startsWith('select request_id from fx1_conversation_requests')) {
      const rows = [...this.requests.values()].filter((row) => row.account_id === values[0] &&
        row.conversation_id === values[1] && row.status === 'processing');
      return { rows: rows.map((row) => ({ request_id: row.request_id })), rowCount: rows.length };
    }
    if (normalized.startsWith('update fx1_conversations set status = \'archived\'')) {
      const row = this.conversations.get(this.key(String(values[0]), String(values[1])));
      if (row) { row.status = 'archived'; row.updated_at = new Date().toISOString(); }
      return { rows: row ? [{ ...row }] : [], rowCount: row ? 1 : 0 };
    }
    if (normalized.startsWith('select conversation_id, title, status, created_at, updated_at, expires_at from fx1_conversations where account_id = $1 and ($2::timestamptz is null')) {
      const [accountId, beforeAt, beforeId, limit] = values as any[];
      let rows = [...this.conversations.values()].filter((row) => row.account_id === accountId);
      if (beforeAt !== null) rows = rows.filter((row) => row.updated_at < beforeAt || (row.updated_at === beforeAt && row.conversation_id < beforeId));
      rows.sort((a, b) => b.updated_at.localeCompare(a.updated_at) || b.conversation_id.localeCompare(a.conversation_id));
      rows = rows.slice(0, Number(limit));
      return { rows: rows.map((row) => ({ ...row })), rowCount: rows.length };
    }
    throw new Error(`Unimplemented fake SQL: ${normalized.slice(0, 120)}`);
  }
}

function setup() {
  const database = new FakeConversationDatabase();
  let tail = Promise.resolve();
  const transaction: AccountTransactionRunner = async (_accountId, operation) => {
    let release!: () => void;
    const previous = tail;
    tail = new Promise<void>((resolve) => { release = resolve; });
    await previous;
    try { return await operation(database.queryClient()); }
    finally { release(); }
  };
  const ownerDevice: DeviceCredential = { accountId: ACCOUNT_A, deviceId: DEVICE_A, deviceToken: TOKEN_A };
  const secondOwnerDevice: DeviceCredential = { accountId: ACCOUNT_A, deviceId: DEVICE_A2, deviceToken: TOKEN_A2 };
  const otherAccountDevice: DeviceCredential = { accountId: ACCOUNT_B, deviceId: DEVICE_B, deviceToken: TOKEN_B };
  return { database, transaction, ownerDevice, secondOwnerDevice, otherAccountDevice };
}

function requestId(): string { return crypto.randomUUID(); }

test('conversations create, list, retrieve empty history, archive, and persist across service restarts', async () => {
  const { database, transaction, ownerDevice, secondOwnerDevice } = setup();
  const created = await createConversation(ownerDevice, 'Planning', transaction);
  assert.equal(created.status, 'active');
  const listed = await listConversations(secondOwnerDevice, {}, transaction);
  assert.equal(listed.conversations[0].conversationId, created.conversationId);
  const history = await loadConversationHistory(secondOwnerDevice, created.conversationId, {}, transaction);
  assert.deepEqual(history.messages, []);
  assert.equal(history.conversation.title, 'Planning');

  const restartedService = async <T>(accountId: string, operation: (client: PoolClient) => Promise<T>) =>
    operation(database.queryClient());
  const afterRestart = await loadConversationHistory(secondOwnerDevice, created.conversationId, {}, restartedService);
  assert.equal(afterRestart.conversation.conversationId, created.conversationId);
  const archived = await archiveConversation(ownerDevice, created.conversationId, transaction);
  assert.equal(archived.status, 'archived');
  await assert.rejects(beginConversationRequest(ownerDevice, {
    requestId: requestId(), conversationId: created.conversationId, prompt: 'Continue?',
  }, transaction), (error: unknown) => error instanceof LearningRequestError && error.status === 409);
});

test('a request is persisted once, completed idempotently, and supplies cross-device context', async () => {
  const { database, transaction, ownerDevice, secondOwnerDevice } = setup();
  const id = requestId();
  const started = await beginConversationRequest(ownerDevice, { requestId: id, prompt: 'Remember the plan?' }, transaction);
  assert.equal(started.state, 'started');
  if (started.state !== 'started') return;
  const answer = 'The plan is to ship a small review first.';
  const completed = await completeConversationRequest(ownerDevice, {
    requestId: id,
    conversationId: started.conversationId,
    prompt: 'Remember the plan?',
    answer,
    provider: 'deterministic',
    model: 'fx1-rule-correlator-v1',
    message: { content: answer, providerUsed: 'deterministic' },
  }, transaction);
  const retry = await beginConversationRequest(secondOwnerDevice, { requestId: id, prompt: 'Remember the plan?' }, transaction);
  assert.deepEqual(retry, { state: 'completed', response: completed });
  assert.equal(database.messages.length, 2);
  assert.equal(database.events.some((event) => event.action === 'conversation.response_completed'), true);

  const nextId = requestId();
  const continued = await beginConversationRequest(secondOwnerDevice, {
    requestId: nextId, conversationId: started.conversationId, prompt: 'What did we decide?',
  }, transaction);
  assert.equal(continued.state, 'started');
  if (continued.state !== 'started') return;
  assert.deepEqual(continued.history, [
    { role: 'user', content: 'Remember the plan?' },
    { role: 'assistant', content: answer },
  ]);
  await completeConversationRequest(secondOwnerDevice, {
    requestId: nextId,
    conversationId: started.conversationId,
    prompt: 'What did we decide?',
    answer: 'We decided to ship a small review first.',
    provider: 'deterministic',
    model: 'fx1-rule-correlator-v1',
    message: { content: 'We decided to ship a small review first.' },
  }, transaction);
  assert.equal((await loadConversationHistory(ownerDevice, started.conversationId, {}, transaction)).messages.length, 4);
});

test('account isolation, device authorization, and forged account identifiers fail closed', async () => {
  const { transaction, ownerDevice, otherAccountDevice } = setup();
  const created = await createConversation(ownerDevice, undefined, transaction);
  await assert.rejects(loadConversationHistory(otherAccountDevice, created.conversationId, {}, transaction),
    (error: unknown) => error instanceof LearningRequestError && error.status === 404);
  await assert.rejects(beginConversationRequest(otherAccountDevice, {
    requestId: requestId(), conversationId: created.conversationId, prompt: 'Steal context',
  }, transaction), (error: unknown) => error instanceof LearningRequestError && error.status === 404);
  await assert.rejects(loadConversationHistory({ ...ownerDevice, deviceToken: 'D'.repeat(43) }, created.conversationId, {}, transaction),
    (error: unknown) => error instanceof LearningRequestError && error.status === 401);
  await assert.rejects(createConversation({ ...ownerDevice, accountId: ACCOUNT_B }, undefined, transaction),
    (error: unknown) => error instanceof LearningRequestError && error.status === 401);
});

test('idempotency rejects conflicting payloads and serializes concurrent work', async () => {
  const { transaction, ownerDevice } = setup();
  const id = requestId();
  const concurrent = await Promise.allSettled([
    beginConversationRequest(ownerDevice, { requestId: id, prompt: 'same request' }, transaction),
    beginConversationRequest(ownerDevice, { requestId: id, prompt: 'same request' }, transaction),
  ]);
  assert.equal(concurrent.filter((result) => result.status === 'fulfilled').length, 1);
  const rejected = concurrent.find((result) => result.status === 'rejected');
  assert.ok(rejected && rejected.status === 'rejected');
  assert.ok(rejected.reason instanceof LearningRequestError);
  assert.equal(rejected.reason.status, 409);
  await assert.rejects(beginConversationRequest(ownerDevice, { requestId: id, prompt: 'different payload' }, transaction),
    (error: unknown) => error instanceof LearningRequestError && error.status === 409);
  await failConversationRequest(ownerDevice, id, transaction);
  await assert.rejects(beginConversationRequest(ownerDevice, { requestId: id, prompt: 'same request' }, transaction),
    (error: unknown) => error instanceof LearningRequestError && error.status === 409);
});

test('history pagination is ordered and malformed cursors are rejected', async () => {
  const { transaction, ownerDevice } = setup();
  const id = requestId();
  const started = await beginConversationRequest(ownerDevice, { requestId: id, prompt: 'first' }, transaction);
  assert.equal(started.state, 'started');
  if (started.state !== 'started') return;
  await completeConversationRequest(ownerDevice, {
    requestId: id, conversationId: started.conversationId, prompt: 'first', answer: 'one',
    provider: 'deterministic', model: 'local', message: { content: 'one' },
  }, transaction);
  const page = await loadConversationHistory(ownerDevice, started.conversationId, { limit: 1 }, transaction);
  assert.equal(page.messages.length, 1);
  assert.equal(page.messages[0].sequence, 2);
  assert.equal(page.nextBeforeSequence, 2);
  const earlier = await loadConversationHistory(ownerDevice, started.conversationId, {
    limit: 1, beforeSequence: page.nextBeforeSequence!,
  }, transaction);
  assert.equal(earlier.messages[0].sequence, 1);
  await assert.rejects(loadConversationHistory(ownerDevice, started.conversationId, { limit: 0 }, transaction),
    (error: unknown) => error instanceof LearningRequestError && error.status === 400);
  await assert.rejects(loadConversationHistory(ownerDevice, 'bad-id', {}, transaction),
    (error: unknown) => error instanceof LearningRequestError && error.status === 400);
});

test('expired conversations return 410 while retaining their stored records', async () => {
  const { database, transaction, ownerDevice } = setup();
  const conversation = await createConversation(ownerDevice, undefined, transaction);
  const row = database.conversations.get(database.key(ownerDevice.accountId, conversation.conversationId))!;
  row.expires_at = new Date(Date.now() - 1_000).toISOString();
  await assert.rejects(loadConversationHistory(ownerDevice, conversation.conversationId, {}, transaction),
    (error: unknown) => error instanceof LearningRequestError && error.status === 410);
  assert.equal(database.conversations.has(database.key(ownerDevice.accountId, conversation.conversationId)), true);
});

test('concurrent turns are serialized and audit records omit conversation content', async () => {
  const { database, transaction, ownerDevice } = setup();
  const firstId = requestId();
  const first = await beginConversationRequest(ownerDevice, { requestId: firstId, prompt: 'private phrase' }, transaction);
  assert.equal(first.state, 'started');
  if (first.state !== 'started') return;
  await assert.rejects(beginConversationRequest(ownerDevice, {
    requestId: requestId(), conversationId: first.conversationId, prompt: 'another turn',
  }, transaction), (error: unknown) => error instanceof LearningRequestError && error.status === 409);
  assert.equal(database.events.some((event) => event.detail.includes('private phrase')), false);
});
