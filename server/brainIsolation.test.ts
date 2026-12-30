import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import type { AssessmentRecord, TargetScope } from '../src/types/fx1.ts';

test('signed account context stays isolated in provider prompts, proposals, and deterministic results', async (t) => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'fx1-brain-accounts-'));
  const oldDir = process.env.FX1_DATA_DIR;
  process.env.FX1_DATA_DIR = directory;
  t.after(async () => {
    if (oldDir === undefined) delete process.env.FX1_DATA_DIR;
    else process.env.FX1_DATA_DIR = oldDir;
    await rm(directory, { recursive: true, force: true });
  });

  const { updateState } = await import('./store.ts');
  const { queryBrain } = await import('./brain.ts');
  const accountA = 'fx1_' + 'a'.repeat(64);
  const accountB = 'fx1_' + 'b'.repeat(64);
  const scope = (label: string, accountId?: string): TargetScope => ({
    id: label, accountId, name: label, target: label + '.example', authorizationRef: 'synthetic',
    ownerContact: 'synthetic', approved: true, allowedModules: ['http_headers'], permittedPorts: [443],
    rateLimitPerMinute: 1, validUntil: '2099-01-01', createdAt: '2025-01-01', createdBy: 'fixture',
  });
  const assessment = (s: TargetScope): AssessmentRecord => ({
    id: s.id, scopeId: s.id, target: s.target, moduleId: 'dns_intel', status: 'completed',
    executedBy: 'fixture', source: 'local_engine', startedAt: '2025-01-01', completedAt: '2025-01-01',
    durationMs: 1, summary: s.name + '-summary', rawOutput: {}, provenanceHash: 'synthetic',
    findings: [{ id: s.id, title: s.name + '-finding', severity: 'high', category: 'test',
      description: 'synthetic', remediation: 'synthetic', validationStatus: 'verified' }],
  });
  const scopes = [scope('account-alpha', accountA), scope('account-beta', accountB), scope('legacy-local')];
  updateState((state) => {
    state.scopes = scopes;
    state.assessments = scopes.map(assessment);
    state.settings.ollamaBaseUrl = 'http://127.0.0.1:11434';
  });

  let body = '';
  let available = true;
  t.mock.method(globalThis, 'fetch', async (input: URL, init?: RequestInit) => {
    assert.equal(input.origin, 'http://127.0.0.1:11434');
    if (input.pathname === '/api/tags') return Response.json({ models: [{ name: 'fixture' }] });
    assert.equal(input.pathname, '/api/chat');
    body = String(init?.body);
    return available ? Response.json({ message: { content: 'provider response' } })
      : new Response(null, { status: 503 });
  });

  for (const [i, accountId] of [accountA, accountB].entries()) {
    const own = scopes[i];
    const other = scopes[1 - i];
    const input = {
      accountId,
      operatorId: accountId,
      prompt: 'review web findings',
      internetConnected: true,
      conversationHistory: [
        { role: 'user' as const, content: `${accountId}-prior-user-turn` },
        { role: 'assistant' as const, content: `${accountId}-prior-answer` },
      ],
    };
    const assertIsolated = (value: string) => {
      assert.ok(value.includes(own.target), 'own context must be present');
      assert.ok(!value.includes(other.name), 'other account context must be absent');
      assert.ok(!value.includes(scopes[2].name), 'unassigned context must be absent');
    };

    const deterministic = await queryBrain({ ...input, preferredProvider: 'deterministic' });
    assertIsolated(JSON.stringify(deterministic));
    assert.match(deterministic.content, new RegExp(own.name + '-finding'));
    assert.ok(deterministic.content.includes(`${accountId}-prior-answer`));
    assert.ok(!deterministic.content.includes(`${[accountA, accountB][1 - i]}-prior-answer`));

    available = true;
    const remote = await queryBrain({ ...input, preferredProvider: 'ollama' });
    assert.equal(remote.providerUsed, 'ollama');
    assertIsolated(body);
    assert.ok(body.includes(`${accountId}-prior-user-turn`));
    assert.ok(!body.includes(`${[accountA, accountB][1 - i]}-prior-user-turn`));
    assert.deepEqual(remote.proposals, []);

    available = false;
    const fallback = await queryBrain({ ...input, preferredProvider: 'ollama' });
    assertIsolated(body);
    assert.equal(fallback.providerUsed, 'deterministic');
    assertIsolated(JSON.stringify(fallback));
  }
});
