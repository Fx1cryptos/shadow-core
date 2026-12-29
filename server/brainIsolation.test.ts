import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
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
  let body = '';
  let available = true;
  let calls = 0;
  const models = [
    { name: 'wrong-local:latest' },
    { name: 'fixture:latest', remote_host: 'https://example.invalid' },
    { name: 'remote:cloud' },
    { name: 'configured:latest' },
  ];
  const server = createServer(async (req, res) => {
    if (req.url === '/api/tags') {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ models }));
      return;
    }
    if (req.url !== '/api/chat' || req.method !== 'POST') {
      res.writeHead(404).end();
      return;
    }
    calls++;
    body = Buffer.concat(await Array.fromAsync(req)).toString('utf8');
    if (!available) {
      res.writeHead(503).end();
      return;
    }
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ message: { content: 'provider response' } }));
  }).listen(0, '127.0.0.1');
  t.after(() => { server.close(); });
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  updateState((state) => {
    state.scopes = scopes;
    state.assessments = scopes.map(assessment);
    state.settings.ollamaBaseUrl = 'http://127.0.0.1:' + address.port;
    state.settings.ollamaModel = 'configured';
  });

  const { probeOllama } = await import('./brain.ts');
  assert.deepEqual(await probeOllama('http://127.0.0.1:' + address.port),
    { reachable: true, models: ['wrong-local:latest', 'configured:latest'] });
  for (const model of ['fixture', 'remote:cloud', 'missing']) {
    updateState(state => { state.settings.ollamaModel = model; });
    const offline = await queryBrain({ operatorId: accountA, accountId: accountA, prompt: 'test fallback',
      preferredProvider: 'ollama', internetConnected: false });
    assert.equal(offline.providerUsed, 'deterministic');
  }
  assert.equal(calls, 0, 'missing or hosted models must not receive the prompt');
  updateState(state => { state.settings.ollamaModel = 'configured'; });

  for (const [i, accountId] of [accountA, accountB].entries()) {
    const own = scopes[i];
    const other = scopes[1 - i];
    const knowledge = { recordId: 'approved-' + own.id, title: 'Approved findings procedure',
      content: 'Follow the governed-continuity checklist for ' + own.target,
      sourceName: 'Owner-approved fixture', sourceSha256: '1'.repeat(64), confidence: 1, version: 2 };
    const input = { accountId, operatorId: accountId, prompt: 'review web findings', internetConnected: false,
      learningContext: [knowledge] };
    const assertIsolated = (value: string) => {
      assert.ok(value.includes(own.target), 'own context must be present');
      assert.ok(!value.includes(other.name), 'other account context must be absent');
      assert.ok(!value.includes(scopes[2].name), 'unassigned context must be absent');
    };

    const deterministic = await queryBrain({ ...input, preferredProvider: 'deterministic' });
    assertIsolated(JSON.stringify(deterministic));
    assert.match(deterministic.content, new RegExp(own.name + '-finding'));

    available = true;
    const remote = await queryBrain({ ...input, preferredProvider: 'ollama' });
    assert.equal(remote.providerUsed, 'ollama');
    assert.equal(remote.modelUsed, 'configured:latest');
    assert.equal(JSON.parse(body).model, 'configured:latest');
    assertIsolated(body);
    assert.ok(body.includes(knowledge.content));
    assert.deepEqual(remote.proposals, []);

    available = false;
    const fallback = await queryBrain({ ...input, preferredProvider: 'ollama' });
    assertIsolated(body);
    assert.equal(fallback.providerUsed, 'deterministic');
    assertIsolated(JSON.stringify(fallback));
    assert.match(fallback.content, /governed-continuity/);
  }
});
