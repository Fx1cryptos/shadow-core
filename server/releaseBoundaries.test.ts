import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createAltare, createAltareChat } from './altare.ts';
import { queryBrain } from './brain.ts';
import { assessRecovery, domains, type RecoveryAuthority } from './recoveryGate.ts';
import { resolveStartupConfig } from './startupConfig.ts';

const env = { ALTARE_API_KEY: 'synthetic-only', ALTARE_MODEL: 'fixture' };
const allow = () => {};

test('Altare cannot spend without verified transport, configuration and live access', async () => {
  let calls = 0;
  const transport = { async infer() { calls++; return { content: 'answer' }; } };
  await assert.rejects(createAltare(env)('question', allow));
  for (const config of [{}, { ...env, ALTARE_TIMEOUT_MS: '0' }, { ...env, ALTARE_MODEL: '' }]) {
    await assert.rejects(createAltare(config, transport)('question', allow));
  }
  const infer = createAltare(env, transport);
  await assert.rejects(infer('question', () => { throw Error('denied'); }));
  await assert.rejects(infer('x'.repeat(8193), allow));
  await assert.rejects(infer('question', allow, AbortSignal.abort()));
  assert.equal(calls, 0);
});

test('Brain mock exports only the prompt and enforces request budget', async () => {
  let checked = 0;
  const infer = createAltare(env, { async infer(input) {
    assert.deepEqual(Object.keys(input).sort(), ['maxTokens', 'model', 'prompt', 'signal']);
    assert.equal(input.prompt, 'question');
    assert.equal(input.model, 'fixture');
    return { content: 'answer', billedTokens: 3 };
  } });
  const params = { prompt: 'question', preferredProvider: 'altare' as const,
    operatorId: 'fixture', internetConnected: true, contextEvidenceIds: ['private'],
    assertWorkstationAccess() { checked++; } };
  await assert.rejects(queryBrain({ ...params, accountId: 'other' }, infer));
  assert.equal((await queryBrain(params, infer)).content, 'answer');
  assert.equal(checked, 2);
  await assert.rejects(queryBrain(params, infer), /unavailable/);
});

test('malformed responses, credential echoes, delayed work and revocation fail closed', async () => {
  for (const content of ['', env.ALTARE_API_KEY]) {
    await assert.rejects(createAltare(env, { async infer() { return { content }; } })('q', allow),
      { message: 'Brain provider unavailable.' });
  }
  const slow = createAltare({ ...env, ALTARE_TIMEOUT_MS: '5' }, {
    infer: () => new Promise(resolve => setTimeout(() => resolve({ content: 'late' }), 50)),
  });
  await assert.rejects(slow('q', allow), /timeout/);
  let valid = true;
  const revoke = createAltare(env, { async infer() { valid = false; return { content: 'late' }; } });
  await assert.rejects(revoke('q', () => assert.ok(valid)), /unavailable/);
});

test('recovery never authorizes startup or ingress through local evidence', async () => {
  assert.equal(await assessRecovery(), 'blocked');
  const decisions: string[] = [];
  const matches = Object.fromEntries(domains.map(key => [key, true])) as Record<typeof domains[number], boolean>;
  const authority: RecoveryAuthority = {
    async confirmFence() { return true; },
    async reconcile() { return { epoch: 'test', current: true, matches }; },
    async record(result) { decisions.push(result); },
  };
  for (const domain of domains) {
    matches[domain] = false;
    assert.equal(await assessRecovery(authority), 'blocked');
    matches[domain] = true;
  }
  assert.equal(decisions.length, domains.length);
  assert.equal(await assessRecovery({ ...authority, async confirmFence() { return false; } }), 'blocked');
  assert.equal(await assessRecovery({ ...authority, async reconcile() { throw Error(); } }), 'blocked');
  assert.equal(await assessRecovery({ ...authority, async reconcile() {
    return { epoch: 'old', current: false, matches };
  } }), 'blocked');
  assert.equal(await assessRecovery({ ...authority, async record() { throw Error(); } }), 'blocked');
  assert.equal(await assessRecovery(authority), 'matched-pending-approval');
  assert.throws(() => resolveStartupConfig(['--start-mode=development'], { FX1_AUTH_RESTORE_HOLD: '' }), /hold/);
  assert.throws(() => resolveStartupConfig(['--start-mode=development'], { VERCEL: '1' }), /single-writer/);
});

test('Altare chat uses fixed destination, one bounded user message and no redirects', async () => {
  const infer = createAltareChat(env, async (url, options) => {
    assert.ok(options);
    assert.equal(url, 'https://inference.altare.global/v1/chat/completions');
    assert.equal(options.method, 'POST');
    assert.equal(options.redirect, 'error');
    assert.ok(options.signal instanceof AbortSignal);
    assert.equal(new Headers(options.headers).get('authorization'), 'Bearer ' + env.ALTARE_API_KEY);
    assert.deepEqual(JSON.parse(String(options.body)), {
      model: 'fixture', messages: [{ role: 'user', content: 'question' }], stream: false, max_tokens: 256,
    });
    return Response.json({ object: 'chat.completion', model: 'fixture', usage: { total_tokens: 8 },
      choices: [{ index: 0, finish_reason: 'stop',
        message: { role: 'assistant', content: 'answer', reasoning_content: 'private' } }] });
  });
  assert.deepEqual(await infer('question', allow), { content: 'answer', model: 'fixture', billedTokens: 8 });
});

test('Altare chat rejects errors, redirects, substitutions, oversized and incomplete answers without retry', async () => {
  const choice = { index: 0, finish_reason: 'stop', message: { role: 'assistant', content: 'answer' } };
  const reply = { object: 'chat.completion', model: 'fixture', choices: [choice] };
  for (const response of [
    ...[302, 401, 402, 403, 429, 503].map(status => Response.json({ error: { message: env.ALTARE_API_KEY } }, { status })),
    Response.json({ ...reply, model: 'different' }),
    Response.json({ ...reply, choices: [{ ...choice, finish_reason: 'length' }] }),
    Response.json({ ...reply, padding: 'x'.repeat(131072) }),
    Response.json({ ...reply, usage: { total_tokens: -1 } }),
    Response.json({ ...reply, error: { message: env.ALTARE_API_KEY } }),
    new Response('invalid', { headers: { 'content-type': 'application/json' } }),
  ]) {
    let attempts = 0;
    const infer = createAltareChat(env, async () => { attempts++; return response; });
    await assert.rejects(infer('question', allow), { message: 'Brain provider unavailable.' });
    assert.equal(attempts, 1);
  }
});
