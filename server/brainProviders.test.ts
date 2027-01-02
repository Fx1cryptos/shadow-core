import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { GoogleGenAI } from '@google/genai';
import type { ProviderStatus } from '../src/types/fx1.ts';
import { selectBrainProvider } from './brain.ts';
import {
  BrainProviderError,
  BRAIN_PROVIDER_TIMEOUT_MS,
  requestBrainProvider,
  validateOllamaBaseUrl,
  withDeterministicFallback,
} from './brainProviders.ts';

function provider(id: ProviderStatus['id']): ProviderStatus {
  return {
    id,
    name: id,
    kind: id === 'ollama' ? 'local' : 'cloud',
    configured: true,
    availability: 'unverified',
    reachable: false,
    activeModel: `test-${id}-model`,
    note: 'synthetic test provider',
  };
}

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

test('provider HTTP adapters validate successful payloads and use mocked fetch', async (t) => {
  const originalOpenAIKey = process.env.OPENAI_API_KEY;
  const originalAnthropicKey = process.env.ANTHROPIC_API_KEY;
  const originalCerebrasKey = process.env.CEREBRAS_API_KEY;
  process.env.OPENAI_API_KEY = 'test-openai-key';
  process.env.ANTHROPIC_API_KEY = 'test-anthropic-key';
  process.env.CEREBRAS_API_KEY = 'test-cerebras-key';
  t.after(() => {
    if (originalOpenAIKey === undefined) delete process.env.OPENAI_API_KEY;
    else process.env.OPENAI_API_KEY = originalOpenAIKey;
    if (originalAnthropicKey === undefined) delete process.env.ANTHROPIC_API_KEY;
    else process.env.ANTHROPIC_API_KEY = originalAnthropicKey;
    if (originalCerebrasKey === undefined) delete process.env.CEREBRAS_API_KEY;
    else process.env.CEREBRAS_API_KEY = originalCerebrasKey;
  });

  for (const key of ['GROQ_API_KEY', 'OPENROUTER_API_KEY']) {
    const original = process.env[key];
    process.env[key] = 'synthetic';
    t.after(() => { if (original === undefined) delete process.env[key]; else process.env[key] = original; });
  }
  const cases: Array<{ id: ProviderStatus['id']; payload: unknown; expected: string; url: string }> = [
    { id: 'groq', payload: { choices: [{ message: { content: 'sample' } }] }, expected: 'sample', url: 'https://api.groq.com/openai/v1/chat/completions' },
    { id: 'openrouter', payload: { choices: [{ message: { content: 'sample' } }] }, expected: 'sample', url: 'https://openrouter.ai/api/v1/chat/completions' },
    { id: 'openai', payload: { choices: [{ message: { content: 'OpenAI test answer' } }] }, expected: 'OpenAI test answer', url: 'https://api.openai.com/v1/chat/completions' },
    { id: 'anthropic', payload: { content: [{ type: 'text', text: 'Anthropic test answer' }] }, expected: 'Anthropic test answer', url: 'https://api.anthropic.com/v1/messages' },
    { id: 'cerebras', payload: { choices: [{ message: { content: 'Cerebras test answer' } }] }, expected: 'Cerebras test answer', url: 'https://api.cerebras.ai/v1/chat/completions' },
    { id: 'ollama', payload: { message: { content: 'Ollama test answer' } }, expected: 'Ollama test answer', url: 'http://127.0.0.1:11434/api/chat' },
  ];

  for (const item of cases) {
    await t.test(item.id, async () => {
      let observedUrl = '';
      const result = await requestBrainProvider(
        provider(item.id), 'synthetic prompt', 'synthetic system', 'http://127.0.0.1:11434',
        { fetcher: async (input) => { observedUrl = String(input); return jsonResponse(item.payload); } },
      );
      assert.equal(observedUrl, item.url);
      assert.equal(result.content, item.expected);
    });
  }
});

test('Gemini uses a cancellable request and validates structured output', async () => {
  let passedSignal: AbortSignal | undefined;
  const geminiClient = {
    models: {
      generateContent: async (request: { config?: { abortSignal?: AbortSignal } }) => {
        passedSignal = request.config?.abortSignal;
        return { text: JSON.stringify({ answer: 'Gemini test answer', inconsistencies: [], nextSteps: [] }) };
      },
    },
  } as unknown as Pick<GoogleGenAI, 'models'>;
  const result = await requestBrainProvider(
    provider('gemini'), 'synthetic prompt', 'synthetic system', 'http://127.0.0.1:11434',
    { geminiClient },
  );
  assert.equal(result.structured?.answer, 'Gemini test answer');
  assert.ok(passedSignal);
});

test('Ollama configuration is restricted to loopback HTTP without embedded credentials', () => {
  assert.equal(validateOllamaBaseUrl('http://127.0.0.1:11434'), 'http://127.0.0.1:11434');
  assert.equal(validateOllamaBaseUrl('http://localhost:11434/'), 'http://localhost:11434');
  assert.equal(validateOllamaBaseUrl('https://127.0.0.1:11434'), null);
  assert.equal(validateOllamaBaseUrl('http://192.168.1.20:11434'), null);
  assert.equal(validateOllamaBaseUrl('http://user:pass@127.0.0.1:11434'), null);
  assert.equal(validateOllamaBaseUrl('http://127.0.0.1:11434/path'), null);
});

test('an unavailable explicit provider never silently routes to a different provider', () => {
  const statuses = [
    { ...provider('ollama'), kind: 'local' as const, availability: 'unavailable' as const, reachable: false },
    { ...provider('openai'), availability: 'unverified' as const, reachable: false },
    { ...provider('deterministic'), kind: 'deterministic' as const, availability: 'verified' as const, reachable: true },
  ];
  assert.equal(selectBrainProvider(statuses, 'ollama', true).id, 'deterministic');
  assert.equal(selectBrainProvider(statuses, undefined, true).id, 'openai');
});

test('malformed provider responses are protocol failures and do not reveal response content', async (t) => {
  const originalKey = process.env.OPENAI_API_KEY;
  process.env.OPENAI_API_KEY = 'synthetic-secret';
  t.after(() => originalKey === undefined ? delete process.env.OPENAI_API_KEY : process.env.OPENAI_API_KEY = originalKey);
  await assert.rejects(
    requestBrainProvider(
      provider('openai'), 'synthetic prompt', 'synthetic system', 'http://127.0.0.1:11434',
      { fetcher: async () => jsonResponse({ choices: [{ message: { content: '' } }] }) },
    ),
    (error: unknown) => error instanceof BrainProviderError && error.kind === 'protocol' &&
      !error.message.includes('synthetic') && !error.message.includes('secret'),
  );
});

test('provider request deadline aborts the operation and reports a timeout', async (t) => {
  const originalKey = process.env.OPENAI_API_KEY;
  process.env.OPENAI_API_KEY = 'synthetic-test-key';
  t.after(() => originalKey === undefined ? delete process.env.OPENAI_API_KEY : process.env.OPENAI_API_KEY = originalKey);
  let observedAbort = false;
  const request = requestBrainProvider(
    provider('openai'), 'synthetic prompt', 'synthetic system', 'http://127.0.0.1:11434',
    {
      timeoutMs: 15,
      fetcher: (_input, init) => new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          observedAbort = true;
          reject(new DOMException('Aborted', 'AbortError'));
        }, { once: true });
      }),
    },
  );
  await assert.rejects(request, (error: unknown) => error instanceof BrainProviderError && error.kind === 'timeout');
  assert.equal(observedAbort, true);
  assert.equal(BRAIN_PROVIDER_TIMEOUT_MS, 15_000);
});

test('caller cancellation aborts the provider and cannot fall back', async (t) => {
  const originalKey = process.env.OPENAI_API_KEY;
  process.env.OPENAI_API_KEY = 'synthetic-test-key';
  t.after(() => originalKey === undefined ? delete process.env.OPENAI_API_KEY : process.env.OPENAI_API_KEY = originalKey);
  const caller = new AbortController();
  let observedAbort = false;
  const request = requestBrainProvider(
    provider('openai'), 'synthetic prompt', 'synthetic system', 'http://127.0.0.1:11434',
    {
      signal: caller.signal,
      fetcher: (_input, init) => new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          observedAbort = true;
          reject(new DOMException('Aborted', 'AbortError'));
        }, { once: true });
      }),
    },
  );
  caller.abort();
  let fallbackCalls = 0;
  await assert.rejects(
    withDeterministicFallback(caller.signal, () => request, () => { fallbackCalls += 1; throw new Error('fallback must not run'); }),
    (error: unknown) => error instanceof BrainProviderError && error.kind === 'cancelled',
  );
  assert.equal(observedAbort, true);
  assert.equal(fallbackCalls, 0);
});

test('provider failure uses deterministic fallback and a later recovered response is returned', async (t) => {
  const originalKey = process.env.OPENAI_API_KEY;
  process.env.OPENAI_API_KEY = 'synthetic-test-key';
  t.after(() => originalKey === undefined ? delete process.env.OPENAI_API_KEY : process.env.OPENAI_API_KEY = originalKey);
  let fallbackCalls = 0;
  const first = await withDeterministicFallback<string>(
    undefined,
    () => requestBrainProvider(
      provider('openai'), 'synthetic prompt', 'synthetic system', 'http://127.0.0.1:11434',
      { fetcher: async () => jsonResponse({}, 503) },
    ).then((result) => result.content),
    () => { fallbackCalls += 1; return 'deterministic'; },
  );
  const second = await withDeterministicFallback<string>(
    undefined,
    () => requestBrainProvider(
      provider('openai'), 'synthetic prompt', 'synthetic system', 'http://127.0.0.1:11434',
      { fetcher: async () => jsonResponse({ choices: [{ message: { content: 'provider response' } }] }) },
    ).then((result) => result.content),
    () => { fallbackCalls += 1; return 'deterministic'; },
  );
  assert.equal(first, 'deterministic');
  assert.equal(second, 'provider response');
  assert.equal(fallbackCalls, 1);
});

test('Gemini SDK network failures retain safe diagnostic metadata without exposing messages', async () => {
  const geminiClient = {
    models: {
      generateContent: async () => { throw new TypeError('fetch failed: synthetic-secret-must-not-leak'); },
    },
  } as unknown as Pick<GoogleGenAI, 'models'>;
  await assert.rejects(
    requestBrainProvider(provider('gemini'), 'synthetic prompt', 'synthetic system', '', { geminiClient }),
    (error: unknown) => error instanceof BrainProviderError &&
      error.kind === 'unavailable' &&
      error.diagnostic?.category === 'network' &&
      error.diagnostic.errorName === 'TypeError' &&
      !error.message.includes('synthetic-secret'),
  );
});

test('Gemini SDK HTTP failures classify authentication and rate limits safely', async (t) => {
  for (const item of [
    { status: 401, category: 'authentication' },
    { status: 429, category: 'rate_limit' },
  ] as const) {
    await t.test(String(item.status), async () => {
      const apiError = Object.assign(new Error('private response text'), { name: 'ApiError', status: item.status });
      const geminiClient = {
        models: { generateContent: async () => { throw apiError; } },
      } as unknown as Pick<GoogleGenAI, 'models'>;
      await assert.rejects(
        requestBrainProvider(provider('gemini'), 'synthetic prompt', 'synthetic system', '', { geminiClient }),
        (error: unknown) => error instanceof BrainProviderError &&
          error.diagnostic?.category === item.category &&
          error.diagnostic.httpStatus === item.status &&
          error.diagnostic.errorName === 'ApiError' &&
          !error.message.includes('private response text'),
      );
    });
  }
});

test('llama.cpp needs a ready single model, stays local, and detects disconnects', async t => {
  const { probeLlamaCpp } = await import('./llamaCpp.ts');
  const before = process.env.FX1_LLAMACPP_ENABLED;
  t.after(() => {
    if (before === undefined) delete process.env.FX1_LLAMACPP_ENABLED;
    else process.env.FX1_LLAMACPP_ENABLED = before;
  });
  process.env.FX1_LLAMACPP_ENABLED = 'true';
  const fetcher: typeof fetch = async (url, init) => {
    assert.equal(init?.redirect, 'error');
    assert.equal(new URL(String(url)).origin, 'http://127.0.0.1:8080');
    switch (new URL(String(url)).pathname) {
      case '/health': return jsonResponse({ status: 'ok' });
      case '/v1/models': return jsonResponse({ data: [{ id: 'fixture' }] });
      case '/v1/chat/completions':
        assert.equal(JSON.parse(String(init?.body)).messages[1].content, 'hello');
        return jsonResponse({ model: 'fixture', choices: [{ message: { content: 'local answer' } }] });
      default: throw new Error('Unexpected route');
    }
  };
  const ready = await probeLlamaCpp(fetcher);
  assert.equal(ready.reachable, true);
  assert.equal(selectBrainProvider([provider('gemini'), ready], undefined, true).id, 'llamacpp');
  const answer = await requestBrainProvider(ready, 'hello', 'system', '', { fetcher });
  assert.equal(answer.content, 'local answer');
  await assert.rejects(requestBrainProvider(ready, 'hello', 'system', '', {
    fetcher: async () => jsonResponse({ model: 'different', choices: [{ message: { content: 'wrong' } }] }),
  }), BrainProviderError);
  assert.equal((await probeLlamaCpp(async () => { throw new Error('disconnected'); })).reachable, false);
  assert.equal((await probeLlamaCpp(async () => jsonResponse({ status: 'ok', data: [] }))).reachable, false);
});

test('reply delivery is one-shot, explicitly addressed and discarded after disconnect', async () => {
  const { createReplyChannel } = await import('./ownerUpdates.ts');
  const channel = createReplyChannel();
  const controller = new AbortController();
  const first = channel.receive('a', 'phone', controller.signal);
  assert.ok(first);
  assert.equal(channel.receive('a', 'phone', controller.signal), undefined);
  const reply = { interactionId: 'id', answer: 'private' };
  channel.offer('b', 'phone', reply);
  channel.offer('a', 'laptop', reply);
  controller.abort();
  assert.equal(await first, undefined);
  channel.offer('a', 'phone', reply);
  const second = channel.receive('a', 'phone', new AbortController().signal);
  channel.offer('a', 'phone', { ...reply, answer: 'new' });
  assert.equal((await second)?.answer, 'new');
});
