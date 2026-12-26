import { BrainProviderError } from './brainProviders.ts';

// Internal contract only, not an assumption about Altare's wire protocol.
export interface InferenceTransport {
  infer(input: { model: string; prompt: string; maxTokens: number; signal: AbortSignal }): Promise<{
    content: string; billedTokens?: number;
  }>;
}

function limit(value: string | undefined, fallback: number, ceiling: number) {
  if (value === undefined) return fallback;
  if (!/^[1-9]\d*$/.test(value) || Number(value) > ceiling) return 0;
  return Number(value);
}

// No production transport until API, models, pricing and account caps are verified.
export function createAltare(env: NodeJS.ProcessEnv, transport?: InferenceTransport) {
  const model = env.ALTARE_MODEL;
  const key = env.ALTARE_API_KEY?.trim();
  const timeout = limit(env.ALTARE_TIMEOUT_MS, 2000, 2500);
  const rpm = limit(env.ALTARE_REQUESTS_PER_MINUTE, 1, 10);
  const maxTokens = limit(env.ALTARE_MAX_OUTPUT_TOKENS, 256, 1024);
  let calls: number[] = [];

  return async (prompt: string, authorize: () => void, signal?: AbortSignal) => {
    if (!transport || !model || !/^[a-zA-Z0-9._:/-]{1,128}$/.test(model) ||
        !key || !timeout || !rpm || !maxTokens || !prompt.trim() || Buffer.byteLength(prompt) > 8192) {
      throw new BrainProviderError('unavailable');
    }
    const now = Date.now();
    calls = calls.filter(time => time > now - 60000);
    if (calls.length >= rpm) throw new BrainProviderError('unavailable');
    const deadline = AbortSignal.timeout(timeout);
    const abort = signal ? AbortSignal.any([signal, deadline]) : deadline;
    authorize();
    if (abort.aborted) throw new BrainProviderError('cancelled');
    calls.push(now);
    const cancelled = Promise.withResolvers<never>();
    const stop = () => cancelled.reject(new BrainProviderError('cancelled'));
    abort.addEventListener('abort', stop, { once: true });
    try {
      const result = await Promise.race([
        transport.infer({ model, prompt, maxTokens, signal: abort }), cancelled.promise,
      ]);
      if (typeof result.content !== 'string' || !result.content.trim() ||
          Buffer.byteLength(result.content) > 32768 || result.content.includes(key) ||
          (result.billedTokens !== undefined && (!Number.isSafeInteger(result.billedTokens) || result.billedTokens < 0))) {
        throw new BrainProviderError('protocol');
      }
      authorize();
      abort.throwIfAborted();
      return { content: result.content, billedTokens: result.billedTokens, model };
    } catch {
      throw new BrainProviderError(signal?.aborted ? 'cancelled' : deadline.aborted ? 'timeout' : 'unavailable');
    } finally {
      abort.removeEventListener('abort', stop);
    }
  };
}

// https://docs.altare.gg/inference/chat. No default sender: production stays
// disconnected until team access, data processing and spending are approved.
export function createAltareChat(env: NodeJS.ProcessEnv, send: typeof fetch) {
  const key = env.ALTARE_API_KEY?.trim();
  return createAltare(env, {
    async infer({ model, prompt, maxTokens, signal }) {
      const response = await send('https://inference.altare.global/v1/chat/completions', {
        method: 'POST', redirect: 'error', credentials: 'omit', cache: 'no-store', signal,
        headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model, messages: [{ role: 'user', content: prompt }], stream: false, max_tokens: maxTokens,
        }),
      });
      if (response.status !== 200 || !response.body ||
          !/^application\/json(?:;|$)/i.test(response.headers.get('content-type') ?? '')) {
        await response.body?.cancel();
        throw new BrainProviderError('unavailable');
      }

      // Bound the decoded body, including reasoning and unused metadata.
      const reader = response.body.getReader();
      const bytes = Buffer.alloc(128 * 1024);
      let offset = 0;
      try {
        while (true) {
          signal.throwIfAborted();
          const { done, value } = await reader.read();
          if (done) break;
          if (offset + value.length > bytes.length) throw new BrainProviderError('protocol');
          bytes.set(value, offset);
          offset += value.length;
        }
      } finally {
        await reader.cancel();
      }

      const data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, offset)));
      const choice = data?.choices?.[0];
      if (data?.object !== 'chat.completion' || data.model !== model || data.error ||
          !Array.isArray(data.choices) || data.choices.length !== 1 || choice?.index !== 0 ||
          choice.finish_reason !== 'stop' || choice.message?.role !== 'assistant' ||
          choice.message.tool_calls || choice.message.refusal) {
        throw new BrainProviderError('protocol');
      }
      return { content: choice.message.content, billedTokens: data.usage?.total_tokens };
    },
  });
}
