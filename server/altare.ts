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
