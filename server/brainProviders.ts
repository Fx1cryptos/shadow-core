import { llamaOrigin, localJson } from './llamaCpp.ts';
import { GoogleGenAI, Type } from '@google/genai';
import type { ProviderStatus } from '../src/types/fx1.ts';

export const BRAIN_PROVIDER_TIMEOUT_MS = 15_000;

export type BrainProviderFailureKind = 'timeout' | 'cancelled' | 'unavailable' | 'protocol';

export type BrainProviderDiagnosticCategory = 'network' | 'authentication' | 'rate_limit' | 'upstream' | 'request' | 'protocol' | 'timeout' | 'cancelled' | 'unknown';
export interface BrainProviderDiagnostic { category: BrainProviderDiagnosticCategory; errorName: string; httpStatus?: number; causeCode?: string; }
export class BrainProviderError extends Error {
  readonly kind: BrainProviderFailureKind;
  readonly diagnostic?: BrainProviderDiagnostic;
  constructor(kind: BrainProviderFailureKind, diagnostic?: BrainProviderDiagnostic) {
    super('Brain provider ' + kind + '.');
    this.name = 'BrainProviderError';
    this.kind = kind;
    this.diagnostic = diagnostic;
  }
}

export interface BrainProviderResponse {
  content: string;
  structured?: {
    answer: string;
    inconsistencies: string[];
    nextSteps: string[];
    recommendedModule?: string;
    recommendedTarget?: string;
  };
}

export interface BrainProviderRequestOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  fetcher?: typeof fetch;
  geminiClient?: Pick<GoogleGenAI, 'models'>;
}

function protocolFailure(): BrainProviderError {
  return new BrainProviderError('protocol', { category: 'protocol', errorName: 'ProtocolError' });
}
function safeDiagnostic(error: unknown): BrainProviderDiagnostic {
  const value = typeof error === 'object' && error !== null ? error as Record<string, unknown> : {};
  const response = typeof value.response === 'object' && value.response !== null ? value.response as Record<string, unknown> : {};
  const statusValue = value.status ?? value.statusCode ?? response.status;
  const status = typeof statusValue === 'number' && Number.isInteger(statusValue) ? statusValue : undefined;
  const rawName = typeof value.name === 'string' ? value.name : 'Error';
  const errorName = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/.test(rawName) ? rawName : 'Error';
  const cause = typeof value.cause === 'object' && value.cause !== null ? value.cause as Record<string, unknown> : {};
  const rawCode = typeof cause.code === 'string' ? cause.code : undefined;
  const causeCode = rawCode && /^[A-Z0-9_]{1,40}$/.test(rawCode) ? rawCode : undefined;
  let category: BrainProviderDiagnosticCategory = 'unknown';
  if (status === 401 || status === 403) category = 'authentication';
  else if (status === 429) category = 'rate_limit';
  else if (status !== undefined && status >= 500) category = 'upstream';
  else if (status !== undefined && status >= 400) category = 'request';
  else if (causeCode || errorName === 'TypeError' || errorName === 'FetchError') category = 'network';
  return { category, errorName, ...(status !== undefined ? { httpStatus: status } : {}), ...(causeCode ? { causeCode } : {}) };
}

function requireText(value: unknown): string {
  if (typeof value !== 'string' || !value.trim()) throw protocolFailure();
  return value.trim();
}

function parseJson(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw protocolFailure();
  return value as Record<string, unknown>;
}

function parseGeminiResponse(text: string): BrainProviderResponse {
  let payload: unknown;
  try {
    payload = JSON.parse(text);
  } catch {
    throw protocolFailure();
  }
  const record = parseJson(payload);
  const answer = requireText(record.answer);
  const inconsistencies = record.inconsistencies ?? [];
  const nextSteps = record.nextSteps ?? [];
  if (!Array.isArray(inconsistencies) || inconsistencies.some((item) => typeof item !== 'string') ||
      !Array.isArray(nextSteps) || nextSteps.some((item) => typeof item !== 'string') ||
      (record.recommendedModule !== undefined && typeof record.recommendedModule !== 'string') ||
      (record.recommendedTarget !== undefined && typeof record.recommendedTarget !== 'string')) {
    throw protocolFailure();
  }
  return {
    content: answer,
    structured: {
      answer,
      inconsistencies: inconsistencies as string[],
      nextSteps: nextSteps as string[],
      ...(typeof record.recommendedModule === 'string' ? { recommendedModule: record.recommendedModule } : {}),
      ...(typeof record.recommendedTarget === 'string' ? { recommendedTarget: record.recommendedTarget } : {}),
    },
  };
}

function geminiClient(): GoogleGenAI | null {
  const key = process.env.GEMINI_API_KEY?.trim();
  if (!key || key === 'MY_GEMINI_API_KEY') return null;
  return new GoogleGenAI({
    apiKey: key,
    httpOptions: { retryOptions: { attempts: 1 } },
  });
}

export function validateOllamaBaseUrl(baseUrl: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname) ||
      parsed.username || parsed.password || parsed.search || parsed.hash || !['', '/'].includes(parsed.pathname)) {
    return null;
  }
  return parsed.origin;
}

function ollamaEndpoint(baseUrl: string): URL {
  const origin = validateOllamaBaseUrl(baseUrl);
  if (!origin) throw new BrainProviderError('unavailable');
  return new URL('/api/chat', origin);
}

function responseContent(provider: ProviderStatus['id'], payload: unknown): string {
  const record = parseJson(payload);
  if (provider === 'llamacpp' || provider === 'openai' || provider === 'cerebras' || provider === 'groq' || provider === 'openrouter') {
    const choices = record.choices;
    if (!Array.isArray(choices) || !choices.length) throw protocolFailure();
    const first = parseJson(choices[0]);
    const message = parseJson(first.message);
    return requireText(message.content);
  }
  if (provider === 'anthropic') {
    if (!Array.isArray(record.content)) throw protocolFailure();
    const textPart = record.content.find((part) => {
      if (typeof part !== 'object' || part === null || Array.isArray(part)) return false;
      return (part as Record<string, unknown>).type === 'text';
    });
    return requireText(parseJson(textPart).text);
  }
  const message = parseJson(record.message);
  return requireText(message.content);
}

export async function requestBrainProvider(
  provider: ProviderStatus,
  prompt: string,
  systemInstruction: string,
  ollamaBaseUrl: string,
  options: BrainProviderRequestOptions = {},
): Promise<BrainProviderResponse> {
  const controller = new AbortController();
  let timedOut = false;
  const timeout = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, options.timeoutMs ?? BRAIN_PROVIDER_TIMEOUT_MS);
  const abortFromCaller = () => controller.abort();
  if (options.signal?.aborted) abortFromCaller();
  else options.signal?.addEventListener('abort', abortFromCaller, { once: true });

  try {
    if (controller.signal.aborted) throw new BrainProviderError('cancelled');
    if (provider.id === 'gemini') {
      const client = options.geminiClient ?? geminiClient();
      if (!client) throw new BrainProviderError('unavailable');
      const response = await client.models.generateContent({
        model: provider.activeModel,
        contents: prompt,
        config: {
          systemInstruction,
          abortSignal: controller.signal,
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              answer: { type: Type.STRING },
              inconsistencies: { type: Type.ARRAY, items: { type: Type.STRING } },
              nextSteps: { type: Type.ARRAY, items: { type: Type.STRING } },
              recommendedModule: { type: Type.STRING },
              recommendedTarget: { type: Type.STRING },
            },
          },
        },
      });
      return parseGeminiResponse(requireText(response.text));
    }

    const fetcher = options.fetcher ?? globalThis.fetch;
    let endpoint: string | URL;
    let headers: Record<string, string>;
    let body: string;
    if (provider.id === 'openai' || provider.id === 'cerebras' || provider.id === 'groq' || provider.id === 'openrouter') {
      const key = process.env[provider.id.toUpperCase() + '_API_KEY'];
      if (!key?.trim()) throw new BrainProviderError('unavailable');
      endpoint = {
        openai: 'https://api.openai.com/v1/chat/completions',
        cerebras: 'https://api.cerebras.ai/v1/chat/completions',
        groq: 'https://api.groq.com/openai/v1/chat/completions',
        openrouter: 'https://openrouter.ai/api/v1/chat/completions',
      }[provider.id];
      headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` };
      body = JSON.stringify({
        model: provider.activeModel,
        messages: [{ role: 'system', content: systemInstruction }, { role: 'user', content: prompt }],
      });
    } else if (provider.id === 'anthropic') {
      const key = process.env.ANTHROPIC_API_KEY;
      if (!key?.trim()) throw new BrainProviderError('unavailable');
      endpoint = 'https://api.anthropic.com/v1/messages';
      headers = { 'Content-Type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' };
      body = JSON.stringify({
        model: provider.activeModel,
        max_tokens: 1024,
        system: systemInstruction,
        messages: [{ role: 'user', content: prompt }],
      });
    } else if (provider.id === 'llamacpp') {
      endpoint = llamaOrigin + '/v1/chat/completions';
      headers = { 'Content-Type': 'application/json' };
      body = JSON.stringify({ model: provider.activeModel, stream: false, max_tokens: 512,
        messages: [{ role: 'system', content: systemInstruction }, { role: 'user', content: prompt }] });
    } else if (provider.id === 'ollama') {
      endpoint = ollamaEndpoint(ollamaBaseUrl);
      headers = { 'Content-Type': 'application/json' };
      body = JSON.stringify({
        model: provider.activeModel,
        stream: false,
        messages: [{ role: 'system', content: systemInstruction }, { role: 'user', content: prompt }],
      });
    } else {
      throw new BrainProviderError('unavailable');
    }

    const response = await fetcher(endpoint, {
      method: 'POST',
      headers,
      body,
      cache: 'no-store',
      redirect: 'error',
      signal: controller.signal,
    });
    if (!response.ok) throw new BrainProviderError('unavailable');
    let payload: unknown;
    try {
      payload = provider.kind === 'local' ? await localJson(response) : await response.json();
      if (provider.id === 'llamacpp' && parseJson(payload).model !== provider.activeModel) throw protocolFailure();
    } catch {
      throw protocolFailure();
    }
    return { content: responseContent(provider.id, payload) };
  } catch (error) {
    if (timedOut) throw new BrainProviderError('timeout');
    if (options.signal?.aborted) throw new BrainProviderError('cancelled');
    if (error instanceof BrainProviderError) throw error;
    throw new BrainProviderError('unavailable', safeDiagnostic(error));
  } finally {
    clearTimeout(timeout);
    options.signal?.removeEventListener('abort', abortFromCaller);
  }
}

export async function withDeterministicFallback<T>(
  signal: AbortSignal | undefined,
  request: () => Promise<T>,
  fallback: (reason: 'timeout' | 'unavailable' | 'protocol') => T,
): Promise<T> {
  try {
    return await request();
  } catch (error) {
    if (error instanceof BrainProviderError && error.kind === 'cancelled') throw error;
    if (signal?.aborted) throw new BrainProviderError('cancelled');
    const reason = error instanceof BrainProviderError &&
      (error.kind === 'timeout' || error.kind === 'protocol') ? error.kind : 'unavailable';
    return fallback(reason);
  }
}
