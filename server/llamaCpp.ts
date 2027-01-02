import type { ProviderStatus } from '../src/types/fx1.ts';
import { enabled } from './providerPolicy.ts';

// Fixed workstation origin. Neither the caller nor the model can supply a URL.
export const llamaOrigin = 'http://127.0.0.1:8080';

export async function localJson(response: Response): Promise<unknown> {
  if (!response.ok || !response.body) throw new Error('Local provider unavailable');
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of response.body) {
    bytes += chunk.byteLength;
    if (bytes > 512 * 1024) throw new Error('Local response exceeded limit');
    chunks.push(Buffer.from(chunk));
  }
  return JSON.parse(Buffer.concat(chunks).toString());
}

export async function probeLlamaCpp(fetcher = fetch): Promise<ProviderStatus> {
  const configured = enabled('llamacpp');
  const status: ProviderStatus = {
    id: 'llamacpp', name: 'llama.cpp (local)', kind: 'local', configured,
    reachable: false, availability: 'unavailable', activeModel: '',
    note: configured ? 'No ready model verified on loopback' : 'Disabled by policy',
  };
  if (!configured) return status;
  const signal = AbortSignal.timeout(1800);
  const read = async (path: string) => localJson(await fetcher(llamaOrigin + path,
    { signal, redirect: 'error', cache: 'no-store' }));
  try {
    const health = await read('/health') as { status?: unknown };
    if (health.status !== 'ok') return status;
    const models = await read('/v1/models') as { data?: { id?: unknown }[] };
    const id = models.data?.[0]?.id;
    // Reject ambiguous router listings and filesystem paths. Use --alias on llama-server.
    if (!Array.isArray(models.data) || models.data.length !== 1 ||
        typeof id !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,119}$/.test(id)) return status;
    return { ...status, reachable: true, availability: 'verified', activeModel: id,
      note: 'Local health and model listing verified; inference untested by probe' };
  } catch {
    return status;
  }
}
