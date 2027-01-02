import { probeLlamaCpp } from './llamaCpp.ts';
import type { Express } from 'express';
import type { createApplicationWork } from './applicationWork.ts';
import { cloudProviderConfiguration, probeOllama } from './brain.ts';
import { checkNeonConnection } from './neonStore.ts';
import { requireServiceAuth } from './serviceAuth.ts';
import { enabled } from './providerPolicy.ts';
import { loadState } from './store.ts';

type Health = 'available' | 'unavailable' | 'not_configured' | 'disabled' | 'unverified';
type Probes = { storage: typeof checkNeonConnection; local: typeof probeOllama };

async function inspectEngine(probes: Probes) {
  const { airGapForced, ollamaBaseUrl } = loadState().settings;
  const [storage, local, llama] = await Promise.all([
    probes.storage().catch(() => ({ state: 'unavailable' as const })),
    enabled('ollama') ? probes.local(ollamaBaseUrl).catch(() => ({ reachable: false, models: [] })) : null,
    probeLlamaCpp(),
  ]);
  const memory: Health = storage.state === 'available' || storage.state === 'not_configured'
    ? storage.state : 'unavailable';
  const ollama: Health = !local ? 'disabled' : !ollamaBaseUrl ? 'not_configured'
    : local.reachable && local.models[0]?.trim() ? 'available' : 'unavailable';
  return { memory, ollama, llama, airGapForced };
}

function declaration({ memory, ollama, llama, airGapForced }: Awaited<ReturnType<typeof inspectEngine>>) {
  // No inference or cloud probes. A configured credential is not evidence of liveness.
  const cloud = (id: string, configured: boolean): Health =>
    airGapForced || !enabled(id) ? 'disabled' : configured ? 'unverified' : 'not_configured';
  const config = cloudProviderConfiguration();
  const providers = {
    deterministic: 'available',
    ...(llama.configured ? { llamacpp: llama.reachable ? 'available' as const : 'unavailable' as const } : {}),
    ollama,
    gemini: cloud('gemini', config.geminiConfigured),
    openai: cloud('openai', config.openaiConfigured),
    anthropic: cloud('anthropic', config.anthropicConfigured),
    cerebras: cloud('cerebras', config.cerebrasConfigured),
    groq: cloud('groq', config.groqConfigured),
    openrouter: cloud('openrouter', config.openrouterConfigured),
    altare: 'disabled',
  } satisfies Record<string, Health>;
  const ready = Object.entries(providers).filter(([, state]) => state === 'available').map(([id]) => id);
  // The signed BRAIN route must authenticate a device and persist the interaction in MIND.
  const available = memory === 'available';
  return {
    apiVersion: 'v1',
    engine: 'SHADOWCORE',
    capabilities: {
      conversation: { endpoint: '/api/integrations/white-hacker/v1/brain/query', streaming: false },
      reasoning: available ? ['provider-routing', 'deterministic-fallback', 'structured-response'] : [],
      providers: ready,
      memory: available ? ['account-scoped-approved-knowledge'] : [],
    },
    unavailable: ['vision-api', 'audio-api', ...(!available ? ['brain-query', 'approved-knowledge'] : [])],
    health: { providers, memory, conversation: available ? 'available' : 'unavailable' },
  };
}

export async function engineHealth() {
  return declaration(await inspectEngine({ storage: checkNeonConnection, local: probeOllama })).health;
}

export function registerEngineCapabilities(
  app: Pick<Express, 'get'>,
  track: ReturnType<typeof createApplicationWork>['track'],
  probes: Probes = { storage: checkNeonConnection, local: probeOllama },
) {
  // Share concurrent probes only. Authentication, replay checks and auditing run per request.
  let pending: ReturnType<typeof inspectEngine> | undefined;
  app.get('/api/integrations/white-hacker/v1/capabilities', requireServiceAuth('service:status:read'),
    track(async (_req, res) => {
      res.set('Cache-Control', 'no-store');
      pending ??= inspectEngine(probes).finally(() => { pending = undefined; });
      // WHITE HACKER has a three-second deadline. Keep outstanding work tracked during drain.
      const timer = setTimeout(() => {
        if (!res.destroyed) res.status(503).json({ error: 'Engine status unavailable.' });
      }, 2500);
      try {
        const health = await pending;
        if (!res.headersSent && !res.destroyed) res.json(declaration(health));
      } catch {
        if (!res.headersSent && !res.destroyed) res.status(503).json({ error: 'Engine status unavailable.' });
      } finally {
        clearTimeout(timer);
      }
    }));
}
