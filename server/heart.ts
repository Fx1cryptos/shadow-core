import type { ModuleRegistration, SystemHealthSnapshot } from '../src/types/fx1.ts';
import { getProviderStatuses } from './brain.ts';
import { checkStorageHealth, loadState } from './store.ts';
import { validateOllamaBaseUrl } from './brainProviders.ts';

const bootTimestamp = Date.now();

let heartbeatCount = 0;
let lastHeartbeatAt = new Date().toISOString();
let supervisorRunning = false;
let lastConnectivityResult = true;
let lastConnectivityCheckAt = 0;

export function recordHeartbeatBeat(): void {
  heartbeatCount += 1;
  lastHeartbeatAt = new Date().toISOString();
}

export function setSupervisorStatus(running: boolean): void {
  supervisorRunning = running;
}

export async function checkInternetConnectivity(forceProbe = false): Promise<boolean> {
  const state = loadState();
  if (state.settings.airGapForced) {
    return false;
  }
  const now = Date.now();
  if (!forceProbe && now - lastConnectivityCheckAt < 15_000) {
    return lastConnectivityResult;
  }
  lastConnectivityCheckAt = now;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2200);
  try {
    // Lightweight HEAD probe to verify external DNS + HTTPS egress
    const res = await fetch('https://dns.google/resolve?name=example.com&type=A', {
      method: 'HEAD',
      signal: controller.signal,
    });
    lastConnectivityResult = res.ok || res.status < 500;
  } catch {
    lastConnectivityResult = false;
  } finally {
    clearTimeout(timer);
  }
  return lastConnectivityResult;
}

export async function buildSystemHealthSnapshot(forceProbe = false): Promise<SystemHealthSnapshot> {
  const state = loadState();
  const storage = checkStorageHealth();
  const internetConnected = await checkInternetConnectivity(forceProbe);
  const providers = await getProviderStatuses(internetConnected);

  const activeWorkers = state.workers.filter((w) => w.status === 'online');
  const pendingTasks = state.tasks.filter((t) => t.status === 'queued' || t.status === 'running');

  const brainReachable = providers.some((p) => p.id !== 'deterministic' && p.reachable);
  const localLlmReachable = providers.some((p) => p.id === 'ollama' && p.reachable);

  const nowIso = new Date().toISOString();

  const modules: ModuleRegistration[] = [
    {
      id: 'fx1.heart',
      organ: 'heart',
      name: 'FX1 Heart Core Engine',
      category: 'organ',
      version: '1.0.0',
      capabilities: ['module-registry', 'health-probe', 'policy-gatekeeper'],
      state: storage.healthy ? 'active' : 'degraded',
      health: storage.healthy ? 'healthy' : 'degraded',
      lastCheckedAt: nowIso,
      metrics: { registeredModules: 10, scopesConfigured: state.scopes.length },
    },
    {
      id: 'fx1.breathing',
      organ: 'breathing',
      name: 'FX1 Breathing Supervisor',
      category: 'organ',
      version: '1.0.0',
      capabilities: ['heartbeat', 'task-queue', 'crash-recovery', 'sync-reconcile'],
      state: supervisorRunning ? 'active' : 'degraded',
      health: supervisorRunning ? 'healthy' : 'degraded',
      lastCheckedAt: lastHeartbeatAt,
      metrics: { heartbeats: heartbeatCount, pendingTasks: pendingTasks.length },
    },
    {
      id: 'fx1.brain',
      organ: 'brain',
      name: 'FX1 Intelligence Brain',
      category: 'organ',
      version: '1.0.0',
      capabilities: ['reasoning', 'evidence-correlation', 'provider-abstraction', 'offline-fallback'],
      state: 'ready',
      health: brainReachable || localLlmReachable ? 'healthy' : 'degraded',
      lastCheckedAt: nowIso,
      metrics: {
        activeProviders: providers.filter((p) => p.reachable && p.kind !== 'deterministic').length,
        deterministicReady: true,
      },
    },
    {
      id: 'fx1.eyes',
      organ: 'eyes',
      name: 'FX1 Visual Perception',
      category: 'organ',
      version: '1.0.0',
      capabilities: ['screenshot-analysis', 'document-extraction', 'visual-diff', 'camera-opt-in', 'browser-runtime'],
      // Browser permission and an actual camera/image operation cannot be
      // established by this server-side snapshot. Internet reachability alone
      // is not evidence that EYES is available or healthy.
      state: 'degraded',
      health: 'unknown',
      lastCheckedAt: nowIso,
      metrics: { evidenceStored: state.evidence.length, serverVerified: false, cameraRequiresUserPermission: true },
    },
    {
      id: 'fx1.ears',
      organ: 'ears',
      name: 'FX1 Audio & Voice System',
      category: 'organ',
      version: '1.0.0',
      capabilities: ['speech-to-text', 'text-to-speech', 'push-to-talk', 'command-gate', 'browser-runtime'],
      // EAR speech APIs run in the browser and require a user gesture and
      // runtime permission. Server configuration is not a live microphone test.
      state: 'degraded',
      health: 'unknown',
      lastCheckedAt: nowIso,
      metrics: {
        cloudTranscribeAvailable: internetConnected && Boolean(process.env.GEMINI_API_KEY),
        serverVerified: false,
        microphoneRequiresUserPermission: true,
      },
    },
    {
      id: 'fx1.scanner.dns',
      name: 'DNS & Email Security Adapter',
      category: 'scanner',
      version: '1.0.0',
      capabilities: ['dns_intel', 'ip_intel', 'email_sec'],
      state: internetConnected ? 'ready' : 'offline',
      health: internetConnected ? 'healthy' : 'degraded',
      lastCheckedAt: nowIso,
    },
    {
      id: 'fx1.scanner.http',
      name: 'HTTP Security Header Inspector',
      category: 'scanner',
      version: '1.0.0',
      capabilities: ['http_headers'],
      state: internetConnected ? 'ready' : 'offline',
      health: internetConnected ? 'healthy' : 'degraded',
      lastCheckedAt: nowIso,
    },
    {
      id: 'fx1.scanner.nmap_import',
      name: 'Nmap XML/Text Evidence Parser',
      category: 'scanner',
      version: '1.0.0',
      capabilities: ['nmap_import'],
      state: 'ready',
      health: 'healthy',
      lastCheckedAt: nowIso,
    },
    {
      id: 'fx1.worker.control',
      name: 'Local Worker Control Plane',
      category: 'worker',
      version: '1.0.0',
      capabilities: ['worker-auth', 'outbound-job-dispatch', 'kali-wsl-adapter'],
      state: activeWorkers.length > 0 ? 'active' : 'ready',
      health: 'healthy',
      lastCheckedAt: nowIso,
      metrics: {
        registeredWorkers: state.workers.length,
        onlineWorkers: activeWorkers.length,
      },
    },
    {
      id: 'fx1.storage',
      name: 'Atomic Local Store & Audit Log',
      category: 'storage',
      version: '1.0.0',
      capabilities: ['atomic-json-wal', 'append-only-audit', 'retention-policy'],
      state: storage.healthy ? 'active' : 'error',
      health: storage.healthy ? 'healthy' : 'unhealthy',
      lastCheckedAt: nowIso,
      lastError: storage.error || null,
      metrics: { bytes: storage.bytes },
    },
  ];

  return {
    heartbeatCount,
    lastHeartbeatAt,
    uptimeSeconds: Math.floor((Date.now() - bootTimestamp) / 1000),
    supervisorRunning,
    supervisorIntervalMs: state.settings.supervisorIntervalMs,
    internetConnected,
    airGapForced: state.settings.airGapForced,
    lastSyncAt: state.settings.lastSyncAt,
    storageHealthy: storage.healthy,
    storageBytes: storage.bytes,
    pendingTaskCount: pendingTasks.length,
    activeWorkerCount: activeWorkers.length,
    providers,
    modules,
    ollamaBaseUrl: validateOllamaBaseUrl(state.settings.ollamaBaseUrl) ?? '',
    dataRetentionDays: state.settings.dataRetentionDays,
  };
}
