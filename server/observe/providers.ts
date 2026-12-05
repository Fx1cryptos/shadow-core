// Telemetry providers: Railway and Cloudflare Workers push/pull telemetry into
// this normalized shape instead of re-implementing the backend. First release ships
// only the in-process provider; the others report "not_configured" honestly.
export interface DeploymentRecord { id: string; status: string; createdAt: string | null; commit: string | null; branch: string | null }
export interface ProviderStatus { id: string; label: string; kind: 'runtime' | 'platform' | 'edge'; state: 'active' | 'not_configured'; detail: string; capabilities: string[] }
export interface TelemetryProvider {
  status(): ProviderStatus;
  deployments?(): { current: DeploymentRecord | null; history: DeploymentRecord[] | null; note: string };
}

const env = (k: string) => process.env[k]?.trim() || null;

const railway: TelemetryProvider = {
  status: () => ({
    id: 'railway', label: 'Railway', kind: 'platform',
    state: env('RAILWAY_DEPLOYMENT_ID') ? 'active' : 'not_configured',
    detail: env('RAILWAY_DEPLOYMENT_ID') ? 'Current deployment read from Railway-injected environment. Deployment history needs a Railway API integration (not configured).' : 'Not running on Railway.',
    capabilities: ['current deployment', 'deployment history (planned)', 'platform metrics (planned)'],
  }),
  deployments() {
    const id = env('RAILWAY_DEPLOYMENT_ID');
    return {
      current: id ? { id: id.slice(0, 8), status: 'running', createdAt: null, commit: env('RAILWAY_GIT_COMMIT_SHA')?.slice(0, 7) ?? null, branch: env('RAILWAY_GIT_BRANCH') } : null,
      history: null,
      note: 'Deployment history is unavailable until a Railway API integration is added.',
    };
  },
};
const cloudflare: TelemetryProvider = {
  status: () => ({ id: 'cloudflare-workers', label: 'Cloudflare Workers', kind: 'edge', state: 'not_configured', detail: 'Planned: Workers will POST normalized, pre-redacted events to an authenticated ingest endpoint.', capabilities: ['edge request metrics (planned)', 'edge logs (planned)'] }),
};
const local: TelemetryProvider = {
  status: () => ({ id: 'process', label: 'In-process collector', kind: 'runtime', state: 'active', detail: 'Bounded in-memory buffers; nothing written to disk.', capabilities: ['cpu', 'memory', 'uptime', 'requests', 'latency', 'logs'] }),
};
export const providers: TelemetryProvider[] = [local, railway, cloudflare];
