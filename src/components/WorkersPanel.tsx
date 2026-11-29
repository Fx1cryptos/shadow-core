import React, { useEffect, useState } from 'react';
import { Copy, KeyRound, Play, Plus, RefreshCw, Server, ShieldOff } from 'lucide-react';
import type { TargetScope, UserRole, WorkerJob, WorkerRecord } from '../types/fx1';
import { apiFetch } from '../lib/api';

interface WorkersPanelProps {
  scopes: TargetScope[];
  userRole: UserRole;
}

export const WorkersPanel: React.FC<WorkersPanelProps> = ({ scopes, userRole }) => {
  const [workers, setWorkers] = useState<WorkerRecord[]>([]);
  const [jobs, setJobs] = useState<WorkerJob[]>([]);
  const [workerName, setWorkerName] = useState('kali-wsl-primary');
  const [workerEnv, setWorkerEnv] = useState('Kali Linux WSL2');
  const [issuedToken, setIssuedToken] = useState<string | null>(null);
  const [workerScript, setWorkerScript] = useState<string>('');
  const [showScript, setShowScript] = useState(false);

  // Dispatch job form
  const [selectedWorkerId, setSelectedWorkerId] = useState('');
  const [selectedScopeId, setSelectedScopeId] = useState('');
  const [adapter, setAdapter] = useState<WorkerJob['adapter']>('dns_lookup');
  const [error, setError] = useState<string | null>(null);

  const loadWorkers = async () => {
    try {
      const res = await apiFetch<{ workers: WorkerRecord[]; jobs: WorkerJob[] }>('/api/workers');
      setWorkers(res.workers);
      setJobs(res.jobs);
      if (!selectedWorkerId && res.workers.length > 0) {
        setSelectedWorkerId(res.workers[0].id);
      }
    } catch {
      // ignore offline
    }
  };

  useEffect(() => {
    void loadWorkers();
  }, []);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setIssuedToken(null);
    try {
      const res = await apiFetch<{ worker: WorkerRecord; rawToken: string }>('/api/workers/register', {
        method: 'POST',
        body: JSON.stringify({
          name: workerName,
          environment: workerEnv,
          capabilities: ['dns_lookup', 'http_headers', 'nmap_parse'],
        }),
      });
      setIssuedToken(res.rawToken);
      await loadWorkers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register worker.');
    }
  };

  const handleRotate = async (id: string) => {
    setError(null);
    try {
      const res = await apiFetch<{ rawToken: string }>(`/api/workers/${id}/rotate`, {
        method: 'POST',
      });
      setIssuedToken(res.rawToken);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rotation failed.');
    }
  };

  const handleRevoke = async (id: string) => {
    setError(null);
    try {
      await apiFetch(`/api/workers/${id}/revoke`, { method: 'POST' });
      await loadWorkers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Revocation failed.');
    }
  };

  const handleFetchScript = async () => {
    try {
      const res = await apiFetch<{ script: string }>('/api/workers/script');
      setWorkerScript(res.script);
      setShowScript(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch worker script.');
    }
  };

  const handleDispatchJob = async (e: React.FormEvent) => {
    e.preventDefault();
    const wId = selectedWorkerId || workers.find((w) => w.status !== 'revoked')?.id;
    const scope = scopes.find((s) => s.id === selectedScopeId) || scopes.find((s) => s.approved);
    if (!wId || !scope) {
      setError('Select an active worker and an approved target scope.');
      return;
    }
    setError(null);
    try {
      await apiFetch(`/api/workers/${wId}/jobs`, {
        method: 'POST',
        body: JSON.stringify({
          scopeId: scope.id,
          target: scope.target,
          adapter,
        }),
      });
      await loadWorkers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to queue worker job.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Register Worker */}
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Server className="h-5 w-5 text-emerald-400" aria-hidden="true" />
              <h2 className="text-lg font-semibold text-slate-100">Local Worker Control Plane</h2>
            </div>
            <button
              type="button"
              onClick={() => void handleFetchScript()}
              className="min-h-[38px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-500"
            >
              Get Kali WSL Script
            </button>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Workers initiate outbound HTTPS polling only (zero open inbound ports on Kali). Credentials are SHA-256 hashed server-side and shown once.
          </p>

          {userRole === 'admin' && (
            <form onSubmit={handleRegister} className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
              <input
                type="text"
                required
                value={workerName}
                onChange={(e) => setWorkerName(e.target.value)}
                placeholder="Worker ID (e.g., kali-wsl-primary)"
                className="min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
              />
              <input
                type="text"
                required
                value={workerEnv}
                onChange={(e) => setWorkerEnv(e.target.value)}
                placeholder="Environment (e.g., Kali Linux WSL2)"
                className="min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
              />
              <button
                type="submit"
                className="sm:col-span-2 inline-flex min-h-[44px] items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                <Plus className="h-4 w-4" aria-hidden="true" />
                Register New Local Worker
              </button>
            </form>
          )}

          {issuedToken && (
            <div className="mt-4 rounded-xl border border-amber-500/40 bg-amber-500/10 p-4">
              <div className="flex items-center justify-between text-xs font-semibold text-amber-200">
                <span>One-Time Worker Credential (Store in Kali Env Var Only)</span>
                <button
                  type="button"
                  onClick={() => void navigator.clipboard.writeText(issuedToken)}
                  className="inline-flex items-center gap-1 rounded border border-amber-500/40 px-2 py-1 text-xs hover:bg-amber-500/20"
                >
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  Copy Token
                </button>
              </div>
              <pre className="mt-2 overflow-x-auto rounded bg-[#0b0f14] p-2.5 font-mono text-xs text-emerald-300">
                export FX1_WORKER_TOKEN=&quot;{issuedToken}&quot;
              </pre>
            </div>
          )}

          {error && (
            <div role="alert" className="mt-3 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {error}
            </div>
          )}
        </div>

        {/* Queue Authorized Worker Job */}
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
          <h3 className="text-base font-semibold text-slate-100">Dispatch Authorized Worker Job</h3>
          <p className="mt-1 text-xs text-slate-400">
            Jobs pass through the Heart Target Scope policy check before becoming visible to the polling worker.
          </p>
          <form onSubmit={handleDispatchJob} className="mt-4 space-y-3">
            <select
              aria-label="Select Worker"
              value={selectedWorkerId}
              onChange={(e) => setSelectedWorkerId(e.target.value)}
              className="w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
            >
              {workers.length === 0 && <option value="">No registered workers</option>}
              {workers
                .filter((w) => w.status !== 'revoked')
                .map((w) => (
                  <option key={w.id} value={w.id}>
                    {w.name} ({w.status})
                  </option>
                ))}
            </select>

            <select
              aria-label="Select Target Scope"
              value={selectedScopeId}
              onChange={(e) => setSelectedScopeId(e.target.value)}
              className="w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
            >
              <option value="">Select approved scope...</option>
              {scopes
                .filter((s) => s.approved)
                .map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} — {s.target}
                  </option>
                ))}
            </select>

            <select
              aria-label="Select Worker Adapter"
              value={adapter}
              onChange={(e) => setAdapter(e.target.value as WorkerJob['adapter'])}
              className="w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
            >
              <option value="dns_lookup">dns_lookup (dig +short)</option>
              <option value="http_headers">http_headers (curl -sSIL)</option>
            </select>

            <button
              type="submit"
              disabled={workers.filter((w) => w.status !== 'revoked').length === 0}
              className="inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50"
            >
              <Play className="h-4 w-4" aria-hidden="true" />
              Queue Authorized Job for Worker
            </button>
          </form>
        </div>
      </div>

      {/* Registered Workers Table */}
      <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-slate-100">Registered Workers ({workers.length})</h3>
          <button
            type="button"
            onClick={() => void loadWorkers()}
            className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1 text-xs text-slate-300 hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
        </div>

        {workers.length === 0 ? (
          <p className="mt-3 text-xs text-slate-400">
            No local workers registered yet. Register your Kali Linux WSL worker above.
          </p>
        ) : (
          <div className="mt-4 space-y-3">
            {workers.map((w) => (
              <div
                key={w.id}
                className="flex flex-col gap-3 rounded-xl border border-slate-800 bg-[#0b0f14] p-4 sm:flex-row sm:items-center sm:justify-between"
              >
                <div>
                  <div className="flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-100">
                    <span>{w.name}</span>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span
                      className={`text-xs font-mono capitalize ${
                        w.status === 'online'
                          ? 'text-emerald-400'
                          : w.status === 'revoked'
                            ? 'text-red-400'
                            : 'text-amber-400'
                      }`}
                    >
                      {w.status}
                    </span>
                  </div>
                  <div className="mt-1 text-xs text-slate-400 font-mono tabular-nums">
                    {w.environment} {w.hostname ? `· Host: ${w.hostname}` : ''} · Heartbeat:{' '}
                    {w.lastHeartbeatAt ? new Date(w.lastHeartbeatAt).toLocaleTimeString() : 'Never'}
                  </div>
                  {w.installedTools.length > 0 && (
                    <div className="mt-1 text-xs text-slate-400 font-mono">
                      Installed Tools: {w.installedTools.join(', ')}
                    </div>
                  )}
                </div>

                {userRole === 'admin' && w.status !== 'revoked' && (
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void handleRotate(w.id)}
                      className="inline-flex min-h-[38px] items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
                    >
                      <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                      Rotate Token
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleRevoke(w.id)}
                      className="inline-flex min-h-[38px] items-center gap-1.5 rounded-lg border border-red-500/40 px-3 py-1.5 text-xs text-red-300 hover:bg-red-500/15"
                    >
                      <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                      Revoke
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Kali WSL Script Viewer */}
      {showScript && workerScript && (
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">
              Kali Linux WSL Worker Agent (fx1_worker.py)
            </h3>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void navigator.clipboard.writeText(workerScript)}
                className="inline-flex min-h-[36px] items-center gap-1 rounded-lg border border-slate-700 px-3 py-1 text-xs text-slate-200 hover:bg-slate-800"
              >
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                Copy Script
              </button>
              <button
                type="button"
                onClick={() => setShowScript(false)}
                className="min-h-[36px] rounded-lg border border-slate-700 px-3 py-1 text-xs text-slate-400 hover:bg-slate-800"
              >
                Hide
              </button>
            </div>
          </div>
          <pre className="mt-3 max-h-80 overflow-auto rounded-lg border border-slate-800 bg-[#0b0f14] p-4 font-mono text-xs text-slate-300">
            {workerScript}
          </pre>
        </div>
      )}

      {/* Worker Job History */}
      {jobs.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
          <h3 className="text-base font-semibold text-slate-100">Worker Jobs ({jobs.length})</h3>
          <div className="mt-3 space-y-2.5">
            {jobs.map((j) => (
              <div key={j.id} className="rounded-lg border border-slate-800 bg-[#0b0f14] p-3 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold text-slate-100">
                    {j.adapter} → {j.target}
                  </span>
                  <span className="font-mono text-emerald-400">{j.status}</span>
                </div>
                {j.result && (
                  <pre className="mt-2 overflow-x-auto rounded bg-[#121821] p-2 font-mono text-[11px] text-slate-300">
                    {JSON.stringify(j.result, null, 2)}
                  </pre>
                )}
                {j.error && <div className="mt-1 text-red-400">{j.error}</div>}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
