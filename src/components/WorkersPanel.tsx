import React, { useEffect, useState } from 'react';
import { RefreshCw, Server, ShieldOff } from 'lucide-react';
import type { TargetScope, UserRole, WorkerJob, WorkerRecord } from '../types/fx1';
import { apiFetch } from '../lib/api';

interface WorkersPanelProps {
  scopes: TargetScope[];
  userRole: UserRole;
}

export const WorkersPanel: React.FC<WorkersPanelProps> = ({ userRole }) => {
  const [workers, setWorkers] = useState<WorkerRecord[]>([]);
  const [jobs, setJobs] = useState<WorkerJob[]>([]);
  const [error, setError] = useState<string | null>(null);

  const loadWorkers = async () => {
    try {
      const res = await apiFetch<{ workers: WorkerRecord[]; jobs: WorkerJob[] }>('/api/workers');
      setWorkers(res.workers);
      setJobs(res.jobs);
    } catch {
      // ignore offline
    }
  };

  useEffect(() => {
    void loadWorkers();
  }, []);

  const handleRevoke = async (id: string) => {
    setError(null);
    try {
      await apiFetch(`/api/workers/${id}/revoke`, { method: 'POST' });
      await loadWorkers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Revocation failed.');
    }
  };

  return (
    <div className="space-y-6">
      <p role="status">Worker enrollment, credential issuance and remote dispatch are closed. Administrators can revoke existing workers.</p>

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
            No local workers registered yet.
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
