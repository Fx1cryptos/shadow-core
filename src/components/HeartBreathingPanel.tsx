import React, { useEffect, useState } from 'react';
import { Activity, Cloud, CloudOff, Database, HeartPulse, RefreshCw, XCircle } from 'lucide-react';
import type {
  AuditLogEntry,
  QueuedTask,
  SyncQueueItem,
  SystemHealthSnapshot,
} from '../types/fx1';
import { apiFetch } from '../lib/api';

interface HeartBreathingPanelProps {
  health: SystemHealthSnapshot | null;
  browserOnline: boolean;
  syncQueue: SyncQueueItem[];
  onRefreshHealth: () => Promise<void>;
  onReconcileSync: () => Promise<void>;
}

export const HeartBreathingPanel: React.FC<HeartBreathingPanelProps> = ({
  health,
  browserOnline,
  syncQueue,
  onRefreshHealth,
  onReconcileSync,
}) => {
  const [tasks, setTasks] = useState<QueuedTask[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [reconciling, setReconciling] = useState(false);

  const loadDetails = async () => {
    setLoading(true);
    try {
      const [qRes, aRes] = await Promise.all([
        apiFetch<{ tasks: QueuedTask[] }>('/api/queue'),
        apiFetch<{ logs: AuditLogEntry[] }>('/api/audit'),
      ]);
      setTasks(qRes.tasks);
      setAuditLogs(aRes.logs);
    } catch {
      // Offline or viewer role
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadDetails();
  }, [health?.heartbeatCount]);

  const handleCancelTask = async (id: string) => {
    try {
      await apiFetch(`/api/queue/${id}/cancel`, { method: 'POST' });
      await loadDetails();
      await onRefreshHealth();
    } catch {
      // ignore
    }
  };

  const handleReconcile = async () => {
    setReconciling(true);
    try {
      await onReconcileSync();
      await loadDetails();
    } finally {
      setReconciling(false);
    }
  };

  const swSupported = typeof navigator !== 'undefined' && 'serviceWorker' in navigator;
  const idbSupported = typeof indexedDB !== 'undefined';

  return (
    <div className="space-y-6">
      {/* 4 Explicit Operational Layers */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-4">
          <div className="text-xs font-medium text-slate-400">1. Offline Interface</div>
          <div className="mt-1.5 text-base font-semibold text-slate-100">
            {swSupported ? 'PWA Cache Ready' : 'Standard Browser'}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            App shell & IndexedDB cached locally
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#121821] p-4">
          <div className="text-xs font-medium text-slate-400">2. Offline Local Processing</div>
          <div className="mt-1.5 text-base font-semibold text-slate-100">
            {idbSupported ? 'Deterministic + IndexedDB' : 'Memory Only'}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {health?.providers.find((p) => p.kind === 'local' && p.reachable)
              ? 'Local model endpoint reachable'
              : 'Deterministic rule engine active'}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#121821] p-4">
          <div className="text-xs font-medium text-slate-400">3. Background Service</div>
          <div className="mt-1.5 text-base font-semibold text-slate-100 tabular-nums">
            {health?.supervisorRunning ? `Breathing (Beat #${health.heartbeatCount})` : 'Standby'}
          </div>
          <div className="mt-1 text-xs text-slate-400 tabular-nums">
            {health ? `Interval ${health.supervisorIntervalMs / 1000}s · ${health.pendingTaskCount} pending` : 'Server unreachable'}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#121821] p-4">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>4. Cloud Connectivity</span>
            {browserOnline && health?.internetConnected ? (
              <Cloud className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            ) : (
              <CloudOff className="h-4 w-4 text-amber-400" aria-hidden="true" />
            )}
          </div>
          <div className="mt-1.5 text-base font-semibold text-slate-100">
            {health?.airGapForced
              ? 'Air-Gap Forced'
              : browserOnline && health?.internetConnected
                ? 'Online & Syncing'
                : 'Offline'}
          </div>
          <div className="mt-1 text-xs text-slate-400 tabular-nums">
            Last sync: {health?.lastSyncAt ? new Date(health.lastSyncAt).toLocaleTimeString() : 'Never'}
          </div>
        </div>
      </div>

      {/* Central Module Registry */}
      <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <HeartPulse className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <h2 className="text-lg font-semibold text-slate-100">Heart Module Registry</h2>
          </div>
          <button
            type="button"
            onClick={() => void onRefreshHealth()}
            className="inline-flex min-h-[38px] items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-500"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Probe Health
          </button>
        </div>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2.5 pr-4 font-medium">Module</th>
                <th className="py-2.5 pr-4 font-medium">Category</th>
                <th className="py-2.5 pr-4 font-medium">State</th>
                <th className="py-2.5 pr-4 font-medium">Health</th>
                <th className="py-2.5 pr-4 font-medium">Version</th>
                <th className="py-2.5 font-medium">Capabilities</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(health?.modules || []).map((mod) => (
                <tr key={mod.id} className="hover:bg-[#161e29]">
                  <td className="py-2.5 pr-4 font-medium text-slate-100">{mod.name}</td>
                  <td className="py-2.5 pr-4 capitalize text-slate-400">{mod.category}</td>
                  <td className="py-2.5 pr-4 font-mono capitalize text-slate-200">{mod.state}</td>
                  <td
                    className={`py-2.5 pr-4 font-mono capitalize ${
                      mod.health === 'healthy'
                        ? 'text-emerald-400'
                        : mod.health === 'degraded'
                          ? 'text-amber-400'
                          : 'text-red-400'
                    }`}
                  >
                    {mod.health}
                  </td>
                  <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-400">{mod.version}</td>
                  <td className="py-2.5 font-mono text-slate-400">{mod.capabilities.join(' · ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Breathing Task Queue & Offline Sync Queue */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
          <div className="flex items-center gap-2">
            <Activity className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <h3 className="text-base font-semibold text-slate-100">
              Breathing Durable Task Queue ({tasks.length})
            </h3>
          </div>
          {loading && tasks.length === 0 ? (
            <p className="mt-3 text-xs text-slate-400">Loading queue...</p>
          ) : tasks.length === 0 ? (
            <p className="mt-3 text-xs text-slate-400">
              Queue is clear. Offline-deferred assessments and background recovery jobs appear here.
            </p>
          ) : (
            <div className="mt-3 space-y-2.5 max-h-72 overflow-y-auto">
              {tasks.map((t) => (
                <div
                  key={t.id}
                  className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#0b0f14] p-3"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-slate-100 truncate">{t.title}</div>
                    <div className="mt-0.5 text-xs font-mono tabular-nums text-slate-400">
                      {t.status} · attempts {t.attempts}/{t.maxAttempts} · {new Date(t.updatedAt).toLocaleTimeString()}
                    </div>
                    {t.lastError && <div className="mt-1 text-xs text-red-400">{t.lastError}</div>}
                  </div>
                  {(t.status === 'queued' || t.status === 'running') && (
                    <button
                      type="button"
                      onClick={() => void handleCancelTask(t.id)}
                      className="inline-flex min-h-[34px] items-center gap-1 rounded-md border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800 shrink-0"
                    >
                      <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                      Cancel
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Client IndexedDB Sync Queue */}
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Database className="h-5 w-5 text-emerald-400" aria-hidden="true" />
              <h3 className="text-base font-semibold text-slate-100">
                Offline Synchronization Queue ({syncQueue.length})
              </h3>
            </div>
            <button
              type="button"
              disabled={reconciling || !browserOnline || syncQueue.filter((s) => s.status === 'pending').length === 0}
              onClick={() => void handleReconcile()}
              className="min-h-[38px] rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {reconciling ? 'Syncing...' : 'Reconcile Now'}
            </button>
          </div>
          {syncQueue.length === 0 ? (
            <p className="mt-3 text-xs text-slate-400">
              No pending offline mutations in IndexedDB. Actions queued while offline preserve original timestamps and reconcile idempotently.
            </p>
          ) : (
            <div className="mt-3 space-y-2.5 max-h-72 overflow-y-auto">
              {syncQueue.map((item) => (
                <div
                  key={item.clientMutationId}
                  className="rounded-lg border border-slate-800 bg-[#0b0f14] p-3 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-slate-100">{item.kind}</span>
                    <span className="font-mono text-emerald-400">{item.status}</span>
                  </div>
                  <div className="mt-1 font-mono tabular-nums text-slate-400">
                    ID {item.clientMutationId.slice(0, 8)} · {new Date(item.createdAt).toLocaleString()}
                  </div>
                  {item.error && <div className="mt-1 text-red-400">{item.error}</div>}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Audit Logs */}
      <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
        <h3 className="text-base font-semibold text-slate-100">Security Audit Trail (Append-Only)</h3>
        {auditLogs.length === 0 ? (
          <p className="mt-3 text-xs text-slate-400">No audit entries loaded.</p>
        ) : (
          <div className="mt-3 overflow-x-auto max-h-72 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-4 font-medium">Timestamp</th>
                  <th className="py-2 pr-4 font-medium">Actor</th>
                  <th className="py-2 pr-4 font-medium">Action</th>
                  <th className="py-2 pr-4 font-medium">Outcome</th>
                  <th className="py-2 font-medium">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {auditLogs.slice(0, 40).map((log) => (
                  <tr key={log.id}>
                    <td className="py-2 pr-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {new Date(log.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2 pr-4 text-slate-200">{log.actor}</td>
                    <td className="py-2 pr-4 font-mono text-slate-300">{log.action}</td>
                    <td
                      className={`py-2 pr-4 font-mono ${
                        log.outcome === 'denied' || log.outcome === 'error'
                          ? 'text-red-400'
                          : 'text-emerald-400'
                      }`}
                    >
                      {log.outcome}
                    </td>
                    <td className="py-2 text-slate-400">{log.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
