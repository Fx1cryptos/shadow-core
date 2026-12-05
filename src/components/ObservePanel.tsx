import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { RefreshCw, Save, Trash2 } from 'lucide-react';
import { apiFetch } from '../lib/api';
import type { UserRole } from '../types/fx1';
import { loadViews, saveViews, validateView, type View } from '../lib/observeViews';

interface Metric { available: boolean; value: number | null; unit: string; note?: string }
interface Overview {
  health: { live: { status: string; checkedAt: string }; ready: { status: string; checkedAt: string } };
  metrics: {
    scope: string; collectedAt: string; cpu: Metric; memoryRss: Metric; heapUsed: Metric; uptime: Metric;
    requests: Metric; requestsByClass: Record<string, number>; latencyP50: Metric; latencyP95: Metric;
  };
  events: { errors: number; warnings: number; securityEvents: number | null; bufferSize: number; bufferCapacity: number; dropped: number | null };
  deployment: { current: { id: string; status: string; createdAt: string | null; commit: string | null; branch: string | null } | null; history: unknown[] | null; note: string } | null;
  providers: Array<{ id: string; label: string; kind: string; state: string; detail: string; capabilities: string[] }>;
  access: { role: string; logs: boolean; sensitiveLogs: boolean };
}
interface LogRow { id: string; count?: number; ts: string; severity: string; category: string; source: string; message: string; sensitive: boolean }
interface SecEvent { ts: string; action: string; outcome: string; role: string }

const SEVERITIES = ['debug', 'info', 'warn', 'error', 'security'];
const SEV_STYLE: Record<string, string> = {
  debug: 'text-slate-400', info: 'text-sky-300', warn: 'text-amber-300', error: 'text-red-400', security: 'text-fuchsia-300',
};

function fmt(m: Metric): string {
  if (!m.available || m.value === null) return 'Unavailable';
  if (m.unit === 'bytes') return `${(m.value / 1048576).toFixed(1)} MB`;
  if (m.unit === 'seconds') {
    const v = m.value; const h = Math.floor(v / 3600), mi = Math.floor((v % 3600) / 60);
    return h ? `${h}h ${mi}m` : mi ? `${mi}m ${v % 60}s` : `${v}s`;
  }
  if (m.unit === 'ms') return `${m.value} ms`;
  if (m.unit.startsWith('%')) return `${m.value}%`;
  return m.value.toLocaleString();
}

const Card: React.FC<{ title: string; children: React.ReactNode; className?: string }> = ({ title, children, className = '' }) => (
  <section className={`rounded-lg border border-slate-800 bg-slate-900/50 p-4 ${className}`}>
    <h3 className="mb-3 text-xs font-semibold uppercase tracking-wide text-slate-400">{title}</h3>
    {children}
  </section>
);

const Stat: React.FC<{ label: string; metric: Metric }> = ({ label, metric }) => (
  <div className="rounded-md border border-slate-800 bg-[#0b0f14] p-3">
    <div className="text-xs text-slate-400">{label}</div>
    <div className={`mt-1 text-lg font-semibold tabular-nums ${metric.available ? 'text-slate-100' : 'text-slate-500'}`}>{fmt(metric)}</div>
    {metric.note && <div className="mt-1 text-[11px] leading-snug text-slate-500">{metric.note}</div>}
  </div>
);

const Status: React.FC<{ label: string; status: string | null; path: string; good: string }> = ({ label, status, path, good }) => {
  const color = status === null ? 'bg-slate-500' : status === good ? 'bg-emerald-500' : 'bg-red-500';
  return (
    <div className="flex items-center gap-3 rounded-md border border-slate-800 bg-[#0b0f14] p-3">
      <span className={`h-2.5 w-2.5 rounded-full ${color}`} aria-hidden="true" />
      <div>
        <div className="text-sm font-medium">{label} <span className="font-mono text-xs text-slate-500">{path}</span></div>
        <div className="text-xs text-slate-400">{status === null ? 'Unknown' : status}</div>
      </div>
    </div>
  );
};

export const ObservePanel: React.FC<{ role: UserRole }> = ({ role }) => {
  const [ov, setOv] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [logs, setLogs] = useState<LogRow[] | null>(null);
  const [logsRestricted, setLogsRestricted] = useState(false);
  const [sec, setSec] = useState<SecEvent[] | null>(null);
  const [q, setQ] = useState('');
  const [sev, setSev] = useState<string[]>([]);
  const [views, setViews] = useState<View[]>(() => loadViews(localStorage));
  const [viewError, setViewError] = useState<string | null>(null);
  const [viewName, setViewName] = useState('');
  const canLogs = role !== 'viewer';
  const isAdmin = role === 'admin';

  const loadOverview = useCallback(async () => {
    try { setOv(await apiFetch<Overview>('/api/observe/overview')); setError(null); }
    catch (e) { setError(e instanceof Error ? e.message : 'Unable to load telemetry.'); }
  }, []);

  const loadLogs = useCallback(async () => {
    if (!canLogs) return;
    const p = new URLSearchParams();
    if (q.trim()) p.set('q', q.trim());
    if (sev.length) p.set('severity', sev.join(','));
    try {
      const r = await apiFetch<{ logs: LogRow[]; restricted: boolean }>(`/api/observe/logs?${p}`);
      setLogs(r.logs); setLogsRestricted(r.restricted);
    } catch { setLogs(null); }
  }, [q, sev, canLogs]);

  useEffect(() => {
    loadOverview();
    const t = setInterval(() => { if (document.visibilityState === 'visible') loadOverview(); }, 15000);
    return () => clearInterval(t);
  }, [loadOverview]);
  useEffect(() => { const t = setTimeout(loadLogs, 250); return () => clearTimeout(t); }, [loadLogs]);
  useEffect(() => {
    if (!isAdmin) return;
    apiFetch<{ events: SecEvent[] | null }>('/api/observe/security-events').then((r) => setSec(r.events)).catch(() => setSec(null));
  }, [isAdmin]);

  const persist = (v: View[]) => { setViews(v); saveViews(localStorage, v); };
  const saveView = () => {
    const r = validateView({ name: viewName, q, severities: sev });
    if (!r.ok) { setViewError(r.error); return; }
    setViewError(null);
    persist([...views.filter((v) => v.name !== r.view.name), r.view]); setViewName('');
  };
  const toggleSev = (s: string) => setSev((c) => (c.includes(s) ? c.filter((x) => x !== s) : [...c, s]));
  const refresh = () => { loadOverview(); loadLogs(); };
  const m = ov?.metrics;
  const eventCount = useMemo(() => (n: number | null) => (n === null ? 'Restricted' : String(n)), []);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold">Observe This Environment</h2>
          <p className="text-xs text-slate-400">Read-only telemetry. Metrics shown as “Unavailable” are not being measured; they are never estimated.</p>
        </div>
        <button type="button" onClick={refresh} className="inline-flex min-h-[40px] items-center gap-2 rounded-md border border-slate-700 px-3 text-xs hover:bg-slate-800">
          <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
        </button>
      </div>

      {error && <div role="alert" className="rounded-md border border-red-900 bg-red-950/40 p-3 text-sm text-red-300">{error}</div>}

      <Card title="Application health">
        <div className="grid gap-3 sm:grid-cols-2">
          <Status label="Liveness" path="/livez" status={ov?.health.live.status ?? null} good="ok" />
          <Status label="Readiness" path="/readyz" status={ov?.health.ready.status ?? null} good="ready" />
        </div>
      </Card>

      <Card title="Runtime metrics">
        {m ? (
          <>
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              <Stat label="CPU" metric={m.cpu} />
              <Stat label="Memory (RSS)" metric={m.memoryRss} />
              <Stat label="Uptime" metric={m.uptime} />
              <Stat label="Requests" metric={m.requests} />
              <Stat label="Latency p50" metric={m.latencyP50} />
              <Stat label="Latency p95" metric={m.latencyP95} />
              <Stat label="Heap used" metric={m.heapUsed} />
              <div className="rounded-md border border-slate-800 bg-[#0b0f14] p-3 text-xs text-slate-400">
                <div>Status classes</div>
                <div className="mt-1 tabular-nums text-slate-200">2xx {m.requestsByClass.s2xx} · 3xx {m.requestsByClass.s3xx} · 4xx {m.requestsByClass.s4xx} · 5xx {m.requestsByClass.s5xx}</div>
              </div>
            </div>
            <p className="mt-2 text-[11px] text-slate-500">{m.scope} Counters reset on restart.</p>
          </>
        ) : <p className="text-sm text-slate-500">Loading…</p>}
      </Card>

      <Card title="Errors, warnings and security events">
        {ov ? (
          <div className="grid grid-cols-3 gap-3 text-center">
            {[['Errors', String(ov.events.errors), 'text-red-400'], ['Warnings', String(ov.events.warnings), 'text-amber-300'], ['Security events', eventCount(ov.events.securityEvents), 'text-fuchsia-300']].map(([l, v, c]) => (
              <div key={l} className="rounded-md border border-slate-800 bg-[#0b0f14] p-3">
                <div className="text-xs text-slate-400">{l}</div>
                <div className={`mt-1 text-xl font-semibold tabular-nums ${v === 'Restricted' ? 'text-slate-500 text-sm leading-7' : c}`}>{v}</div>
              </div>
            ))}
          </div>
        ) : <p className="text-sm text-slate-500">Loading…</p>}
        {ov && <p className="mt-2 text-[11px] text-slate-500">Counted over the in-memory buffer ({ov.events.bufferSize}/{ov.events.bufferCapacity} entries{ov.events.dropped ? `; ${ov.events.dropped} older entries dropped` : ''}). Security events are visible to administrators only.</p>}
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Deployment">
          {ov?.deployment?.current ? (
            <dl className="grid grid-cols-2 gap-2 text-sm">
              <dt className="text-slate-400">Status</dt><dd>{ov.deployment.current.status}</dd>
              <dt className="text-slate-400">Deployment</dt><dd className="font-mono">{ov.deployment.current.id}</dd>
              <dt className="text-slate-400">Branch</dt><dd>{ov.deployment.current.branch ?? 'Unavailable'}</dd>
              <dt className="text-slate-400">Commit</dt><dd className="font-mono">{ov.deployment.current.commit ?? 'Unavailable'}</dd>
            </dl>
          ) : <p className="text-sm text-slate-500">Deployment status unavailable: this process is not running on Railway.</p>}
          <div className="mt-3 border-t border-slate-800 pt-3">
            <div className="text-xs text-slate-400">Recent deployments</div>
            <p className="mt-1 text-sm text-slate-500">Unavailable. {ov?.deployment?.note ?? ''}</p>
          </div>
        </Card>

        <Card title="Telemetry integrations">
          <ul className="space-y-2">
            {ov?.providers.map((p) => (
              <li key={p.id} className="rounded-md border border-slate-800 bg-[#0b0f14] p-3">
                <div className="flex items-center justify-between text-sm font-medium">
                  {p.label}
                  <span className={`rounded px-2 py-0.5 text-[10px] uppercase ${p.state === 'active' ? 'bg-emerald-900/60 text-emerald-300' : 'bg-slate-800 text-slate-400'}`}>
                    {p.state === 'active' ? 'Active' : 'Not configured'}
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-400">{p.detail}</p>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <Card title="Log viewer">
        {!canLogs ? (
          <p className="text-sm text-slate-500">Logs require the analyst or administrator role.</p>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <input
                value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search logs" aria-label="Search logs" maxLength={100}
                className="min-h-[40px] flex-1 min-w-[180px] rounded-md border border-slate-700 bg-[#0b0f14] px-3 text-sm outline-none focus:border-emerald-600"
              />
              {SEVERITIES.filter((s) => s !== 'security' || isAdmin).map((s) => (
                <button key={s} type="button" aria-pressed={sev.includes(s)} onClick={() => toggleSev(s)}
                  className={`min-h-[40px] rounded-md border px-3 text-xs capitalize ${sev.includes(s) ? 'border-emerald-600 bg-emerald-900/40 text-emerald-200' : 'border-slate-700 text-slate-400 hover:bg-slate-800'}`}>
                  {s}
                </button>
              ))}
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
              <span className="text-slate-400">Saved dashboards:</span>
              {views.length === 0 && <span className="text-slate-500">none</span>}
              {views.map((v) => (
                <span key={v.name} className="inline-flex items-center overflow-hidden rounded-md border border-slate-700">
                  <button type="button" className="px-2 py-1 hover:bg-slate-800" onClick={() => { setQ(v.q); setSev(v.severities); }}>{v.name}</button>
                  <button type="button" aria-label={`Delete ${v.name}`} className="px-1.5 py-1 text-slate-500 hover:text-red-400" onClick={() => persist(views.filter((x) => x.name !== v.name))}><Trash2 className="h-3 w-3" /></button>
                </span>
              ))}
              <input value={viewName} onChange={(e) => setViewName(e.target.value)} placeholder="Name current view" aria-label="Dashboard name" maxLength={40}
                className="ml-auto min-h-[32px] w-40 rounded-md border border-slate-700 bg-[#0b0f14] px-2 text-xs outline-none" />
              <button type="button" onClick={saveView} className="inline-flex min-h-[32px] items-center gap-1 rounded-md border border-slate-700 px-2 hover:bg-slate-800"><Save className="h-3 w-3" aria-hidden="true" />Save</button>
            </div>
            {viewError && <p role="alert" className="mt-1 text-xs text-amber-300">{viewError}</p>}
            <p className="mt-1 text-[11px] text-slate-500">Dashboards save only the search text and severity filters in this browser. Log entries are never saved.</p>
            <div className="mt-3 max-h-96 overflow-auto rounded-md border border-slate-800 bg-[#0b0f14] font-mono text-xs">
              {logs === null ? <p className="p-3 text-slate-500">Logs unavailable.</p>
                : logs.length === 0 ? <p className="p-3 text-slate-500">No matching entries. The buffer holds only events since the last restart.</p>
                : logs.map((l) => (
                  <div key={l.id} className="flex gap-3 border-b border-slate-900 px-3 py-1.5">
                    <time className="shrink-0 text-slate-500" dateTime={l.ts}>{new Date(l.ts).toLocaleTimeString()}</time>
                    <span className={`w-14 shrink-0 uppercase ${SEV_STYLE[l.severity] ?? ''}`}>{l.severity}</span>
                    <span className="shrink-0 text-slate-500">{l.source}</span>
                    <span className="break-all text-slate-200">{l.message}{l.count && l.count > 1 ? <span className="ml-2 text-slate-500">×{l.count}</span> : null}</span>
                  </div>
                ))}
            </div>
            <p className="mt-2 text-[11px] text-slate-500">
              Messages are redacted before storage (tokens, passwords, keys, emails, cookies).
              {logsRestricted && ' Sensitive and security entries are hidden from your role.'}
            </p>
          </>
        )}
      </Card>

      {isAdmin && (
        <Card title="Recent audit trail (administrators)">
          {sec === null ? <p className="text-sm text-slate-500">Unavailable.</p> : sec.length === 0 ? <p className="text-sm text-slate-500">No audit entries.</p> : (
            <div className="max-h-64 overflow-auto font-mono text-xs">
              {sec.map((e, i) => (
                <div key={i} className="flex gap-3 border-b border-slate-900 py-1">
                  <time className="shrink-0 text-slate-500">{new Date(e.ts).toLocaleString()}</time>
                  <span className="text-slate-200">{e.action}</span>
                  <span className={e.outcome === 'denied' || e.outcome === 'error' ? 'text-red-400' : 'text-slate-400'}>{e.outcome}</span>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}
    </div>
  );
};
