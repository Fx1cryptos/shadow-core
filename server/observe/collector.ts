// Lightweight in-process telemetry: bounded ring buffers, no disk, no network,
// no change to production storage. Everything is lost on restart by design.
import os from 'node:os';
import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { redact, safePath } from './redact.ts';
import { readAuditLogs } from '../store.ts';

export type Severity = 'debug' | 'info' | 'warn' | 'error' | 'security';
export type LogCategory = 'application' | 'http' | 'security';
export interface LogEntry {
  id: string; ts: string; severity: Severity; category: LogCategory; source: string; message: string;
  /** Only administrators may read sensitive entries. */
  sensitive: boolean;
}

const MAX_LOGS = 1000;
const MAX_LAT = 2000;
const logs: LogEntry[] = [];
const latencies: number[] = [];
const startedAt = Date.now();
const counts = { total: 0, s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0 };

export function record(severity: Severity, category: LogCategory, source: string, message: unknown, sensitive = false) {
  try {
    logs.push({ id: crypto.randomUUID(), ts: new Date().toISOString(), severity, category, source, message: redact(message), sensitive: sensitive || category === 'security' });
    if (logs.length > MAX_LOGS) logs.splice(0, logs.length - MAX_LOGS);
  } catch { /* observability must never throw into the app */ }
}

let installed = false;
export function installCollector() {
  if (installed) return; installed = true;
  for (const [fn, sev] of [['warn', 'warn'], ['error', 'error']] as const) {
    const orig = console[fn].bind(console);
    console[fn] = (...args: unknown[]) => { record(sev, 'application', 'console', args.map((a) => redact(a, 300)).join(' ')); orig(...args); };
  }
  sampleCpu(); setInterval(sampleCpu, 5000).unref();
}

export function requestMetrics() {
  return (req: Request, res: Response, next: NextFunction) => {
    const t0 = process.hrtime.bigint();
    res.on('finish', () => {
      try {
        const path = req.originalUrl.split('?')[0];
        if (path.startsWith('/api/observe')) return; // do not observe the observer
        const ms = Number(process.hrtime.bigint() - t0) / 1e6;
        counts.total++;
        const k = (['s2xx', 's3xx', 's4xx', 's5xx'] as const)[Math.floor(res.statusCode / 100) - 2];
        if (k) counts[k]++;
        latencies.push(ms); if (latencies.length > MAX_LAT) latencies.shift();
        if (res.statusCode >= 500) record('error', 'http', 'http', `${req.method} ${safePath(req.originalUrl)} -> ${res.statusCode} (${ms.toFixed(0)}ms)`);
        else if (res.statusCode === 401 || res.statusCode === 403 || res.statusCode === 429) record('security', 'security', 'http', `${req.method} ${safePath(req.originalUrl)} -> ${res.statusCode}`);
        else if (res.statusCode >= 400) record('warn', 'http', 'http', `${req.method} ${safePath(req.originalUrl)} -> ${res.statusCode}`);
      } catch { /* ignore */ }
    });
    next();
  };
}

let cpuPct: number | null = null; let lastCpu = process.cpuUsage(); let lastT = process.hrtime.bigint();
function sampleCpu() {
  const now = process.hrtime.bigint(); const u = process.cpuUsage(lastCpu);
  const elapsedUs = Number(now - lastT) / 1000;
  if (elapsedUs > 0) cpuPct = Math.min(100 * os.cpus().length, ((u.user + u.system) / elapsedUs) * 100);
  lastCpu = process.cpuUsage(); lastT = now;
}

export interface Metric { available: boolean; value: number | null; unit: string; note?: string }
const ok = (value: number, unit: string, note?: string): Metric => ({ available: true, value, unit, note });
const na = (unit: string, note: string): Metric => ({ available: false, value: null, unit, note });

export function snapshotMetrics() {
  const mem = process.memoryUsage();
  const sorted = [...latencies].sort((a, b) => a - b);
  const q = (p: number) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))];
  const noReq = 'No requests observed since process start.';
  return {
    scope: 'This application process only (not host or container totals).',
    collectedAt: new Date().toISOString(),
    cpu: cpuPct === null ? na('% of one core', 'Not sampled yet.') : ok(Number(cpuPct.toFixed(1)), '% of one core', 'Process CPU, 5s sample window.'),
    memoryRss: ok(mem.rss, 'bytes'),
    heapUsed: ok(mem.heapUsed, 'bytes'),
    uptime: ok(Math.floor((Date.now() - startedAt) / 1000), 'seconds', 'Process uptime.'),
    requests: ok(counts.total, 'requests', 'Counted since process start; resets on restart.'),
    requestsByClass: counts,
    latencyP50: sorted.length ? ok(Number(q(0.5).toFixed(1)), 'ms', `Last ${sorted.length} requests.`) : na('ms', noReq),
    latencyP95: sorted.length ? ok(Number(q(0.95).toFixed(1)), 'ms', `Last ${sorted.length} requests.`) : na('ms', noReq),
  };
}

export function queryLogs(opts: { admin: boolean; q?: string; severities?: string[]; limit?: number }) {
  const q = opts.q?.toLowerCase().trim();
  const out = logs.filter((l) => (opts.admin || !l.sensitive)
    && (!opts.severities?.length || opts.severities.includes(l.severity))
    && (!q || l.message.toLowerCase().includes(q) || l.source.toLowerCase().includes(q)));
  return out.slice(-(Math.min(opts.limit ?? 200, 500))).reverse();
}

export function summarize(admin: boolean) {
  const visible = logs.filter((l) => admin || !l.sensitive);
  const c = (s: Severity) => visible.filter((l) => l.severity === s).length;
  return { errors: c('error'), warnings: c('warn'), securityEvents: admin ? c('security') : null, bufferSize: visible.length, bufferCapacity: MAX_LOGS };
}

/** Security events from the existing audit trail (read-only; fields whitelisted, actor omitted). */
export function auditSecurityEvents(limit = 50) {
  try {
    return readAuditLogs(limit).map((a) => ({ ts: a.timestamp, action: redact(a.action, 80), outcome: a.outcome, role: a.role }));
  } catch { return null; }
}
