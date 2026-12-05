import { Router } from 'express';
import { requireAuth, type AuthenticatedRequest } from '../security.ts';
import { loadState } from '../store.ts';
import { auditSecurityEvents, queryLogs, snapshotMetrics, summarize } from './collector.ts';
import { providers } from './providers.ts';

const SEVS = ['debug', 'info', 'warn', 'error', 'security'];

/** Read-only. All routes need a session; logs need admin or analyst; sensitive entries need admin. */
export function observeRouter() {
  const r = Router();
  r.use((_req, res, next) => { res.set('Cache-Control', 'private, no-store'); next(); });

  r.get('/overview', requireAuth(), (req: AuthenticatedRequest, res) => {
    const admin = req.operator?.role === 'admin';
    let ready: 'ready' | 'unavailable' = 'ready';
    try { loadState(); } catch { ready = 'unavailable'; }
    const detailed = req.operator?.role !== 'viewer';
    const dep = providers.find((p) => p.deployments)?.deployments?.();
    // Viewers get status only; ids, branch and commit are for analysts and administrators.
    const deployment = dep && !detailed && dep.current ? { ...dep, current: { id: '', status: dep.current.status, createdAt: null, commit: null, branch: null } } : dep;
    res.json({
      health: { live: { status: 'ok', checkedAt: new Date().toISOString() }, ready: { status: ready, checkedAt: new Date().toISOString() } },
      metrics: snapshotMetrics(),
      events: summarize(admin),
      deployment: deployment ?? null,
      providers: providers.map((p) => p.status()),
      access: { role: req.operator?.role, logs: req.operator?.role !== 'viewer', sensitiveLogs: admin },
    });
  });

  r.get('/logs', requireAuth(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
    const admin = req.operator?.role === 'admin';
    const severities = String(req.query.severity ?? '').split(',').filter((s) => SEVS.includes(s));
    const q = typeof req.query.q === 'string' ? req.query.q.slice(0, 100) : undefined;
    res.json({ logs: queryLogs({ admin, q, severities, limit: Number(req.query.limit) || 200 }), restricted: !admin });
  });

  r.get('/security-events', requireAuth(['admin']), (_req, res) => {
    res.json({ events: auditSecurityEvents(50) });
  });
  return r;
}
