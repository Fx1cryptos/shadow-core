import { parseSummary } from '../../src/lib/securitySummary';
import express from 'express';
import { verifySessionToken, type AuthenticatedRequest } from '../security.ts';
import { createHistory, sources } from './service.ts';

// Mounted behind the workstation scanner authentication, role and rolling limits.
export function securityReports(audit: (req: AuthenticatedRequest, operation: string,
  outcome: 'allowed' | 'denied' | 'error') => void) {
  const router = express.Router();
  const history = createHistory();

  router.get('/', (req: AuthenticatedRequest, res) => {
    audit(req, 'report-list', 'allowed');
    res.json({ sources, reports: history.list(req.operator!.id) });
  });

  router.delete('/', (req: AuthenticatedRequest, res) => {
    history.clear(req.operator!.id);
    audit(req, 'report-clear', 'allowed');
    res.json({ reports: [] });
  });

  router.post('/', express.json({ limit: 1024, inflate: false }), (req: AuthenticatedRequest, res) => {
    const operator = req.operator!;
    const current = verifySessionToken(req.headers.authorization!.slice(7).trim());
    if (current?.id !== operator.id || current.role !== operator.role) {
      audit(req, 'report-import', 'denied');
      return res.status(403).json({ error: 'Session no longer authorized.' });
    }
    const report = parseSummary(req.body);
    if (!report || req.get('X-FX1-Report-Consent') !== 'yes') {
      audit(req, 'report-import', 'denied');
      return res.status(400).json({ error: 'A valid severity summary and explicit consent are required.' });
    }
    audit(req, 'report-import', 'allowed');
    history.add(operator.id, report);
    res.status(201).json({ reports: history.list(operator.id) });
  });
  return router;
}
