import express, { type Response } from 'express';
import type { createApplicationWork } from '../applicationWork.ts';
import { accountOwner } from '../ownerPolicy.ts';
import { requireAuth, verifySessionToken, type AuthenticatedRequest } from '../security.ts';
import { appendAuditLog, loadState } from '../store.ts';
import { coordinateEmailInvestigation } from './brain.ts';
import { inspectDns } from './dns.ts';
import { inspectHeaders } from './headers.ts';
import type { InvestigationMind, InvestigationOwner } from './mind.ts';
import { emailInvestigationReport } from './mouth.ts';
import { createProviders } from './providers.ts';
import { githubHandlePattern, isPublicIp, mailbox, selectorPattern, targetKey } from './validation.ts';

import { windowLimit } from '../workstationLimit.ts';

function audit(req: AuthenticatedRequest, action: string, outcome: 'allowed' | 'denied' | 'error') {
  appendAuditLog({
    actor: req.operator ? 'operator' : 'anonymous', role: req.operator?.role ?? 'none', actorType: 'human',
    initiatedByOperatorId: req.operator?.id, action: 'emailosint:' + action, outcome,
    detail: 'EmailOSINT operation.',
  });
}

const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const analysisRoles = ['admin', 'analyst'] as const;
function error(res: Response, status: number, message: string) {
  res.status(status).json({ error: message });
}
function targetLabel(input: unknown): string | undefined {
  if (typeof input !== 'string' || input.length > 100 || /\p{C}/u.test(input)) return;
  return input.trim();
}

export function emailOsintRouter(options: {
  mind: InvestigationMind;
  track: ReturnType<typeof createApplicationWork>['track'];
  workstationAccount?: string;
  providers?: ReturnType<typeof createProviders>;
  dns?: typeof inspectDns;
}) {
  const { mind, track, workstationAccount, providers = createProviders(), dns } = options;
  const router = express.Router();
  const requests = windowLimit(100);
  const collectionsPerOperator = windowLimit(6);
  const collectionsPerWorkstation = windowLimit(24);
  const passwordsPerOperator = windowLimit(10);
  const passwordsPerWorkstation = windowLimit(40);

  const owner = (req: AuthenticatedRequest): InvestigationOwner => ({
    account: workstationAccount ?? 'local-workstation', operator: req.operator!.id,
  });
  function mayProcessSensitive(req: AuthenticatedRequest): boolean {
    return req.operator!.role === 'admin' &&
      accountOwner(workstationAccount, req.operator!.id);
  }
  function requireCurrentSession(req: AuthenticatedRequest) {
    const current = verifySessionToken(req.headers.authorization!.slice(7).trim());
    return current?.id === req.operator!.id && current.role === req.operator!.role;
  }

  router.use((req: AuthenticatedRequest, res, next) => {
    res.once('finish', () => {
      if ([401, 404, 429].includes(res.statusCode)) {
        try { audit(req, 'access-' + res.statusCode, 'denied'); } catch { /* Response already sent. */ }
      }
    });
    res.set('Cache-Control', 'no-store');
    next();
  });
  router.use(requireAuth());
  router.use((req: AuthenticatedRequest, res, next) => {
    if (!analysisRoles.some(role => role === req.operator!.role)) {
      audit(req, 'role', 'denied');
      return error(res, 403, 'Insufficient role permissions');
    }
    if (!requests(req.operator!.id)) return error(res.set('Retry-After', '60'), 429, 'Request limit reached.');
    next();
  });
  router.use(express.json({ limit: '40kb', inflate: false }));

  // Sessions can be revoked while a request body is being received.
  router.use((req: AuthenticatedRequest, res, next) => {
    if (req.body !== undefined && !requireCurrentSession(req)) {
      audit(req, 'session', 'denied');
      return error(res, 403, 'Investigation access is no longer authorized.');
    }
    next();
  });

  router.get('/targets', (req: AuthenticatedRequest, res) => {
    res.json({
      targets: mind.list(owner(req)), providers: providers.config, sensitiveAllowed: mayProcessSensitive(req),
      airGap: loadState().settings.airGapForced,
    });
  });
  router.post('/targets', (req: AuthenticatedRequest, res) => {
    const address = targetKey(req.body?.kind ?? 'email', req.body?.email);
    const label = targetLabel(req.body?.label ?? '');
    if (!address || label === undefined) return error(res, 400, 'Enter a supported identifier and a label of at most 100 characters.');
    audit(req, 'target-create', 'allowed');
    const target = mind.add(owner(req), address, label);
    if (!target) return error(res, 409, 'This identifier is already saved or the target limit has been reached.');
    res.status(201).json({ target });
  });
  router.patch('/targets/:id', (req: AuthenticatedRequest, res) => {
    const label = targetLabel(req.body?.label);
    if (label === undefined) return error(res, 400, 'Enter a label of at most 100 characters.');
    if (!uuid.test(req.params.id) || !mind.get(owner(req), req.params.id)) return error(res, 404, 'Target not found.');
    audit(req, 'target-rename', 'allowed');
    mind.rename(owner(req), req.params.id, label);
    res.status(204).end();
  });
  router.delete('/targets/:id', (req: AuthenticatedRequest, res) => {
    if (!uuid.test(req.params.id) || !mind.get(owner(req), req.params.id)) return error(res, 404, 'Target not found.');
    if (!mayProcessSensitive(req) && mind.history(owner(req), req.params.id).some(entry => {
      const evidence = mind.report(owner(req), entry.id)?.evidence;
      return !evidence || evidence.headers || evidence.breaches.status !== 'not_requested';
    })) {
      audit(req, 'target-delete', 'denied');
      return error(res, 403, 'Owner authorization required.');
    }
    audit(req, 'target-delete', 'allowed');
    mind.remove(owner(req), req.params.id);
    res.status(204).end();
  });
  router.get('/targets/:id/history', (req: AuthenticatedRequest, res) => {
    if (!uuid.test(req.params.id) || !mind.get(owner(req), req.params.id)) return error(res, 404, 'Target not found.');
    res.json({ history: mind.history(owner(req), req.params.id) });
  });
  router.post('/targets/:id/investigations', track(async (req: AuthenticatedRequest, res) => {
    const target = uuid.test(req.params.id) && mind.get(owner(req), req.params.id);
    if (!target) return error(res, 404, 'Target not found.');
    const address = mailbox(target.email);
    const domain = address?.domain ?? (target.email.startsWith('domain:') ? target.email.slice(7) : '');
    const input = req.body;
    if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Object.keys(input).some(key => !['selectors', 'handle', 'ip', 'breach', 'breachMode', 'headers', 'authorized'].includes(key))) {
      return error(res, 400, 'Send a JSON investigation request.');
    }
    const { selectors = [], handle, ip, breach = false, breachMode = 'range', headers: rawHeaders, authorized = false } = input;
    if (!Array.isArray(selectors) || selectors.length > 5 ||
      selectors.some(s => typeof s !== 'string' || !selectorPattern.test(s) || s.length + 12 + domain.length > 253) ||
      (handle !== undefined && (typeof handle !== 'string' || !githubHandlePattern.test(handle))) ||
      (ip !== undefined && (typeof ip !== 'string' || ip.length > 45 || !isPublicIp(ip))) ||
      (rawHeaders !== undefined && typeof rawHeaders !== 'string') ||
      (breachMode !== 'range' && breachMode !== 'direct') || (breachMode === 'direct' && !breach) ||
      typeof breach !== 'boolean' || typeof authorized !== 'boolean') {
      return error(res, 400, 'Invalid investigation input. Use up to five DKIM selectors, a GitHub handle and a public IP.');
    }
    if ((!address && (breach || rawHeaders !== undefined)) || (!domain && selectors.length)) {
      return error(res, 400, 'These checks require a compatible target.');
    }
    const sensitive = breach || rawHeaders !== undefined;
    if (sensitive && (!authorized || !mayProcessSensitive(req))) {
      audit(req, 'sensitive-collection', 'denied');
      return error(res, 403, 'Breach and header checks require explicit authorization from the workstation owner.');
    }
    const headers = rawHeaders === undefined ? undefined : inspectHeaders(rawHeaders);
    if (rawHeaders !== undefined && !headers) return error(res, 400, 'Paste valid email headers without a message body (up to 24 KiB).');
    const online = !loadState().settings.airGapForced;
    if (online && !authorized) {
      audit(req, 'external-collection', 'denied');
      return error(res, 403, 'Confirm permission for the selected network checks.');
    }
    if (!online && (breach || handle || ip || selectors.length || !headers)) {
      return error(res, 503, 'Network checks are disabled in air-gap mode. Authorized headers can still be analyzed locally.');
    }
    if (!domain && !handle && !ip) {
      return error(res, 400, 'For local references, supply a GitHub handle or public IP to check.');
    }
    if (mind.history(owner(req), target.id).length >= 100) return error(res, 409, 'This target has reached its investigation limit.');
    if (!collectionsPerOperator(req.operator!.id) || !collectionsPerWorkstation('all')) {
      return error(res.set('Retry-After', '60'), 429, 'Investigation limit reached.');
    }
    audit(req, sensitive ? 'sensitive-collection' : 'collection', 'allowed');
    const evidence = await coordinateEmailInvestigation({
      email: address?.address ?? '', domain, selectors: [...new Set<string>(selectors)],
      handle, ip, breach, breachMode, headers, online,
    }, providers, dns);
    if (!requireCurrentSession(req) || (sensitive && !mayProcessSensitive(req))) {
      audit(req, 'collection-result', 'denied');
      return error(res, 403, 'Investigation access is no longer authorized.');
    }
    if (!mind.get(owner(req), target.id)) return error(res, 404, 'Target not found.');
    const investigation = mind.save(owner(req), target.id, evidence);
    if (!investigation) return error(res, 409, 'This target has reached its investigation limit.');
    if ([evidence.mx, evidence.spf, evidence.dmarc, evidence.breaches, evidence.profile, evidence.reputation,
      ...evidence.dkim.map(({ record }) => record)].some(result => ['invalid','unauthorized','failed','rate_limited','unavailable'].includes(result.status))) {
      audit(req, 'provider-unavailable', 'error');
    }
    res.status(201).json({ investigation });
  }));
  router.post('/investigations/:id/status', (req: AuthenticatedRequest, res) => {
    const action = req.body?.action;
    if (action !== 'archive' && action !== 'restore' && action !== 'erase') return error(res, 400, 'Unknown action.');
    const run = uuid.test(req.params.id) && mind.report(owner(req), req.params.id);
    if (!run) return error(res, 404, 'Investigation not found.');
    if ((run.evidence.headers || run.evidence.breaches.status !== 'not_requested') && !mayProcessSensitive(req)) {
      audit(req, 'sensitive-change', 'denied');
      return error(res, 403, 'Owner authorization required.');
    }
    audit(req, action, 'allowed');
    mind.change(owner(req), run.id, action);
    res.status(204).end();
  });
  router.get('/investigations/:id/report', (req: AuthenticatedRequest, res) => {
    const investigation = uuid.test(req.params.id) && mind.report(owner(req), req.params.id);
    const target = investigation && mind.get(owner(req), investigation.targetId);
    if (!target) return error(res, 404, 'Investigation not found.');
    if ((investigation.evidence.headers || investigation.evidence.breaches.status !== 'not_requested') && !mayProcessSensitive(req)) {
      audit(req, 'sensitive-report', 'denied');
      return error(res, 403, 'Viewing this report requires workstation owner authorization.');
    }
    if (req.query.download === '1') {
      audit(req, 'report-export', 'allowed');
      res.attachment('email-investigation-' + investigation.id + '.json');
    }
    res.json(emailInvestigationReport(target, investigation));
  });
  router.post('/password-range', track(async (req: AuthenticatedRequest, res) => {
    const { prefix } = req.body ?? {};
    if (typeof prefix !== 'string' || !/^[A-Fa-f0-9]{5}$/.test(prefix) || Object.keys(req.body).length !== 2 || req.body.authorized !== true) {
      audit(req, 'password-range', 'denied');
      return error(res, 400, 'Confirm the five-character prefix lookup.');
    }
    if (loadState().settings.airGapForced) return error(res, 503, 'Network checks are disabled in air-gap mode.');
    if (!passwordsPerOperator(req.operator!.id) || !passwordsPerWorkstation('all')) {
      return error(res.set('Retry-After', '60'), 429, 'Password check limit reached.');
    }
    audit(req, 'password-range', 'allowed');
    const range = await providers.passwordRange(prefix.toUpperCase());
    if (!requireCurrentSession(req)) {
      audit(req, 'password-result', 'denied');
      return error(res, 403, 'Password check is no longer authorized.');
    }
    if (range.status !== 'observed') {
      audit(req, 'password-provider-unavailable', 'error');
      return error(res, 503, 'Pwned Passwords is temporarily unavailable.');
    }
    res.json({ range: range.value });
  }));
  router.use((_req, res) => error(res, 404, 'EmailOSINT operation not found.'));
  return router;
}
