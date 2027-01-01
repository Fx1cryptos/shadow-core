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
import { githubHandlePattern, isPublicIp, mailbox, selectorPattern } from './validation.ts';

function windowLimit(max: number) {
  const counts = new Map<string, number>();
  let reset = 0;
  return (key: string) => {
    const now = Date.now();
    if (now >= reset) {
      counts.clear();
      reset = now + 60_000;
    }
    const count = counts.get(key) ?? 0;
    if (count >= max) return false;
    counts.set(key, count + 1);
    return true;
  };
}

function audit(req: AuthenticatedRequest, action: string, outcome: 'allowed' | 'denied' | 'error') {
  appendAuditLog({
    actor: req.operator!.username, role: req.operator!.role, actorType: 'human',
    initiatedByOperatorId: req.operator!.id, action: 'emailosint:' + action, outcome,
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
      (workstationAccount === undefined || accountOwner(workstationAccount, req.operator!.id));
  }
  function requireCurrentSession(req: AuthenticatedRequest) {
    const current = verifySessionToken(req.headers.authorization!.slice(7).trim());
    return current?.id === req.operator!.id && current.role === req.operator!.role;
  }

  router.use((_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  router.use(requireAuth([...analysisRoles]));
  router.use((req: AuthenticatedRequest, res, next) => {
    if (!requests(req.operator!.id)) return error(res.set('Retry-After', '60'), 429, 'Request limit reached.');
    next();
  });
  router.use(express.json({ limit: '40kb', inflate: false }));

  router.get('/targets', (req: AuthenticatedRequest, res) => {
    res.json({
      targets: mind.list(owner(req)), providers: providers.config, sensitiveAllowed: mayProcessSensitive(req),
      airGap: loadState().settings.airGapForced,
    });
  });
  router.post('/targets', (req: AuthenticatedRequest, res) => {
    const address = mailbox(req.body?.email);
    const label = targetLabel(req.body?.label ?? '');
    if (!address || label === undefined) return error(res, 400, 'Enter a supported email address and a label of at most 100 characters.');
    audit(req, 'target-create', 'allowed');
    const target = mind.add(owner(req), address.address, label);
    if (!target) return error(res, 409, 'This email is already saved or the target limit has been reached.');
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
    if (!address) return error(res, 400, 'Target address is no longer supported.');
    const input = req.body;
    if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Object.keys(input).some(key => !['selectors', 'handle', 'ip', 'breach', 'headers', 'authorized'].includes(key))) {
      return error(res, 400, 'Send a JSON investigation request.');
    }
    const { selectors = [], handle, ip, breach = false, headers: rawHeaders, authorized = false } = input;
    if (!Array.isArray(selectors) || selectors.length > 5 ||
      selectors.some(s => typeof s !== 'string' || !selectorPattern.test(s) || s.length + 12 + address.domain.length > 253) ||
      (handle !== undefined && (typeof handle !== 'string' || !githubHandlePattern.test(handle))) ||
      (ip !== undefined && (typeof ip !== 'string' || ip.length > 45 || !isPublicIp(ip))) ||
      (rawHeaders !== undefined && typeof rawHeaders !== 'string') ||
      typeof breach !== 'boolean' || typeof authorized !== 'boolean') {
      return error(res, 400, 'Invalid investigation input. Use up to five DKIM selectors, a GitHub handle and a public IP.');
    }
    const sensitive = breach || rawHeaders !== undefined;
    if (sensitive && (!authorized || !mayProcessSensitive(req))) {
      audit(req, 'sensitive-collection', 'denied');
      return error(res, 403, 'Breach and header checks require explicit authorization from the workstation owner.');
    }
    const headers = rawHeaders === undefined ? undefined : inspectHeaders(rawHeaders);
    if (rawHeaders !== undefined && !headers) return error(res, 400, 'Paste valid email headers without a message body (up to 24 KiB).');
    const online = !loadState().settings.airGapForced;
    if (!online && (breach || handle || ip || selectors.length || !headers)) {
      return error(res, 503, 'Network checks are disabled in air-gap mode. Authorized headers can still be analyzed locally.');
    }
    if (mind.history(owner(req), target.id).length >= 100) return error(res, 409, 'This target has reached its investigation limit.');
    if (!collectionsPerOperator(req.operator!.id) || !collectionsPerWorkstation('all')) {
      return error(res.set('Retry-After', '60'), 429, 'Investigation limit reached.');
    }
    audit(req, sensitive ? 'sensitive-collection' : 'collection', 'allowed');
    const evidence = await coordinateEmailInvestigation({
      email: address.address, domain: address.domain, selectors: [...new Set<string>(selectors)],
      handle, ip, breach, headers, online,
    }, providers, dns);
    if (!requireCurrentSession(req) || (sensitive && !mayProcessSensitive(req))) {
      audit(req, 'collection-result', 'denied');
      return error(res, 403, 'Investigation access is no longer authorized.');
    }
    if (!mind.get(owner(req), target.id)) return error(res, 404, 'Target not found.');
    const investigation = mind.save(owner(req), target.id, evidence);
    if (!investigation) return error(res, 409, 'This target has reached its investigation limit.');
    if ([evidence.mx, evidence.spf, evidence.dmarc, evidence.breaches, evidence.profile, evidence.reputation,
      ...evidence.dkim.map(({ record }) => record)].some(result => result.status === 'unavailable')) {
      audit(req, 'provider-unavailable', 'error');
    }
    res.status(201).json({ investigation });
  }));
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
    if (typeof prefix !== 'string' || !/^[A-Fa-f0-9]{5}$/.test(prefix) || Object.keys(req.body).length !== 1) {
      return error(res, 400, 'Submit only a five-character hexadecimal prefix.');
    }
    if (loadState().settings.airGapForced) return error(res, 503, 'Network checks are disabled in air-gap mode.');
    if (!passwordsPerOperator(req.operator!.id) || !passwordsPerWorkstation('all')) {
      return error(res.set('Retry-After', '60'), 429, 'Password check limit reached.');
    }
    audit(req, 'password-range', 'allowed');
    const range = await providers.passwordRange(prefix.toUpperCase());
    if (!requireCurrentSession(req)) return error(res, 403, 'Password check is no longer authorized.');
    if (range.status !== 'observed') {
      audit(req, 'password-provider-unavailable', 'error');
      return error(res, 503, 'Pwned Passwords is temporarily unavailable.');
    }
    res.json({ range: range.value });
  }));
  router.use((_req, res) => error(res, 404, 'EmailOSINT operation not found.'));
  return router;
}
