import { randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import type { Express, Response } from 'express';
import type { Observation, CaseEvent } from '../src/types/investigation.ts';
import type { TargetScope } from '../src/types/fx1.ts';
import { isPrivateOrReservedIp } from './policy.ts';
import { requireAuth, type AuthenticatedRequest } from './security.ts';
import { loadState, updateState, appendAuditLog } from './store.ts';

export function approvedAddress(scope: TargetScope, accountId?: string) {
  if (scope.accountId !== accountId || scope.approved !== true || !scope.authorizationRef?.trim()
    || !(Date.parse(scope.validUntil) > Date.now()) || !Array.isArray(scope.allowedModules)
    || !scope.allowedModules.includes('ip_intel')) return;
  const ip = scope.target.replace(/^\[(.*:.*)\]$/, '$1');
  if (!isIP(ip) || isPrivateOrReservedIp(ip)) return;
  return isIP(ip) === 4 ? ip : new URL('https://[' + ip + ']').hostname.slice(1, -1);
}

const fields = new Set(['caseRef','source','reference','observedAt','confidence','verdict','country','asn','isp']);
const ref = (v: unknown) => typeof v === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(v);

export function validObservation(value: unknown): value is Observation {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).some(key => !fields.has(key))) return false;
  const v = value as Observation;
  if (typeof v.observedAt !== "string" || v.observedAt.length !== 24) return false;
  const time = Date.parse(v.observedAt);
  return ref(v.caseRef) && ref(v.reference)
    && ['internal','GreyNoise','Shodan'].includes(v.source)
    && ['unknown','benign','suspicious'].includes(v.verdict)
    && Number.isInteger(v.confidence) && v.confidence >= 0 && v.confidence <= 100
    && Number.isFinite(time) && time <= Date.now() && new Date(time).toISOString() === v.observedAt
    && (v.country === undefined || typeof v.country === 'string' && /^[A-Z]{2}$/.test(v.country))
    && (v.asn === undefined || Number.isInteger(v.asn) && v.asn > 0 && v.asn <= 4294967295)
    && (v.isp === undefined || typeof v.isp === 'string' && /^[\w .&()-]{1,80}$/.test(v.isp));
}

export function registerInvestigations(app: Express, accountId?: string) {
  const budgets = new Map<string, number[]>();
  const path = '/api/investigations/:scopeId';
  function handle(req: AuthenticatedRequest, res: Response) {
    const user = req.operator!;
    const importing = req.method === 'POST';
    const exporting = req.path.endsWith('/report');
    const action = importing ? 'import' : exporting ? 'export' : 'read';
    const audit = (outcome: 'allowed' | 'denied', target?: string) => appendAuditLog({
      actor: user.username, role: user.role, initiatedByOperatorId: user.id, target,
      action: 'investigation:' + action, outcome, detail: 'Local investigation policy decision.',
    });
    const deny = (code: number) => {
      audit('denied');
      res.status(code).json({error: 'Investigation request rejected (' + code + ').'});
    };
    res.set('Cache-Control', 'no-store');
    if (user.id === 'env-admin' || !req.sessionId) return deny(403);
    const now = Date.now();
    const recent = (budgets.get(user.id) ?? []).filter(t => now - t < 60000);
    if (recent.length >= 30) return deny(429);
    budgets.set(user.id, [...recent, now]);
    const state = loadState();
    const scope = state.scopes.find(s => s.id === req.params.scopeId);
    const address = scope && approvedAddress(scope, accountId);
    if (!scope || !address) return deny(403);
    const cutoff = now - Math.max(1, state.settings.dataRetentionDays) * 86400000;
    const own = state.caseEvents.filter(e => e.operatorId === user.id && e.accountId === accountId
      && e.scopeId === scope.id && e.address === address && Date.parse(e.createdAt) >= cutoff);
    if (importing) {
      if (!validObservation(req.body)) return deny(400);
      const input: Observation = req.body;
      if (own.some(e => e.source === input.source && e.reference === input.reference)) return deny(409);
      if (state.caseEvents.length >= 2000) return deny(507);
      audit('allowed', scope.id);
      const id = randomUUID();
      updateState(draft => draft.caseEvents.unshift({
        ...input, id, scopeId: scope.id, operatorId: user.id, accountId, address,
        createdAt: new Date(now).toISOString(),
      }));
      res.status(201).json({id});
      return;
    }
    audit('allowed', scope.id);
    const events: CaseEvent[] = own.map(({operatorId, accountId, ...event}) => event);
    if (exporting) res.attachment('investigation.json');
    res.json({events});
  }
  app.get(path, requireAuth(['admin']), handle);
  app.get(path + '/report', requireAuth(['admin']), handle);
  app.post(path, requireAuth(['admin']), handle);
}
