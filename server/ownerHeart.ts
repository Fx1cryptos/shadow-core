import crypto from 'node:crypto';
import type { NextFunction, Response } from 'express';
import { appendAuditLog, loadState, updateState, updateStateWithAudit, type ServicePermission } from './store.ts';
import { accountOwner, device, revoked, session, validRevocation, validScopes, VERSION } from './ownerPolicy.ts';
import { requireServiceAuth, type AuthenticatedServiceRequest, type ServiceAuthTimingObserver } from './serviceAuth.ts';
import { LearningRequestError } from './learning.ts';

export function activeKey(keyId: string, accountId: unknown, permission: ServicePermission) {
  const service = loadState().serviceIntegrations[0];
  const key = service?.keys.find(k => k.id === keyId);
  if (service?.status !== 'active' || !service.heart || !key || key.revokedAt ||
    Date.parse(key.expiresAt) <= Date.now() || !service.permissions.includes(permission) ||
    !key.permissions.includes(permission) || key.accountId !== accountId ||
    !accountOwner(accountId, key.ownerId)) return;
  return { key, heart: service.heart };
}

function audit(req: AuthenticatedServiceRequest, action: string, allowed: boolean, detail: string,
  write: (entry: Parameters<typeof appendAuditLog>[0]) => void = appendAuditLog) {
  write({ actor: 'white-hacker', role: 'service', actorType: 'service',
    serviceId: 'white-hacker', serviceKeyId: req.service!.keyId, action,
    outcome: allowed ? 'allowed' : 'denied', detail });
}

function decode(s: string) {
  const bytes = Buffer.from(s, 'base64url');
  if (bytes.toString('base64url') !== s) throw new Error();
  return bytes;
}

function verifyAssertion(req: AuthenticatedServiceRequest, permission: ServicePermission) {
  const token = req.header('X-FX1-Owner-Assertion');
  if (!token || token.length > 2048) return;
  const parts = token.split('.');
  if (parts.length !== 2) return;
  let c, signature;
  try {
    const payload = decode(parts[0]);
    c = JSON.parse(payload.toString());
    if (!payload.equals(Buffer.from(JSON.stringify(c)))) return;
    signature = decode(parts[1]);
  } catch { return; }
  if (!c || Object.keys(c).length !== 11 || c.version !== VERSION || c.serviceId !== 'white-hacker' ||
    c.keyId !== req.service!.keyId || c.requestNonce !== req.header('X-FX1-Nonce') ||
    !session(c.sessionRef) || !device(c.deviceId) || !validScopes(c.scopes) || c.scopes.length !== 1 ||
    typeof c.jti !== 'string' || !/^[a-zA-Z0-9_-]{16,64}$/.test(c.jti) ||
    !Number.isSafeInteger(c.issuedAt) || !Number.isSafeInteger(c.expiresAt) ||
    c.issuedAt > Math.floor(Date.now()/1000) + 10 || c.expiresAt <= c.issuedAt ||
    c.expiresAt - c.issuedAt > 120 || c.expiresAt * 1000 <= Date.now()) return;
  const scope = c.scopes[0];
  if (permission !== 'service:verify' && (scope !== permission ||
    c.accountId !== req.body?.accountId || c.deviceId !== req.body?.deviceId)) return;
  const active = activeKey(c.keyId, c.accountId, scope);
  if (!active) return;
  const canonical = JSON.stringify([VERSION, c.serviceId, c.keyId, c.sessionRef, c.accountId,
    c.deviceId, scope, c.requestNonce, String(c.issuedAt), String(c.expiresAt), c.jti]);
  if (!crypto.verify(null, Buffer.from(canonical), active.key.publicKeyPem, signature)) return;
  const grant = active.heart.grants.find(g => g.accountId === c.accountId && g.keyId === c.keyId &&
    g.ownerId === active.key.ownerId && g.sessionRef === c.sessionRef && g.deviceId === c.deviceId);
  if (!grant || grant.expiresAt <= Date.now() || grant.approvedAt > (c.issuedAt + 1) * 1000 ||
    !grant.scopes.includes(scope) || revoked(active.heart, grant) ||
    !active.heart.devices.some(d => d.accountId === c.accountId && d.deviceId === c.deviceId &&
      d.retiredAt === undefined && d.ownerId === grant.ownerId && d.expiresAt > Date.now() && d.scopes.includes(scope))) return;
  return { ...c, workstationId: grant.workstationId };
}

export function requireHeart(permission: ServicePermission, timing?: ServiceAuthTimingObserver,
  admit?: (req: AuthenticatedServiceRequest, res: Response) => boolean) {
  const authenticate = requireServiceAuth(permission, timing);
  return (req: AuthenticatedServiceRequest, res: Response, next: NextFunction) => authenticate(req, res, () => {
    if (permission === 'service:verify' && req.header('X-FX1-Owner-Assertion') === undefined) return next();
    const action = 'heart:' + permission;
    try {
      if (admit && !admit(req, res)) return;
      const claims = verifyAssertion(req, permission);
      // Reserve a digest of each owner JTI in the durable nonce ledger until expiry.
      const nonce = claims && crypto.createHash('sha256').update('owner:' + claims.jti).digest('base64url');
      if (!claims || loadState().serviceReplayRecords.some(r => r.keyId === claims.keyId && r.nonce === nonce)) {
        audit(req, action, false, 'Owner assertion denied.');
        return res.status(403).json({ error: 'Owner authorization required.' });
      }
      updateState(draft => draft.serviceReplayRecords.push({ serviceId: 'white-hacker', keyId: claims.keyId,
        nonce, expiresAt: new Date(claims.expiresAt * 1000).toISOString() }));
      audit(req, action, true, 'Owner grant verified: ' + claims.scopes[0]);
      req.ownerWorkstationId = claims.workstationId;
      req.recheckOwner = () => {
        const current = verifyAssertion(req, permission);
        if (!current || current.workstationId !== claims.workstationId) {
          audit(req, action, false, 'Owner grant no longer valid.');
          throw new LearningRequestError('Owner authorization expired or revoked.', 403);
        }
      };
    } catch {
      return res.status(503).json({ error: 'HEART unavailable.' });
    }
    next();
  });
}

export function receiveRevocation(req: AuthenticatedServiceRequest, res: Response) {
  res.set('Cache-Control', 'no-store');
  const action = 'owner:session:revoke';
  const record = req.body;
  const keyId = req.service!.keyId;
  try {
    if (!validRevocation(record) || Date.parse(record.revokedAt) > Date.now() + 60_000) {
      audit(req, action, false, 'Invalid record.');
      return res.status(400).json({ outcome: 'invalid' });
    }
    const active = activeKey(keyId, record.accountId, action);
    if (!active) {
      audit(req, action, false, 'Account denied.');
      return res.status(403).json({ outcome: 'denied' });
    }
    const previous = active.heart.revocations.find(r => r.record.accountId === record.accountId &&
      r.record.idempotencyKey === record.idempotencyKey);
    if (previous && (previous.ownerId !== active.key.ownerId ||
      Object.keys(record).some(k => previous.record[k as keyof typeof record] !== record[k as keyof typeof record]))) {
      audit(req, action, false, 'Conflicting revocation.');
      return res.status(409).json({ outcome: 'conflict' });
    }
    const receipt = previous ?? { record, acceptedAt: Date.now(), keyId, ownerId: active.key.ownerId! };
    const outcome = previous ? 'duplicate' : 'accepted';
    updateStateWithAudit((draft, write) => {
      if (!previous) draft.serviceIntegrations[0].heart!.revocations.push(receipt);
      audit(req, action, true, record.subjectType + ': ' + outcome, write);
    });
    return res.json({ outcome, acceptedAt: new Date(receipt.acceptedAt).toISOString() });
  } catch {
    return res.status(503).json({ outcome: 'unavailable' });
  }
}
