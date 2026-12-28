import { accountOwner, optionalMediaScopes } from './ownerPolicy.ts';
import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type { OperatorUser } from '../src/types/fx1.ts';
import {
  appendAuditLog,
  loadState,
  updateState,
  updateStateWithAudit,
  type ServiceIntegration,
  type ServicePermission,
  type ServicePublicKey,
} from './store.ts';

const SERVICE_ID = 'white-hacker' as const;
const MAX_CLOCK_SKEW_MS = 60_000;
const REPLAY_RETENTION_MS = MAX_CLOCK_SKEW_MS * 2;
const MAX_KEY_LIFETIME_MS = 365 * 24 * 60 * 60 * 1000;
const SERVICE_PERMISSIONS: ServicePermission[] = [
  'service:verify',
  'service:status:read',
  'learning:read',
  'learning:write',
  'learning:review',
  'observations:write',
  'feedback:write',
  'devices:read',
  'devices:manage',
  'brain:query',
];
const ALL_SERVICE_PERMISSIONS: ServicePermission[] = [...SERVICE_PERMISSIONS, ...optionalMediaScopes, 'learning:delete'];
const KEY_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{22,128}$/;

export interface AuthenticatedServiceRequest extends Request {
  ownerWorkstationId?: string;
  recheckOwner?: () => void;
  rawBody?: Buffer;
  service?: {
    id: typeof SERVICE_ID;
    keyId: string;
    permissions: ServicePermission[];
  };
}

export type ServiceAuthTimingPhase =
  | 'service_key_lookup'
  | 'signature_verification'
  | 'replay_state_persistence'
  | 'audit_persistence'
  | 'service_auth_total';

export type ServiceAuthTimingObserver = (phase: ServiceAuthTimingPhase, durationMs: number) => void;

function observeTiming(
  observer: ServiceAuthTimingObserver | undefined,
  phase: ServiceAuthTimingPhase,
  startedAt: number,
): void {
  if (!observer) return;
  try {
    observer(phase, performance.now() - startedAt);
  } catch {
    // Optional diagnostics must not affect authentication decisions.
  }
}

export type ServiceKeyProvisionResult =
  | { ok: true; service: ServiceIntegration; key: { id: string; createdAt: string; expiresAt: string } }
  | { ok: false; reason: 'invalid' | 'duplicate' | 'revoked' };

function isCanonicalBase64Url(value: string): boolean {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return false;
  const decoded = Buffer.from(value, 'base64url');
  return decoded.toString('base64url') === value;
}

function requestSignaturePayload(
  req: AuthenticatedServiceRequest,
  serviceId: string,
  keyId: string,
  timestamp: string,
  nonce: string
): Buffer {
  const bodyHash = crypto.createHash('sha256').update(req.rawBody || Buffer.alloc(0)).digest('hex');
  return Buffer.from(JSON.stringify([
    'FX1-SERVICE-REQUEST-V1',
    serviceId,
    keyId,
    req.method.toUpperCase(),
    req.originalUrl,
    timestamp,
    nonce,
    bodyHash,
  ]));
}

function sendUnavailable(res: Response): void {
  res.status(503).json({ error: 'Service authentication is temporarily unavailable.' });
}

function sendUnauthorized(res: Response): void {
  res.status(401).json({ error: 'Service authentication failed.' });
}

function recordServiceAudit(
  serviceId: string,
  keyId: string,
  action: string,
  outcome: 'allowed' | 'denied' | 'success' | 'error',
  detail: string,
  initiatedByOperatorId?: string
): void {
  appendAuditLog({
    actor: serviceId,
    role: 'service',
    actorType: 'service',
    serviceId,
    serviceKeyId: keyId,
    ...(initiatedByOperatorId ? { initiatedByOperatorId } : {}),
    action,
    outcome,
    detail,
  });
}

function adminAudit(
  actor: OperatorUser,
  keyId: string,
  action: string,
  detail: string
) {
  return {
    actor: actor.username,
    role: actor.role,
    actorType: 'human',
    serviceId: SERVICE_ID,
    serviceKeyId: keyId,
    initiatedByOperatorId: actor.id,
    action,
    outcome: 'success',
    detail,
  } as const;
}

export function requireServiceAuth(
  requiredPermission: ServicePermission,
  timingObserver?: ServiceAuthTimingObserver,
) {
  return (req: AuthenticatedServiceRequest, res: Response, next: NextFunction): void => {
    const authStartedAt = performance.now();
    const serviceId = req.header('X-FX1-Service-ID') || '';
    const keyId = req.header('X-FX1-Key-ID') || '';
    const timestamp = req.header('X-FX1-Timestamp') || '';
    const nonce = req.header('X-FX1-Nonce') || '';
    const signature = req.header('X-FX1-Signature') || '';

    if (
      serviceId !== SERVICE_ID ||
      !KEY_ID_PATTERN.test(keyId) ||
      !/^\d{10}$/.test(timestamp) ||
      !NONCE_PATTERN.test(nonce) ||
      signature.length !== 86 ||
      !isCanonicalBase64Url(signature)
    ) {
      sendUnauthorized(res);
      return;
    }

    const requestTime = Number(timestamp) * 1000;
    const now = Date.now();
    if (!Number.isSafeInteger(requestTime) || Math.abs(now - requestTime) > MAX_CLOCK_SKEW_MS) {
      sendUnauthorized(res);
      return;
    }

    let matchedKey: ServicePublicKey | undefined;
    let service: ServiceIntegration | undefined;
    const lookupStartedAt = performance.now();
    try {
      service = loadState().serviceIntegrations.find((entry) => entry.id === SERVICE_ID);
      matchedKey = service?.keys.find((entry) => entry.id === keyId);
    } catch {
      observeTiming(timingObserver, 'service_key_lookup', lookupStartedAt);
      observeTiming(timingObserver, 'service_auth_total', authStartedAt);
      sendUnavailable(res);
      return;
    }
    observeTiming(timingObserver, 'service_key_lookup', lookupStartedAt);
    if (
      !service ||
      service.status !== 'active' ||
      !matchedKey ||
      matchedKey.revokedAt ||
      Date.parse(matchedKey.expiresAt) <= now
    ) {
      sendUnauthorized(res);
      return;
    }

    let validSignature = false;
    const signatureStartedAt = performance.now();
    try {
      const publicKey = crypto.createPublicKey(matchedKey.publicKeyPem);
      validSignature = publicKey.asymmetricKeyType === 'ed25519' &&
        crypto.verify(
          null,
          requestSignaturePayload(req, serviceId, keyId, timestamp, nonce),
          publicKey,
          Buffer.from(signature, 'base64url')
        );
    } catch {
      validSignature = false;
    }
    observeTiming(timingObserver, 'signature_verification', signatureStartedAt);
    if (!validSignature) {
      observeTiming(timingObserver, 'service_auth_total', authStartedAt);
      sendUnauthorized(res);
      return;
    }

    try {
      let replayed = false;
      const replayPersistenceStartedAt = performance.now();
      updateState((draft) => {
        draft.serviceReplayRecords = draft.serviceReplayRecords.filter(
          (entry) => Date.parse(entry.expiresAt) >= now
        );
        replayed = draft.serviceReplayRecords.some(
          (entry) => entry.serviceId === SERVICE_ID && entry.keyId === keyId && entry.nonce === nonce
        );
        if (!replayed) {
          draft.serviceReplayRecords.push({
            serviceId: SERVICE_ID,
            keyId,
            nonce,
            expiresAt: new Date(now + REPLAY_RETENTION_MS).toISOString(),
          });
        }
      });
      observeTiming(timingObserver, 'replay_state_persistence', replayPersistenceStartedAt);
      if (replayed) {
        observeTiming(timingObserver, 'service_auth_total', authStartedAt);
        sendUnauthorized(res);
        return;
      }

      const effectivePermissions = matchedKey.permissions.filter((permission) =>
        service!.permissions.includes(permission)
      );
      if (!effectivePermissions.includes(requiredPermission)) {
        const auditStartedAt = performance.now();
        recordServiceAudit(SERVICE_ID, keyId, requiredPermission, 'denied', 'Service permission is not granted.');
        observeTiming(timingObserver, 'audit_persistence', auditStartedAt);
        observeTiming(timingObserver, 'service_auth_total', authStartedAt);
        res.status(403).json({ error: 'Service permission denied.' });
        return;
      }

      const auditStartedAt = performance.now();
      recordServiceAudit(SERVICE_ID, keyId, requiredPermission, 'allowed', 'Service request authenticated.');
      observeTiming(timingObserver, 'audit_persistence', auditStartedAt);
      req.service = {
        id: SERVICE_ID,
        keyId,
        permissions: effectivePermissions,
      };
    } catch {
      observeTiming(timingObserver, 'service_auth_total', authStartedAt);
      sendUnavailable(res);
      return;
    }

    observeTiming(timingObserver, 'service_auth_total', authStartedAt);
    next();
  };
}

export function provisionWhiteHackerKey(params: {
  permissions?: unknown;
  accountId?: unknown;
  keyId: unknown;
  publicKeyPem: unknown;
  expiresAt: unknown;
  actor: OperatorUser;
}): ServiceKeyProvisionResult {
  const { permissions, accountId } = params;
  const scoped = accountId !== undefined || permissions !== undefined;
  if (scoped && (!accountOwner(accountId, params.actor.id) || !Array.isArray(permissions) ||
    !permissions.length || new Set(permissions).size !== permissions.length ||
    permissions.some(p => ![...ALL_SERVICE_PERMISSIONS, 'owner:session:revoke'].includes(p)))) {
    return { ok: false, reason: 'invalid' };
  }
  const keyId = typeof params.keyId === 'string' ? params.keyId.trim() : '';
  const publicKeyPem = typeof params.publicKeyPem === 'string' ? params.publicKeyPem.trim() : '';
  const expiresAt = typeof params.expiresAt === 'string' ? params.expiresAt : '';
  const expiresAtMs = Date.parse(expiresAt);
  if (
    !KEY_ID_PATTERN.test(keyId) ||
    publicKeyPem.length > 5000 ||
    !publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----') ||
    !Number.isFinite(expiresAtMs) ||
    expiresAtMs <= Date.now() ||
    expiresAtMs > Date.now() + MAX_KEY_LIFETIME_MS
  ) return { ok: false, reason: 'invalid' };

  let canonicalPublicKey: string;
  try {
    const key = crypto.createPublicKey(publicKeyPem);
    if (key.asymmetricKeyType !== 'ed25519') return { ok: false, reason: 'invalid' };
    canonicalPublicKey = key.export({ type: 'spki', format: 'pem' }).toString();
  } catch {
    return { ok: false, reason: 'invalid' };
  }

  let result: ServiceKeyProvisionResult = { ok: false, reason: 'invalid' };
  const now = new Date().toISOString();
  updateStateWithAudit((draft, audit) => {
    let service = draft.serviceIntegrations.find((entry) => entry.id === SERVICE_ID);
    if (service?.status === 'revoked') {
      result = { ok: false, reason: 'revoked' };
      return;
    }
    if (service?.keys.some((entry) => entry.id === keyId)) {
      result = { ok: false, reason: 'duplicate' };
      return;
    }
    if (service?.keys.some((entry) => entry.publicKeyPem === canonicalPublicKey)) {
      result = { ok: false, reason: 'duplicate' };
      return;
    }
    if (!service) {
      service = {
        id: SERVICE_ID,
        status: 'active',
        permissions: [...SERVICE_PERMISSIONS],
        createdAt: now,
        createdBy: params.actor.id,
        keys: [],
      };
      draft.serviceIntegrations.push(service);
    }
    const requested = permissions as ServicePermission[] | undefined;
    const newMedia = optionalMediaScopes.filter(p => requested?.includes(p) && !service!.permissions.includes(p));
    const explicitlyRequestsDelete = scoped && requested?.includes('learning:delete') === true;
    if (requested?.some(p => p !== 'owner:session:revoke' && p !== 'learning:delete' &&
      !newMedia.some(scope => scope === p) && !service!.permissions.includes(p))) return;
    service.permissions.push(...newMedia);
    const grantedLearningDelete = explicitlyRequestsDelete && !service.permissions.includes('learning:delete');
    if (grantedLearningDelete) {
      service.permissions.push('learning:delete');
    }
    if (requested?.includes('owner:session:revoke') && !service.permissions.includes('owner:session:revoke')) {
      service.permissions.push('owner:session:revoke');
    }
    if (scoped) service.heart ??= { grants: [], revocations: [], challenges: [], devices: [] };
    const key = {
      ...(scoped ? { accountId: accountId as string, ownerId: params.actor.id } : {}),
      id: keyId,
      publicKeyPem: canonicalPublicKey,
      createdAt: now,
      expiresAt: new Date(expiresAtMs).toISOString(),
      permissions: requested ?? service.permissions.filter(p => SERVICE_PERMISSIONS.includes(p)),
    };
    service.keys.push(key);
    result = {
      ok: true,
      service: structuredClone(service),
      key: { id: key.id, createdAt: key.createdAt, expiresAt: key.expiresAt },
    };
    audit(adminAudit(params.actor, keyId, 'service:key_provision', 'Provisioned a public key for WHITE HACKER.'));
    for (const permission of newMedia) {
      audit(adminAudit(params.actor, keyId, 'service:permission_grant', 'Explicit media scope: ' + permission));
    }
    if (grantedLearningDelete) {
      audit(adminAudit(params.actor, keyId, 'service:permission_grant',
        'Granted the service-level learning:delete capability through explicit owner-scoped key provisioning.'));
    }
  });
  return result;
}

export function revokeWhiteHackerKey(keyId: string, actor: OperatorUser): boolean {
  let revoked = false;
  updateState((draft) => {
    const service = draft.serviceIntegrations.find((entry) => entry.id === SERVICE_ID);
    const key = service?.keys.find((entry) => entry.id === keyId);
    if (key && !key.revokedAt) {
      key.revokedAt = new Date().toISOString();
      revoked = true;
    }
  });
  if (revoked) {
    appendAuditLog(adminAudit(actor, keyId, 'service:key_revoke', 'Revoked a service public key.'));
  }
  return revoked;
}

export function revokeWhiteHackerService(actor: OperatorUser): boolean {
  let revoked = false;
  updateState((draft) => {
    const service = draft.serviceIntegrations.find((entry) => entry.id === SERVICE_ID);
    if (service?.status === 'active') {
      service.status = 'revoked';
      service.revokedAt = new Date().toISOString();
      revoked = true;
    }
  });
  if (revoked) {
    appendAuditLog(adminAudit(actor, 'all', 'service:revoke', 'Revoked the service identity.'));
  }
  return revoked;
}
