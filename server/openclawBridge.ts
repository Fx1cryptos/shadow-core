import crypto from 'node:crypto';
import type { Express, NextFunction, Request, Response } from 'express';
import type { OperatorUser } from '../src/types/fx1.ts';
import {
  OPENCLAW_SUBORDINATE_PERMISSIONS,
  appendAuditLog,
  loadState,
  updateState,
  type ServiceIntegration,
  type ServicePermission,
  type ServicePublicKey,
} from './store.ts';

export const OPENCLAW_SERVICE_ID = 'openclaw' as const;
export const OPENCLAW_ALLOWED_PERMISSIONS: readonly ServicePermission[] = OPENCLAW_SUBORDINATE_PERMISSIONS;

const MAX_CLOCK_SKEW_MS = 60_000;
const REPLAY_RETENTION_MS = MAX_CLOCK_SKEW_MS * 2;
const MAX_KEY_LIFETIME_MS = 365 * 24 * 60 * 60 * 1000;
const KEY_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{22,128}$/;

export interface AuthenticatedOpenClawRequest extends Request {
  rawBody?: Buffer;
  openclawService?: {
    id: typeof OPENCLAW_SERVICE_ID;
    keyId: string;
    permissions: ServicePermission[];
  };
}

type AuditWriter = typeof appendAuditLog;
type ReplayConsumer = (keyId: string, nonce: string, now: number) => boolean;

export interface OpenClawBridgeDependencies {
  auditWriter?: AuditWriter;
  consumeReplay?: ReplayConsumer;
}

function isCanonicalBase64Url(value: string): boolean {
  return /^[A-Za-z0-9_-]+$/.test(value) && Buffer.from(value, 'base64url').toString('base64url') === value;
}

function requestSignaturePayload(
  req: AuthenticatedOpenClawRequest,
  serviceId: string,
  keyId: string,
  timestamp: string,
  nonce: string,
): Buffer {
  const bodyHash = crypto.createHash('sha256').update(req.rawBody ?? Buffer.alloc(0)).digest('hex');
  return Buffer.from(JSON.stringify([
    'FX1-SERVICE-REQUEST-V1', serviceId, keyId, req.method.toUpperCase(),
    req.originalUrl, timestamp, nonce, bodyHash,
  ]), 'utf8');
}

function validateEd25519PublicKeyPem(pem: string): string | null {
  try {
    const key = crypto.createPublicKey(pem);
    if (key.type !== 'public' || key.asymmetricKeyType !== 'ed25519') return null;
    return key.export({ type: 'spki', format: 'pem' }).toString();
  } catch {
    return null;
  }
}

function publicKeyFingerprint(pem: string): string | null {
  try {
    const key = crypto.createPublicKey(pem);
    if (key.type !== 'public' || key.asymmetricKeyType !== 'ed25519') return null;
    return crypto.createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex');
  } catch {
    return null;
  }
}

function validatePermissions(value: unknown): ServicePermission[] | null {
  if (!Array.isArray(value) || value.length === 0) return null;
  if (value.some((item) => typeof item !== 'string')) return null;
  const permissions = value as string[];
  if (new Set(permissions).size !== permissions.length) return null;
  if (permissions.some((permission) => !OPENCLAW_ALLOWED_PERMISSIONS.includes(permission as ServicePermission))) return null;
  return permissions as ServicePermission[];
}

function writeProvisionAudit(
  writer: AuditWriter,
  actor: OperatorUser,
  action: string,
  outcome: 'allowed' | 'denied',
  keyId: string,
  detail: string,
): void {
  writer({ action, actor: actor.id, role: actor.role, outcome, target: keyId, detail });
}

/**
 * This function is deliberately not exposed as an HTTP admin endpoint. A
 * service key must not be provisioned through SHADOWCORE's local admin login;
 * a White Hacker owner-authority bridge is still required for that workflow.
 */
export function provisionOpenClawKey(
  params: {
    keyId: string;
    publicKeyPem: string;
    expiresAt: string;
    permissions: ServicePermission[];
    actor: OperatorUser;
  },
  auditWriter: AuditWriter = appendAuditLog,
): { ok: true; key: ServicePublicKey } | { ok: false; status: number; error: string } {
  const keyId = typeof params.keyId === 'string' ? params.keyId.trim() : '';
  if (!KEY_ID_PATTERN.test(keyId)) return { ok: false, status: 400, error: 'Invalid keyId format.' };

  const permissions = validatePermissions(params.permissions);
  if (!permissions) {
    writeProvisionAudit(auditWriter, params.actor, 'heart.openclaw.key_provision_denied', 'denied', keyId, 'Permission set is invalid or exceeds the first-bridge allowlist.');
    return { ok: false, status: 403, error: 'Permission set is invalid or exceeds the first-bridge allowlist.' };
  }

  const publicKeyPem = validateEd25519PublicKeyPem(params.publicKeyPem);
  if (!publicKeyPem) return { ok: false, status: 400, error: 'A valid Ed25519 public key is required.' };
  const expiresAtMs = Date.parse(params.expiresAt);
  const now = Date.now();
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= now || expiresAtMs - now > MAX_KEY_LIFETIME_MS) {
    return { ok: false, status: 400, error: 'expiresAt must be a future ISO timestamp within 365 days.' };
  }

  const createdAt = new Date(now).toISOString();
  const key: ServicePublicKey = {
    id: keyId,
    publicKeyPem,
    createdAt,
    expiresAt: new Date(expiresAtMs).toISOString(),
    permissions,
  };
  const fingerprint = publicKeyFingerprint(publicKeyPem);
  if (!fingerprint) return { ok: false, status: 400, error: 'A valid Ed25519 public key is required.' };

  // Write-ahead audit means an audit failure prevents the state mutation.
  // The second event records completion; if it fails, callers receive no
  // success result and the durable intent remains available for reconciliation.
  writeProvisionAudit(auditWriter, params.actor, 'heart.openclaw.key_provision_intent', 'allowed', keyId, `permissions=${permissions.join(',')}`);

  let failure: { status: number; error: string } | undefined;
  updateState((draft) => {
    let service = draft.serviceIntegrations.find((entry) => entry.id === OPENCLAW_SERVICE_ID);
    if (service?.status === 'revoked') {
      failure = { status: 409, error: 'Revoked OpenClaw service cannot be reactivated by key provisioning.' };
      return;
    }
    const duplicateKeyId = service?.keys.some((entry) => entry.id === keyId) ?? false;
    const duplicatePublicKey = draft.serviceIntegrations.some((integration) =>
      integration.keys.some((entry) => publicKeyFingerprint(entry.publicKeyPem) === fingerprint),
    );
    if (duplicateKeyId || duplicatePublicKey) {
      failure = { status: 409, error: 'Key ID and public key must both be unique, including revoked records.' };
      return;
    }
    if (!service) {
      service = {
        id: OPENCLAW_SERVICE_ID,
        status: 'active',
        permissions: [...OPENCLAW_ALLOWED_PERMISSIONS],
        createdAt,
        createdBy: params.actor.id,
        keys: [],
      };
      draft.serviceIntegrations.push(service);
    }
    service.keys.push(key);
  });

  const provisionFailure = failure as { status: number; error: string } | undefined;
  if (provisionFailure) {
    writeProvisionAudit(auditWriter, params.actor, 'heart.openclaw.key_provision_denied', 'denied', keyId, provisionFailure.error);
    return { ok: false, ...provisionFailure };
  }

  try {
    writeProvisionAudit(auditWriter, params.actor, 'heart.openclaw.key_provisioned', 'allowed', keyId, `permissions=${permissions.join(',')}`);
  } catch (error) {
    // A failed completion audit must not leave a usable key behind. Revocation
    // is persisted before returning the failure; never delete the audit intent.
    updateState((draft) => {
      const service = draft.serviceIntegrations.find((entry) => entry.id === OPENCLAW_SERVICE_ID);
      const storedKey = service?.keys.find((entry) => entry.id === keyId);
      if (storedKey && !storedKey.revokedAt) storedKey.revokedAt = new Date().toISOString();
      if (service && service.createdAt === createdAt && service.keys.length === 1 && service.keys[0]?.id === keyId) {
        service.status = 'revoked';
        service.revokedAt = new Date().toISOString();
      }
    });
    throw error;
  }
  return { ok: true, key };
}

export function revokeOpenClawKey(
  keyId: string,
  actor: OperatorUser,
  auditWriter: AuditWriter = appendAuditLog,
): boolean {
  writeProvisionAudit(auditWriter, actor, 'heart.openclaw.key_revoke_intent', 'allowed', keyId, 'Key revocation requested.');
  let revoked = false;
  updateState((draft) => {
    const service = draft.serviceIntegrations.find((entry) => entry.id === OPENCLAW_SERVICE_ID);
    const key = service?.keys.find((entry) => entry.id === keyId);
    if (key && !key.revokedAt) {
      key.revokedAt = new Date().toISOString();
      revoked = true;
    }
  });
  writeProvisionAudit(auditWriter, actor, 'heart.openclaw.key_revoked', revoked ? 'allowed' : 'denied', keyId, revoked ? 'OpenClaw key revoked.' : 'Key not found or already revoked.');
  return revoked;
}

export function revokeOpenClawService(
  actor: OperatorUser,
  auditWriter: AuditWriter = appendAuditLog,
): boolean {
  writeProvisionAudit(auditWriter, actor, 'heart.openclaw.service_revoke_intent', 'allowed', OPENCLAW_SERVICE_ID, 'Service revocation requested.');
  let revoked = false;
  updateState((draft) => {
    const service = draft.serviceIntegrations.find((entry) => entry.id === OPENCLAW_SERVICE_ID);
    if (service?.status === 'active') {
      service.status = 'revoked';
      service.revokedAt = new Date().toISOString();
      revoked = true;
    }
  });
  writeProvisionAudit(auditWriter, actor, 'heart.openclaw.service_revoked', revoked ? 'allowed' : 'denied', OPENCLAW_SERVICE_ID, revoked ? 'OpenClaw service revoked.' : 'Service was not active.');
  return revoked;
}

function consumeReplay(keyId: string, nonce: string, now: number): boolean {
  let replayed = false;
  updateState((draft) => {
    draft.serviceReplayRecords = draft.serviceReplayRecords.filter((entry) => Date.parse(entry.expiresAt) >= now);
    replayed = draft.serviceReplayRecords.some(
      (entry) => entry.serviceId === OPENCLAW_SERVICE_ID && entry.keyId === keyId && entry.nonce === nonce,
    );
    if (!replayed) {
      draft.serviceReplayRecords.push({
        serviceId: OPENCLAW_SERVICE_ID,
        keyId,
        nonce,
        expiresAt: new Date(now + REPLAY_RETENTION_MS).toISOString(),
      });
    }
  });
  return replayed;
}

export function requireOpenClawServiceAuth(
  requiredPermission: ServicePermission,
  dependencies: OpenClawBridgeDependencies = {},
) {
  const audit = dependencies.auditWriter ?? appendAuditLog;
  const recordReplay = dependencies.consumeReplay ?? consumeReplay;

  return (req: AuthenticatedOpenClawRequest, res: Response, next: NextFunction): void => {
    const serviceId = (req.header('X-FX1-Service-ID') || '').trim();
    const keyId = (req.header('X-FX1-Key-ID') || '').trim();
    const timestamp = (req.header('X-FX1-Timestamp') || '').trim();
    const nonce = (req.header('X-FX1-Nonce') || '').trim();
    const signature = (req.header('X-FX1-Signature') || '').trim();

    // Do not append audit records for unauthenticated garbage: that would turn
    // the public boundary into an unbounded audit-log write endpoint.
    if (
      serviceId !== OPENCLAW_SERVICE_ID || !KEY_ID_PATTERN.test(keyId) ||
      !/^\d{10}$/.test(timestamp) || !NONCE_PATTERN.test(nonce) ||
      signature.length !== 86 || !isCanonicalBase64Url(signature)
    ) {
      res.status(401).json({ error: 'Service authentication failed.' });
      return;
    }

    const now = Date.now();
    const requestTime = Number(timestamp) * 1000;
    if (!Number.isSafeInteger(requestTime) || Math.abs(now - requestTime) > MAX_CLOCK_SKEW_MS) {
      res.status(401).json({ error: 'Service authentication failed.' });
      return;
    }

    let service: ServiceIntegration | undefined;
    let matchedKey: ServicePublicKey | undefined;
    try {
      service = loadState().serviceIntegrations.find((entry) => entry.id === OPENCLAW_SERVICE_ID);
      matchedKey = service?.keys.find((entry) => entry.id === keyId);
    } catch {
      res.status(503).json({ error: 'Service authentication state unavailable.' });
      return;
    }

    if (!service || service.status !== 'active' || !matchedKey || matchedKey.revokedAt || Date.parse(matchedKey.expiresAt) <= now) {
      res.status(401).json({ error: 'Service authentication failed.' });
      return;
    }

    let validSignature = false;
    try {
      const publicKey = crypto.createPublicKey(matchedKey.publicKeyPem);
      validSignature = publicKey.asymmetricKeyType === 'ed25519' && crypto.verify(
        null,
        requestSignaturePayload(req, serviceId, keyId, timestamp, nonce),
        publicKey,
        Buffer.from(signature, 'base64url'),
      );
    } catch {
      validSignature = false;
    }
    if (!validSignature) {
      res.status(401).json({ error: 'Service authentication failed.' });
      return;
    }

    let replayed: boolean;
    try {
      replayed = recordReplay(keyId, nonce, now);
    } catch {
      res.status(503).json({ error: 'Replay protection persistence unavailable.' });
      return;
    }
    if (replayed) {
      try {
        audit({ action: 'heart.openclaw.auth_replay_denied', actor: `service:openclaw:${keyId}`, role: 'service', outcome: 'denied', target: req.originalUrl, detail: `permission=${requiredPermission}` });
      } catch {
        // The replay is denied regardless; persistence failure cannot admit it.
      }
      res.status(401).json({ error: 'Service authentication failed.' });
      return;
    }

    const permissions = matchedKey.permissions.filter((permission) =>
      OPENCLAW_ALLOWED_PERMISSIONS.includes(permission) && service!.permissions.includes(permission),
    );
    if (!OPENCLAW_ALLOWED_PERMISSIONS.includes(requiredPermission) || !permissions.includes(requiredPermission)) {
      try {
        audit({ action: 'heart.openclaw.auth_permission_denied', actor: `service:openclaw:${keyId}`, role: 'service', outcome: 'denied', target: req.originalUrl, detail: `permission=${requiredPermission}` });
      } catch {
        res.status(503).json({ error: 'Authorization audit unavailable.' });
        return;
      }
      res.status(403).json({ error: 'Service permission denied.' });
      return;
    }

    // A valid request is not admitted unless the authorization decision is
    // durably audited. The nonce was already consumed, so retry uses a new nonce.
    try {
      audit({ action: 'heart.openclaw.auth_allowed', actor: `service:openclaw:${keyId}`, role: 'service', outcome: 'allowed', target: req.originalUrl, detail: `permission=${requiredPermission}` });
    } catch {
      res.status(503).json({ error: 'Authorization audit unavailable.' });
      return;
    }

    req.openclawService = { id: OPENCLAW_SERVICE_ID, keyId, permissions };
    next();
  };
}

export function registerOpenClawBridge(app: Pick<Express, 'get'>, dependencies: OpenClawBridgeDependencies = {}): void {
  app.get(
    '/api/integrations/openclaw/v1/auth/verify',
    requireOpenClawServiceAuth('service:verify', dependencies),
    (req: AuthenticatedOpenClawRequest, res: Response) => {
      res.set('Cache-Control', 'no-store').json({
        apiVersion: 'v1',
        authenticated: true,
        serviceId: OPENCLAW_SERVICE_ID,
        keyId: req.openclawService!.keyId,
        authorityMode: 'subordinate_runtime',
        permissions: req.openclawService!.permissions,
        capabilities: {
          deviceStatus: { available: false, reason: 'heart_device_registry_not_configured' },
        },
        checkedAt: new Date().toISOString(),
      });
    },
  );

  app.get(
    '/api/integrations/openclaw/v1/status',
    requireOpenClawServiceAuth('service:status:read', dependencies),
    (_req: AuthenticatedOpenClawRequest, res: Response) => {
      res.set('Cache-Control', 'no-store').json({
        apiVersion: 'v1',
        serviceId: OPENCLAW_SERVICE_ID,
        status: 'available',
        authorityMode: 'subordinate_runtime',
        capabilities: {
          deviceStatus: { available: false, reason: 'heart_device_registry_not_configured' },
        },
        checkedAt: new Date().toISOString(),
      });
    },
  );
}
