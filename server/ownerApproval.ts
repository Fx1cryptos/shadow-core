import type { createApplicationWork } from './applicationWork.ts';
import { provisionWhiteHackerKey } from './serviceAuth.ts';
import crypto from 'node:crypto';
import type { Express, Response } from 'express';
import { requireAuth, type AuthenticatedRequest } from './security.ts';
import { appendAuditLog, updateState, updateStateWithAudit, type ServicePermission } from './store.ts';
import { accountOwner, device, revoked, session, validProfile, validScopes, workstation, type Challenge, type Grant } from './ownerPolicy.ts';
import { activeKey } from './ownerHeart.ts';
import { withAccountTransaction } from './neonStore.ts';
import { registerDeviceCapabilities } from './deviceCapabilities.ts';
import type { PoolClient } from 'pg';
import type { AccountTransactionRunner } from './learning.ts';

// Only invoked after independent admin mapping and device signature checks.
// Schema 001/002 retain their existing enrollment path until 003 is installed.
export async function bindEnrollment(client: PoolClient, accountId: string, ownerId: string,
  enrollment: Pick<Challenge, 'deviceId' | 'profile' | 'expiresAt'>) {
  if (!accountOwner(accountId, ownerId)) throw new Error('Owner mapping unavailable');
  const account = await client.query(
    "SELECT to_jsonb(a) ? 'heart_owner_id' AS upgraded FROM fx1_accounts a WHERE account_id=$1 FOR UPDATE",
    [accountId]);
  if (!account.rows.length) throw new Error('Account unavailable');
  if (account.rows[0].upgraded === false) return;
  const binding = await client.query(
    `UPDATE fx1_accounts SET heart_owner_id=$2
      WHERE account_id=$1 AND (heart_owner_id IS NULL OR heart_owner_id=$2)`, [accountId, ownerId]);
  if (binding.rowCount !== 1) throw new Error('Owner mismatch');
  const result = await client.query(
    `UPDATE fx1_devices SET platform=$3, enrollment_expires_at=$4
      WHERE account_id=$1 AND device_id=$2 AND revoked_at IS NULL AND enrollment_expires_at IS NULL`,
    [accountId, enrollment.deviceId, enrollment.profile?.platform ?? null, new Date(enrollment.expiresAt)]);
  if (result.rowCount !== 1) throw new Error('Enrollment unavailable');
}

function audit(req: AuthenticatedRequest, allowed: boolean,
  write: (entry: Parameters<typeof appendAuditLog>[0]) => void = appendAuditLog) {
  write({ actor: req.operator!.username, role: 'admin', actorType: 'human',
    initiatedByOperatorId: req.operator!.id, action: 'heart:' + req.path.split('/').pop(),
    outcome: allowed ? 'allowed' : 'denied', detail: 'Owner approval decision.' });
}

export function registerOwnerApprovals(app: Express, track: ReturnType<typeof createApplicationWork>['track'],
  transaction: AccountTransactionRunner = withAccountTransaction) {
  app.post(
    '/api/settings/service-integrations/white-hacker/keys',
    requireAuth(['admin']),
    (req: AuthenticatedRequest, res) => {
      try {
        const result = provisionWhiteHackerKey({
          permissions: req.body?.permissions,
          accountId: req.body?.accountId,
          keyId: req.body?.keyId,
          publicKeyPem: req.body?.publicKeyPem,
          expiresAt: req.body?.expiresAt,
          actor: req.operator!,
        });
        if (result.ok === false) {
          const status = result.reason === 'invalid' ? 400 : 409;
          res.status(status).json({
            error: result.reason === 'invalid'
              ? 'A valid Ed25519 public key, key ID, and future expiration are required.'
              : 'The service identity or key ID cannot be provisioned.',
          });
          return;
        }
        res.status(201).json({
          service: { id: result.service.id, status: result.service.status, permissions: result.service.keys.find(k => k.id === result.key.id)!.permissions },
          key: result.key,
        });
      } catch {
        res.status(503).json({ error: 'Service credential storage is unavailable.' });
      }
    }
  );

  registerDeviceCapabilities(app, track, transaction);
  const root = '/api/settings/service-integrations/white-hacker/';
  for (const operation of ['challenge', 'enroll', 'grant']) {
    app.post(root + operation, requireAuth(['admin']), track(async (req: AuthenticatedRequest, res: Response) => {
      res.set('Cache-Control', 'no-store');
      const deny = () => {
        audit(req, false);
        res.status(403).json({ error: 'Approval denied.' });
      };
      try {
        const ownerId = req.operator!.id;
        const { accountId, keyId, scopes, deviceId, sessionRef, workstationId, rememberedDeviceId,
          publicKeyPem, challenge, signature, tokenHash, profile, replaces } = req.body ?? {};
        const active = activeKey(keyId, accountId, 'service:verify');
        if (!accountOwner(accountId, ownerId) || !active || active.key.ownerId !== ownerId) return deny();
        const { heart, key } = active;
        const now = Date.now();
        if (operation === 'enroll') {
          const c = heart.challenges.find(x => x.challenge === challenge && x.keyId === keyId && x.ownerId === ownerId &&
            x.accountId === accountId && x.deadline > now && x.expiresAt > now);
          if (!c || typeof signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(signature) ||
            typeof tokenHash !== 'string' || !/^[a-f0-9]{64}$/.test(tokenHash) ||
            !crypto.verify(null, Buffer.from(JSON.stringify(c.profile
              ? ['FX1-DEVICE-V2', challenge, accountId, c.deviceId, c.scopes, c.expiresAt, tokenHash,
                c.profile.platform, c.profile.declared, c.replaces ?? null]
              : ['FX1-DEVICE-V1', challenge, accountId, c.deviceId, c.scopes, c.expiresAt, tokenHash])), c.publicKeyPem, Buffer.from(signature, 'base64url'))) return deny();
          // Consume before awaiting SQL. Failed requests need a new challenge. Never upsert.
          updateState(draft => {
            const h = draft.serviceIntegrations[0].heart!;
            h.challenges = h.challenges.filter(x => x.challenge !== challenge);
          });
          await transaction(accountId, async client => {
            if (c.replaces) {
              const retired = await client.query(`UPDATE fx1_devices SET revoked_at = now()
                WHERE account_id = $1 AND device_id = $2 AND revoked_at IS NULL
                RETURNING device_id`, [accountId, c.replaces]);
              if (!retired.rowCount) throw new Error('Inactive device');
            }
            await client.query(`INSERT INTO fx1_devices (account_id, device_id, label, credential_hash)
              VALUES ($1, $2, 'WHITE HACKER', $3)`, [accountId, c.deviceId, tokenHash]);
            await bindEnrollment(client, accountId, ownerId, c);
          });
          updateStateWithAudit((draft, write) => {
            const devices = draft.serviceIntegrations[0].heart!.devices;
            if (c.replaces) {
              const old = devices.find(d => d.accountId === accountId && d.deviceId === c.replaces);
              if (!old || old.retiredAt !== undefined) throw new Error('Inactive device');
              old.retiredAt = Date.now();
            }
            devices.push({ accountId, ownerId, deviceId: c.deviceId, scopes: c.scopes,
              expiresAt: c.expiresAt, profile: c.profile });
            audit(req, true, write);
          });
          res.status(201).json({ deviceId: c.deviceId, expiresAt: c.expiresAt });
          return;
        }
        const expiresAt = Date.parse(req.body.expiresAt);
        if (!validScopes(scopes) || !scopes.every((p: ServicePermission) => activeKey(keyId, accountId, p)) ||
          !(expiresAt > now && expiresAt <= Date.parse(key.expiresAt))) return deny();
        if (operation === 'challenge') {
          if (typeof publicKeyPem !== 'string' || !/^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/]{59}=\n-----END PUBLIC KEY-----\n?$/.test(publicKeyPem)) return deny();
          let pub;
          try { pub = crypto.createPublicKey(publicKeyPem); } catch { return deny(); }
          if (pub.asymmetricKeyType !== 'ed25519' || key.publicKeyPem.trim() === publicKeyPem.trim()) return deny();
          if (profile !== undefined && !validProfile(profile)) return deny();
          if (replaces !== undefined && (!profile || !device(replaces) ||
            !heart.devices.some(d => d.accountId === accountId && d.ownerId === ownerId &&
              d.deviceId === replaces && d.retiredAt === undefined))) return deny();
          const c: Challenge = { profile, replaces, keyId, accountId, ownerId, scopes, expiresAt, publicKeyPem,
            challenge: crypto.randomUUID(), deadline: now + 300000, deviceId: crypto.randomUUID() };
          updateStateWithAudit((draft, write) => {
            const h = draft.serviceIntegrations[0].heart!;
            h.challenges = h.challenges.filter(x => x.deadline > now);
            h.challenges.push(c);
            audit(req, true, write);
          });
          res.status(201).json(c);
          return;
        }
        const enrolled = heart.devices.find(d => d.deviceId === deviceId && d.accountId === accountId &&
          d.retiredAt === undefined && d.ownerId === ownerId && d.expiresAt >= expiresAt && scopes.every(p => d.scopes.includes(p)));
        if (!enrolled || !session(sessionRef) || !device(deviceId) || !workstation(workstationId) ||
          !(rememberedDeviceId === null || workstation(rememberedDeviceId))) return deny();
        const grant: Grant = { accountId, ownerId, keyId, deviceId, scopes, sessionRef,
          workstationId, rememberedDeviceId, expiresAt, approvedAt: now };
        if (revoked(heart, grant) || heart.grants.some(g => g.accountId === accountId &&
          g.sessionRef === sessionRef && (g.keyId === keyId || g.ownerId !== ownerId ||
            g.deviceId !== deviceId || g.workstationId !== workstationId ||
            g.rememberedDeviceId !== rememberedDeviceId || g.expiresAt <= now))) return deny();
        updateStateWithAudit((draft, write) => {
          draft.serviceIntegrations[0].heart!.grants.push(grant);
          audit(req, true, write);
        });
        res.status(201).json({ approved: true, expiresAt });
      } catch {
        res.status(503).json({ error: 'Approval unavailable.' });
      }
    }));
  }
}
