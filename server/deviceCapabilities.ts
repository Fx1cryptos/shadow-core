import type { Express, Response } from 'express';
import type { createApplicationWork } from './applicationWork.ts';
import { authenticateDevice, LearningRequestError, type AccountTransactionRunner } from './learning.ts';
import { activeKey, requireHeart } from './ownerHeart.ts';
import { device, hardware, revoked } from './ownerPolicy.ts';
import type { AuthenticatedServiceRequest } from './serviceAuth.ts';
import { appendAuditLog } from './store.ts';

export function registerDeviceCapabilities(app: Express, track: ReturnType<typeof createApplicationWork>['track'],
  transaction: AccountTransactionRunner) {
  app.post('/api/integrations/white-hacker/v1/devices/capabilities', requireHeart('devices:read'),
    track(async (req: AuthenticatedServiceRequest, res: Response) => {
      res.set('Cache-Control', 'no-store');
      const { accountId, deviceId, deviceToken, targetDeviceId = deviceId } = req.body;
      const keyId = req.service!.keyId;
      const audit = (ok: boolean) => appendAuditLog({ actor: 'white-hacker', role: 'service',
        actorType: 'service', serviceId: 'white-hacker', serviceKeyId: keyId,
        action: 'device:capabilities', outcome: ok ? 'success' : 'denied',
        detail: ok ? 'Device status read.' : 'Device status unavailable.' });
      try {
        if (!device(targetDeviceId)) throw new LearningRequestError('Invalid device.', 400);
        const row = await transaction(accountId, async client => {
          await authenticateDevice(client, { accountId, deviceId, deviceToken, recheck: req.recheckOwner });
          const result = await client.query(
            'SELECT last_seen_at, revoked_at FROM fx1_devices WHERE account_id = $1 AND device_id = $2',
            [accountId, targetDeviceId]);
          return result.rows[0];
        });
        req.recheckOwner!();
        const { heart, key } = activeKey(keyId, accountId, 'devices:read')!;
        const target = heart.devices.find(d => d.accountId === accountId && d.ownerId === key.ownerId &&
          d.deviceId === targetDeviceId);
        const now = Date.now();
        const lastSeen = row?.last_seen_at ? new Date(row.last_seen_at).getTime() : NaN;
        const recent = lastSeen <= now && now - lastSeen < 300_000;
        const approved = heart.grants.some(g => g.accountId === accountId && g.ownerId === key.ownerId &&
          g.scopes.includes('devices:read') && target?.scopes.includes('devices:read') &&
          g.deviceId === targetDeviceId && g.keyId === keyId && g.expiresAt > now && !revoked(heart, g));
        const status = !target || !row ? 'requires_enrollment'
          : row.revoked_at || target.retiredAt !== undefined || target.expiresAt <= now ? 'unavailable'
          : !approved ? 'requires_owner_approval'
          : !target.profile ? 'not_configured'
          : recent ? 'available' : 'unavailable';
        // Only a credential check proves authenticated contact. No hardware probes are installed.
        const capabilities = Object.fromEntries(hardware.map(name => [name,
          !target?.profile?.declared.includes(name) ? 'not_configured' : 'unsupported_hardware_or_api']));
        audit(true);
        res.json({ status, platform: target?.profile?.platform ?? null, capabilities,
          lastSeenAt: target && Number.isFinite(lastSeen) ? new Date(lastSeen).toISOString() : null });
      } catch (error) {
        audit(false);
        res.status(error instanceof LearningRequestError ? error.status : 503).json({ error: 'Device status unavailable.' });
      }
    }));
}
