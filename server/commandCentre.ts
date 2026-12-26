import type { Express } from 'express';
import type { createApplicationWork } from './applicationWork.ts';
import { engineHealth } from './engineCapabilities.ts';
import { authenticateDevice, isUuid, LearningRequestError, type AccountTransactionRunner } from './learning.ts';
import { activeKey, requireHeart } from './ownerHeart.ts';
import type { AuthenticatedServiceRequest } from './serviceAuth.ts';
import { appendAuditLog } from './store.ts';

const prefix = '/api/integrations/white-hacker/v1/command-centre/';
const version = 'FX1-COMMAND-CENTRE-V1';
const fields = ['version', 'accountId', 'deviceId', 'deviceToken'];

export function registerCommandCentre(app: Express, track: ReturnType<typeof createApplicationWork>['track'],
  transaction: AccountTransactionRunner, inspect = engineHealth) {
  for (const route of ['status', 'commands'] as const) {
    const command = route === 'commands';
    const allowed = [...fields, ...(command ? ['commandId', 'command', 'targetDeviceId'] : ['requestId'])];
    const action = command ? 'centre:verify-device' : 'centre:status';
    const audit = (keyId: string, outcome: 'success' | 'denied' | 'error', detail: string) =>
      appendAuditLog({ actor: 'white-hacker', role: 'service', actorType: 'service',
        serviceId: 'white-hacker', serviceKeyId: keyId, action, outcome, detail });

    // Count authenticated service requests before evaluating their owner assertions.
    const counters = new Map<string, number>();
    let reset = 0;
    const guard = requireHeart('devices:read', undefined, (req, res) => {
      res.set('Cache-Control', 'no-store');
      const keyId = req.service!.keyId;
      const now = Date.now();
      if (now >= reset) {
        counters.clear();
        reset = now + 60_000;
      }
      const count = (counters.get(keyId) ?? 0) + 1;
      counters.set(keyId, count);
      if (count <= (command ? 5 : 30)) return true;
      audit(keyId, 'denied', 'Rate limited.');
      res.set('Retry-After', String(Math.ceil((reset - now) / 1000))).status(429).json({ error: 'Rate limited.' });
      return false;
    });

    app.post(prefix + route, guard, track(async (req: AuthenticatedServiceRequest, res) => {
      const keyId = req.service!.keyId;
      const { accountId, deviceId, deviceToken, requestId, commandId, targetDeviceId } = req.body;
      try {
        if (req.originalUrl !== prefix + route || !req.is('application/json') ||
          req.body.version !== version || Object.keys(req.body).length !== allowed.length ||
          !allowed.every(k => Object.hasOwn(req.body, k)) ||
          (command ? req.body.command !== 'verify-device' || !isUuid(commandId) || !isUuid(targetDeviceId)
            : !isUuid(requestId))) {
          throw new LearningRequestError('Invalid request.', 400);
        }
        function authorize() {
          req.recheckOwner!();
          if (!command && !activeKey(keyId, accountId, 'service:status:read')) {
            throw new LearningRequestError('Status permission required.', 403);
          }
        }
        const verify = () => transaction(accountId, client =>
          authenticateDevice(client, { accountId, deviceId, deviceToken, recheck: authorize }));
        authorize();
        await verify();
        authorize();
        if (command) {
          // WHITE HACKER workstation IDs are NOT fx1_devices primary keys.
          const verified = targetDeviceId === req.ownerWorkstationId;
          const reason = verified ? 'Workstation matches the active owner grant.' : 'Target not authorized.';
          audit(keyId, verified ? 'success' : 'denied', reason);
          res.json({ version, commandId, command: 'verify-device', verified,
            outcome: verified ? 'verified' : 'rejected', reason, checkedAt: new Date().toISOString() });
          return;
        }
        const health = await inspect();
        // Never hold the device row lock across network probes.
        await verify();
        authorize();
        audit(keyId, 'success', 'Status read.');
        res.json({ version, requestId, status: health.conversation === 'available' ? 'available' : 'degraded',
          commands: ['verify-device'], checkedAt: new Date().toISOString() });
      } catch (error) {
        let status = error instanceof LearningRequestError ? error.status : 503;
        try {
          audit(keyId, status === 503 ? 'error' : 'denied', 'Request rejected.');
        } catch {
          status = 503;
        }
        res.status(status).json({ error: 'Command Centre request rejected.' });
      }
    }));
  }
}
