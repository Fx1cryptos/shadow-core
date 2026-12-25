import type { Express } from 'express';
import type { createApplicationWork } from './applicationWork.ts';
import { engineHealth } from './engineCapabilities.ts';
import { authenticateDevice, LearningRequestError, type AccountTransactionRunner } from './learning.ts';
import { activeKey, requireHeart } from './ownerHeart.ts';
import type { AuthenticatedServiceRequest } from './serviceAuth.ts';
import { appendAuditLog, readAuditLogs } from './store.ts';

const prefix = '/api/integrations/white-hacker/v1/command-centre/';
const fields = ['accountId', 'deviceId', 'deviceToken'];

export function registerCommandCentre(app: Express, track: ReturnType<typeof createApplicationWork>['track'],
  transaction: AccountTransactionRunner, inspect = engineHealth) {
  // One process owns HEART state. Only authenticated keys can allocate counters.
  for (const route of ['status', 'commands'] as const) {
    const counters = new Map<string, number>();
    let reset = 0;
    const command = route === 'commands';
    const action = command ? 'centre:verify-device' : 'centre:status';
    app.post(prefix + route, requireHeart('devices:read'), track(async (req: AuthenticatedServiceRequest, res) => {
      res.set('Cache-Control', 'no-store');
      const keyId = req.service!.keyId;
      const { accountId, deviceId, deviceToken } = req.body;
      const audit = (outcome: 'success' | 'denied' | 'error', detail: string) =>
        appendAuditLog({ actor: 'white-hacker', role: 'service', actorType: 'service',
          serviceId: 'white-hacker', serviceKeyId: keyId, action, outcome, detail });
      try {
        const now = Date.now();
        if (now >= reset) {
          counters.clear();
          reset = now + 60_000;
        }
        const count = (counters.get(keyId) ?? 0) + 1;
        counters.set(keyId, count);
        if (count > (command ? 5 : 30)) {
          audit('denied', 'Rate limited.');
          res.set('Retry-After', String(Math.ceil((reset - now) / 1000))).status(429).json({ error: 'Rate limited.' });
          return;
        }
        if (req.originalUrl !== prefix + route || !req.is('application/json') ||
          Object.keys(req.body).some(k => !fields.includes(k) && !(command && k === 'command')) ||
          (command && req.body.command !== 'verify-device')) {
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
        await verify();
        if (command) {
          authorize();
          audit('success', 'Credential verified.');
          res.json({ command: 'verify-device', verified: true });
          return;
        }
        const health = await inspect();
        // Never hold the device row lock across network probes.
        await verify();
        authorize();
        // Provisioned key IDs are unique and cannot be reassigned to another account.
        const recent = readAuditLogs(500).filter(e => e.actorType === 'service' &&
          e.serviceId === 'white-hacker' && e.serviceKeyId === keyId &&
          ['centre:verify-device', 'centre:status', 'heart:devices:read', 'heart:brain:query',
            'device:capabilities', 'owner:session:revoke'].includes(e.action))
          .slice(0, 10).map(({ timestamp, action, outcome }) => ({ timestamp, action, outcome }));
        authorize();
        audit('success', 'Status read.');
        res.json({
          overall: health.conversation === 'available' ? 'ready' : 'degraded',
          mind: health.memory, brain: health.conversation, providers: health.providers,
          heart: 'authorized', device: { enrolled: true, authorized: true },
          whiteHacker: 'authenticated', ear: 'unverified', eyes: 'unverified',
          mouth: 'unverified', sentinel: 'unverified', recent,
        });
      } catch (error) {
        const status = error instanceof LearningRequestError ? error.status : 503;
        audit(status === 503 ? 'error' : 'denied', 'Request rejected.');
        res.status(status).json({ error: 'Command Centre request rejected.' });
      }
    }));
  }
}
