import type { Express } from 'express';
import type { PoolClient } from 'pg';
import type { createApplicationWork } from './applicationWork.ts';
import { engineHealth } from './engineCapabilities.ts';
import { authenticateDevice, isUuid, LearningRequestError, type AccountTransactionRunner } from './learning.ts';
import { activeKey, requireHeart } from './ownerHeart.ts';
import type { AuthenticatedServiceRequest } from './serviceAuth.ts';
import { revoked } from './ownerPolicy.ts';
import { appendAuditLog, readAuditLogs } from './store.ts';

const prefix = '/api/integrations/white-hacker/v1/command-centre/';
const version = 'FX1-COMMAND-CENTRE-V1';
const fields = ['version', 'accountId', 'deviceId', 'deviceToken'];

// A workstation UUID identifies a grant, never a database device by itself.
function resolveTarget(keyId: string, accountId: string, workstationId: string) {
  const active = activeKey(keyId, accountId, 'devices:read');
  if (!active) return;
  const { key, heart } = active;
  const now = Date.now();
  const ids = new Set(heart.grants.filter(g =>
    g.keyId === keyId && g.accountId === accountId && g.ownerId === key.ownerId &&
    g.workstationId === workstationId && g.approvedAt <= now && g.expiresAt > now &&
    g.scopes.includes('devices:read') && !revoked(heart, g)).map(g => g.deviceId));
  const matches = heart.devices.filter(d => ids.has(d.deviceId) && d.accountId === accountId &&
    d.ownerId === key.ownerId && d.retiredAt === undefined && d.expiresAt > now &&
    d.scopes.includes('devices:read'));
  return matches.length === 1 ? matches[0].deviceId : undefined;
}

// Use an account-scoped row lock to order the verification decision against
// credential revocation. The caller must hold a transaction until it decides.
export async function lockActiveCommandTarget(client: Pick<PoolClient, 'query'>, accountId: string, target: string) {
  const result = await client.query(
    'SELECT revoked_at FROM fx1_devices WHERE account_id = $1 AND device_id = $2 FOR SHARE',
    [accountId, target]);
  return result.rows[0]?.revoked_at === null;
}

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
        // PR #19 binds its revision to the URL. Never downgrade a partial V1 envelope.
        const deploymentOnly = !Object.hasOwn(req.body, 'version');
        const schema = deploymentOnly ? ['accountId', 'deviceId', 'deviceToken', ...(command ? ['command'] : [])] : allowed;
        if (req.originalUrl !== prefix + route || !req.is('application/json') ||
          Object.keys(req.body).length !== schema.length || !schema.every(k => Object.hasOwn(req.body, k)) ||
          (command && req.body.command !== 'verify-device') ||
          (!deploymentOnly && (req.body.version !== version ||
            (command ? !isUuid(commandId) || !isUuid(targetDeviceId) : !isUuid(requestId))))) {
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
          if (deploymentOnly) {
            audit(keyId, 'success', 'Calling credential verified.');
            res.json({ command: 'verify-device', verified: true });
            return;
          }
          const target = resolveTarget(keyId, accountId, targetDeviceId);
          const decision = target ? await transaction(accountId, async client => {
            await authenticateDevice(client, { accountId, deviceId, deviceToken, recheck: authorize });
            const active = await lockActiveCommandTarget(client, accountId, target);
            authorize();
            // Decide while the target lock is held. A later revocation does not
            // retroactively change this snapshot or create a reusable grant.
            return { verified: active && target === resolveTarget(keyId, accountId, targetDeviceId),
              checkedAt: new Date().toISOString() };
          }) : { verified: false, checkedAt: new Date().toISOString() };
          authorize();
          const verified = decision.verified && target === resolveTarget(keyId, accountId, targetDeviceId);
          const reason = verified ? 'Workstation matches the active owner grant.' : 'Target not authorized.';
          audit(keyId, verified ? 'success' : 'denied', reason);
          res.json({ version, commandId, command: 'verify-device', verified,
            outcome: verified ? 'verified' : 'rejected', reason, checkedAt: decision.checkedAt });
          return;
        }
        const health = await inspect();
        // Never hold the device row lock across network probes.
        await verify();
        authorize();
        if (deploymentOnly) {
          const recent = readAuditLogs(500).filter(e => e.actorType === 'service' &&
            e.serviceId === 'white-hacker' && e.serviceKeyId === keyId &&
            ['centre:verify-device', 'centre:status', 'heart:devices:read', 'heart:brain:query',
              'device:capabilities', 'owner:session:revoke'].includes(e.action))
            .slice(0, 10).map(({ timestamp, action, outcome }) => ({ timestamp, action, outcome }));
          authorize();
          audit(keyId, 'success', 'Status read.');
          res.json({
            overall: health.conversation === 'available' ? 'ready' : 'degraded',
            mind: health.memory, brain: health.conversation, providers: health.providers,
            heart: 'authorized', device: { enrolled: true, authorized: true },
            whiteHacker: 'authenticated', ear: 'unverified', eyes: 'unverified',
            mouth: 'unverified', sentinel: 'unverified', recent,
          });
          return;
        }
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
