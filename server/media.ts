import { createHash } from 'node:crypto';
import type { Express } from 'express';
import type { createApplicationWork } from './applicationWork.ts';
import { authenticateDevice, isUuid, LearningRequestError, type AccountTransactionRunner } from './learning.ts';
import { activeKey, requireHeart } from './ownerHeart.ts';
import { mediaScopes } from './ownerPolicy.ts';
import type { AuthenticatedServiceRequest } from './serviceAuth.ts';
import { appendAuditLog } from './store.ts';

const hardware = { 'ears:inspect': 'microphone', 'eyes:inspect': 'camera', 'mouth:playback': 'speaker' } as const;
type Scope = typeof mediaScopes[number];

function invalid(): never {
  throw new LearningRequestError('Invalid media.', 400);
}

// Inspect only a bounded, explicitly submitted payload. Never dispatch to hardware or cloud.
function inspect(scope: Scope, encoded: unknown, digest: string) {
  if (scope === 'mouth:playback') return { localPlaybackAuthorized: true };
  if (typeof encoded !== 'string' || encoded.length > 1_400_000) invalid();
  const bytes = Buffer.from(encoded, 'base64');
  if (bytes.toString('base64') !== encoded || createHash('sha256').update(bytes).digest('hex') !== digest) invalid();
  if (scope === 'eyes:inspect') {
    if (bytes.length < 33 || bytes.subarray(0, 16).toString('hex') !== '89504e470d0a1a0a0000000d49484452') invalid();
    const width = bytes.readUInt32BE(16);
    const height = bytes.readUInt32BE(20);
    if (!width || !height || width * height > 40_000_000) invalid();
    return { format: 'png-header', width, height };
  }
  // Canonical mono PCM16 WAV, 16 kHz, up to 30 seconds.
  if (bytes.length <= 44 || bytes.length > 960044 || bytes.length % 2 ||
    bytes.toString('latin1', 0, 4) !== 'RIFF' || bytes.readUInt32LE(4) !== bytes.length - 8 ||
    bytes.toString('latin1', 8, 16) !== 'WAVEfmt ' || bytes.readUInt32LE(16) !== 16 ||
    bytes.readUInt16LE(20) !== 1 || bytes.readUInt16LE(22) !== 1 || bytes.readUInt32LE(24) !== 16000 ||
    bytes.readUInt32LE(28) !== 32000 || bytes.readUInt16LE(32) !== 2 || bytes.readUInt16LE(34) !== 16 ||
    bytes.toString('latin1', 36, 40) !== 'data' || bytes.readUInt32LE(40) !== bytes.length - 44) invalid();
  let peak = 0;
  for (let i = 44; i < bytes.length; i += 2) peak = Math.max(peak, Math.abs(bytes.readInt16LE(i)));
  return { format: 'pcm16', samples: (bytes.length - 44) / 2, peak };
}

export function registerMedia(app: Express, track: ReturnType<typeof createApplicationWork>['track'],
  transaction: AccountTransactionRunner) {
  const endpoint = '/api/integrations/white-hacker/v1/media/';
  const counts = new Map<string, number>();
  let reset = 0;
  for (const scope of mediaScopes) {
    const path = endpoint + scope.replace(':', '/');
    const fields = ['accountId', 'deviceId', 'deviceToken', 'requestId', 'consent', 'contentSha256'];
    if (scope !== 'mouth:playback') fields.push('base64');
    const audit = (key: string, outcome: 'success' | 'denied' | 'error') => appendAuditLog({
      actor: 'white-hacker', role: 'service', actorType: 'service', serviceId: 'white-hacker',
      serviceKeyId: key, action: scope, outcome, detail: 'Local media request.',
    });
    const guard = requireHeart(scope, undefined, (req, res) => {
      res.set('Cache-Control', 'no-store');
      const now = Date.now();
      if (now >= reset) {
        counts.clear();
        reset = now + 60_000;
      }
      const key = req.service!.keyId;
      const count = (counts.get(key) ?? 0) + 1;
      counts.set(key, count);
      if (count <= 10) return true;
      audit(key, 'denied');
      res.set('Retry-After', String(Math.ceil((reset - now) / 1000))).status(429).json({ error: 'Rate limited.' });
      return false;
    });
    app.post(path, guard, track(async (req: AuthenticatedServiceRequest, res) => {
      const key = req.service!.keyId;
      try {
        const { accountId, deviceId, deviceToken, requestId, contentSha256, consent, base64 } = req.body;
        if (req.originalUrl !== path || !req.is('application/json') || Object.keys(req.body).length !== fields.length ||
          !fields.every(k => Object.hasOwn(req.body, k)) || !isUuid(requestId) || consent !== true ||
          typeof contentSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(contentSha256)) invalid();
        const result = await transaction(accountId, async client => {
          await authenticateDevice(client, { accountId, deviceId, deviceToken, recheck: req.recheckOwner });
          const active = activeKey(key, accountId, scope);
          const profile = active?.heart.devices.find(d => d.accountId === accountId && d.deviceId === deviceId &&
            d.ownerId === active.key.ownerId && d.retiredAt === undefined && d.expiresAt > Date.now() &&
            d.scopes.includes(scope))?.profile;
          if (!profile || profile.platform === 'samsung-ue37d6500' || !profile.declared.includes(hardware[scope]))
            throw new LearningRequestError('Media unavailable.', 403);
          return inspect(scope, base64, contentSha256);
        });
        req.recheckOwner!();
        audit(key, 'success');
        res.json({ requestId, contentSha256, ...result });
      } catch (error) {
        let status = error instanceof LearningRequestError ? error.status : 503;
        try { audit(key, status === 503 ? 'error' : 'denied'); } catch { status = 503; }
        res.status(status).json({ error: 'Media request rejected.' });
      }
    }));
  }
}
