import { createHash } from 'node:crypto';
import type { Express } from 'express';
import type { createApplicationWork } from './applicationWork.ts';
import { authenticateDevice, isUuid, LearningRequestError, type AccountTransactionRunner } from './learning.ts';
import { activeKey, requireHeart } from './ownerHeart.ts';
import type { AuthenticatedServiceRequest } from './serviceAuth.ts';
import { appendAuditLog } from './store.ts';
import { EYES_MAX_BYTES, EYES_PROCESS_PATH, EyesRequestError, processEyesImage, type ProcessImage } from './eyesWorker.ts';

const fields = ['accountId', 'deviceId', 'deviceToken', 'requestId', 'consent', 'contentSha256', 'mimeType', 'base64'];
const maxEncoded = 4 * Math.ceil(EYES_MAX_BYTES / 3);
// Include only a small allowance for JSON fields and signed credential.
export const EYES_MAX_JSON_BYTES = maxEncoded + 4096;

export function registerEyesProcessing(app: Express, track: ReturnType<typeof createApplicationWork>['track'],
  transaction: AccountTransactionRunner, processImage: ProcessImage = processEyesImage,
  audit: typeof appendAuditLog = appendAuditLog) {
  let busy = false;
  app.post(EYES_PROCESS_PATH, (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  }, requireHeart('eyes:process'), track(async (req: AuthenticatedServiceRequest, res) => {
    const record = (outcome: 'success' | 'denied' | 'error', detail: string) => audit({
      actor: 'white-hacker', role: 'service', actorType: 'service', serviceId: 'white-hacker',
      serviceKeyId: req.service!.keyId, action: 'eyes:process', outcome, detail,
    });
    let admitted = false;
    const cancel = new AbortController();
    const onClose = () => cancel.abort();
    res.once('close', onClose);
    try {
      const body = req.body;
      if (req.originalUrl !== EYES_PROCESS_PATH || !req.is('application/json') || !body ||
        Object.keys(body).length !== fields.length || !fields.every(k => Object.hasOwn(body, k)) ||
        !isUuid(body.requestId) || body.consent !== true ||
        (body.mimeType !== 'image/png' && body.mimeType !== 'image/jpeg') ||
        typeof body.contentSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(body.contentSha256) ||
        typeof body.base64 !== 'string' || !body.base64.length) {
        throw new LearningRequestError('Invalid image request.', 400);
      }
      const { base64, mimeType, contentSha256, requestId, accountId, deviceId, deviceToken } = body;
      if (base64.length > maxEncoded) throw new LearningRequestError('Image too large.', 413);
      if (busy) {
        res.set('Retry-After', '1');
        throw new EyesRequestError('Image worker is busy.', 429);
      }
      busy = admitted = true;
      const authorize = () => {
        req.recheckOwner!();
        const active = activeKey(req.service!.keyId, accountId, 'eyes:process');
        const profile = active?.heart.devices.find(d => d.accountId === accountId && d.deviceId === deviceId &&
          d.ownerId === active.key.ownerId && d.retiredAt === undefined && d.expiresAt > Date.now() &&
          d.scopes.includes('eyes:process'))?.profile;
        // This is an upload permission. It never authorizes opening a camera.
        if (!profile || profile.platform === 'samsung-ue37d6500') {
          throw new LearningRequestError('Image processing not authorized.', 403);
        }
      };
      const authenticate = () => transaction(accountId, client =>
        authenticateDevice(client, { accountId, deviceId, deviceToken, recheck: authorize }));
      await authenticate();
      authorize();
      if (res.destroyed) return;
      const bytes = Buffer.from(base64, 'base64');
      if (bytes.length > EYES_MAX_BYTES) throw new LearningRequestError('Image too large.', 413);
      if (bytes.toString('base64') !== base64 || createHash('sha256').update(bytes).digest('hex') !== contentSha256) {
        throw new LearningRequestError('Invalid image encoding or digest.', 400);
      }
      record('success', 'Local image processing admitted.');
      const result = await processImage(bytes, mimeType, authorize, cancel.signal);
      // Recheck the SQL credential in a new transaction; no row lock spans decoding.
      if (res.destroyed) return;
      await authenticate();
      authorize();
      if (res.destroyed) return;
      record('success', 'Local image quality measured.');
      res.json({ requestId, contentSha256, format: mimeType, ...result });
    } catch (error) {
      let status = error instanceof LearningRequestError || error instanceof EyesRequestError ? error.status : 503;
      try { record(status >= 500 ? 'error' : 'denied', 'Local image processing did not complete.'); }
      catch { status = 503; }
      if (!res.destroyed) {
        const message = status === 504 ? 'Image processing timed out.' :
          status === 503 ? 'Image processing unavailable.' :
          status === 429 ? 'Image worker is busy.' :
          status === 413 ? 'Image too large.' : 'Image request rejected.';
        res.status(status).json({ error: message });
      }
    } finally {
      res.off('close', onClose);
      if (admitted) busy = false;
    }
  }));
}
