import { securityReports } from '../securityTools/routes.ts';
import { windowLimit } from '../workstationLimit.ts';
import { spawn } from 'node:child_process';
import express, { type ErrorRequestHandler } from 'express';
import { accountOwner } from '../ownerPolicy.ts';
import { requireAuth, verifySessionToken, type AuthenticatedRequest } from '../security.ts';
import { appendAuditLog } from '../store.ts';
import type { createApplicationWork } from '../applicationWork.ts';

const maxImage = 4 * 1024 * 1024;

export function parseInventory(body: unknown) {
  if (!body || typeof body !== 'object' || !('networks' in body) ||
    !Array.isArray(body.networks) || body.networks.length > 256) return;
  if ('error' in body && body.error != null) return;
  const isText = (v: unknown, max: number): v is string =>
    typeof v === 'string' && v.length <= max && !/\p{C}/u.test(v);
  const inRange = (v: unknown, min: number, max: number) =>
    v === null || (typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max);
  const networks = [];
  for (const n of body.networks) {
    if (!n || !isText(n.ssid, 128) || !isText(n.bssid, 17) || !/^(?:[A-F\d]{2}:){5}[A-F\d]{2}$/i.test(n.bssid) ||
      !isText(n.encryption, 80) || !inRange(n.channel, 1, 233) ||
      !['dBm', 'percent'].includes(n.signal_unit) ||
      !inRange(n.signal, n.signal_unit === 'dBm' ? -127 : 0, n.signal_unit === 'dBm' ? 0 : 100)) return;
    const { ssid, bssid, channel, encryption, signal, signal_unit } = n;
    networks.push({ ssid, bssid, channel, encryption, signal, signal_unit });
  }
  return { networks, count: networks.length, verified: false };
}

type ScreenResult = { text: string; confidence: number | null };

function readScreen(image: Buffer, signal: AbortSignal): Promise<ScreenResult> {
  return new Promise((resolve, reject) => {
    const fail = () => reject(new Error('OCR unavailable. Check workstation Python, Pillow and Tesseract.'));
    // This process receives only the uploaded bytes. No request value becomes a command or path.
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) =>
      /^(PATH|PATHEXT|SYSTEMROOT|WINDIR|TEMP|TMP|TMPDIR|LANG|LC_ALL|TESSDATA_PREFIX)$/i.test(k)));
    const python = process.env.SHADOWCORE_PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
    if (/[\x00-\x1f]/.test(python) || python.trim() !== python) return fail();
    const child = spawn(python,
      ['-B', '-m', 'shadow_core.tools.screentool', 'stdin'],
      { stdio: ['pipe', 'pipe', 'ignore'], env, shell: false, windowsHide: true, signal, timeout: 18_000 });
    let output = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      output += chunk;
      if (output.length > 200_000) {
        child.kill();
        fail();
      }
    });
    child.stdin.on('error', fail);
    child.on('error', fail);
    child.on('close', code => {
      if (code !== 0) return fail();
      try {
        const data = JSON.parse(output);
        if (typeof data.text !== 'string' || data.text.length > 14_000 || /\p{N}/u.test(data.text) ||
            data.sensitive_data_redacted !== true || data.error !== null ||
            !(data.confidence === null || (typeof data.confidence === 'number' &&
              data.confidence >= 0 && data.confidence <= 1))) return fail();
        resolve({ text: data.text, confidence: data.confidence });
      } catch { fail(); }
    });
    child.stdin.end(image);
  });
}

export function shadowToolsRouter(options: {
  track: ReturnType<typeof createApplicationWork>['track'];
  workstationAccount?: string;
  ocr?: typeof readScreen;
}) {
  const router = express.Router();
  const { track, workstationAccount, ocr = readScreen } = options;
  const operatorLimit = windowLimit(6);
  const workstationLimit = windowLimit(24);
  let busy = false;
  router.use((_req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
  router.use(requireAuth());

  function audit(req: AuthenticatedRequest, operation: string, outcome: 'allowed' | 'denied' | 'error') {
    appendAuditLog({ actor: req.operator!.id, role: req.operator!.role, action: 'shadowtools:' + operation,
      outcome, detail: 'Workstation tool request.' });
  }

  router.use((req: AuthenticatedRequest, res, next) => {
    // Keep client-controlled paths out of role-denial audit records.
    if (!['admin', 'analyst'].includes(req.operator!.role)) {
      audit(req, 'access', 'denied');
      res.status(403).json({ error: 'Insufficient role permissions' });
      return;
    }
    if (!operatorLimit(req.operator!.id) || !workstationLimit('all')) {
      audit(req, 'limit', 'denied');
      res.set('Retry-After', '60').status(429).json({ error: 'Tool rate limit reached.' });
      return;
    }
    next();
  });

  router.use('/security-reports', securityReports(audit));

  router.post('/wifitool/inventory', express.json({ limit: '160kb', inflate: false }), (req, res) => {
    const operator = (req as AuthenticatedRequest).operator!;
    const current = verifySessionToken(req.headers.authorization!.slice(7).trim());
    if (current?.id !== operator.id || current.role !== operator.role) {
      audit(req as AuthenticatedRequest, 'wifi-import', 'denied');
      return res.status(403).json({ error: 'Session no longer authorized.' });
    }
    const report = parseInventory(req.body);
    if (!report) return res.status(400).json({ error: 'Invalid Wi-Fi inventory report.' });
    audit(req as AuthenticatedRequest, 'wifi-import', 'allowed');
    res.json(report);
  });

  router.post('/screentool/image', (req: AuthenticatedRequest, res, next) => {
    if (req.operator!.role !== 'admin' ||
        (workstationAccount !== undefined && !accountOwner(workstationAccount, req.operator!.id))) {
      audit(req, 'ocr', 'denied');
      res.status(403).json({ error: 'Workstation owner authorization required.' });
      return;
    }
    if (req.get('X-FX1-OCR-Consent') !== 'yes' || !req.is('application/octet-stream')) {
      audit(req, 'ocr-consent', 'denied');
      res.status(400).json({ error: 'Upload image bytes with explicit OCR consent.' });
      return;
    }
    next();
  }, express.raw({ type: 'application/octet-stream', limit: maxImage, inflate: false }),
  track(async (req: AuthenticatedRequest, res) => {
    if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
      res.status(400).json({ error: 'Image bytes are required.' });
      return;
    }
    const stillOwner = () => {
      const who = verifySessionToken(req.headers.authorization!.slice(7).trim());
      return who?.id === req.operator!.id && who.role === 'admin' &&
        (workstationAccount === undefined || accountOwner(workstationAccount, who.id));
    };
    if (!stillOwner()) {
      audit(req, 'ocr', 'denied');
      res.status(403).json({ error: 'Workstation owner authorization required.' });
      return;
    }
    if (busy) {
      res.status(429).json({ error: 'The screen reader is busy.' });
      return;
    }
    audit(req, 'ocr', 'allowed');
    busy = true;
    const controller = new AbortController();
    const disconnected = () => controller.abort();
    res.once('close', disconnected);
    try {
      const report = await ocr(req.body, controller.signal);
      if (controller.signal.aborted) return;
      if (!stillOwner()) {
        audit(req, 'ocr-result', 'denied');
        res.status(403).json({ error: 'Workstation owner authorization required.' });
        return;
      }
      res.json(report);
    } catch {
      if (!controller.signal.aborted) {
        audit(req, 'ocr', 'error');
        res.status(422).json({ error: 'OCR failed. Check the image and workstation OCR setup.' });
      }
    } finally {
      busy = false;
      res.off('close', disconnected);
    }
  }));

  const bodyError: ErrorRequestHandler = (err, _req, res, next) => {
    if (!['entity.too.large', 'entity.parse.failed', 'encoding.unsupported'].includes(err?.type)) return next(err);
    res.status(err.type === 'entity.too.large' ? 413 : 400).json({ error: 'Invalid or oversized tool request.' });
  };
  router.use(bodyError);
  return router;
}
