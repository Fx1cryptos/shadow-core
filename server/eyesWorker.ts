import { spawn } from 'node:child_process';
import path from 'node:path';

export const EYES_MAX_BYTES = 1024 * 1024;
export const EYES_MAX_PIXELS = 4_000_000;
export const EYES_PROCESS_PATH = '/api/integrations/white-hacker/v1/media/eyes/process';
export type EyesMime = 'image/png' | 'image/jpeg';
export class EyesRequestError extends Error {
  constructor(message: string, readonly status: 400 | 413 | 429 | 503 | 504) { super(message); }
}
export interface ImageQuality {
  width: number;
  height: number;
  quality: { meanBrightness: number; darkFraction: number; brightFraction: number; laplacianVariance: number };
}

export function eyesPython(): string | undefined {
  const executable = process.env.FX1_EYES_PYTHON;
  return executable && path.isAbsolute(executable) ? executable : undefined;
}

function parseResult(output: string): ImageQuality {
  const result = JSON.parse(output) as ImageQuality;
  const { width, height, quality } = result;
  const inRange = (n: number, max: number) => Number.isFinite(n) && n >= 0 && n <= max;
  if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height) ||
    width < 1 || height < 1 || width * height > EYES_MAX_PIXELS ||
    !quality || !inRange(quality.meanBrightness, 255) || !inRange(quality.darkFraction, 1) ||
    !inRange(quality.brightFraction, 1) || !inRange(quality.laplacianVariance, 1_100_000)) {
    throw new Error('Unexpected worker result.');
  }
  const { meanBrightness, darkFraction, brightFraction, laplacianVariance } = quality;
  return { width, height, quality: { meanBrightness, darkFraction, brightFraction, laplacianVariance } };
}

export type ProcessImage = (bytes: Buffer, mime: EyesMime, recheck: () => void, signal: AbortSignal) => Promise<ImageQuality>;

export function createEyesWorker(configuration: () => { executable: string; args: string[] } | undefined,
  timeoutMs = 2000): ProcessImage {
  return async (bytes, mime, recheck, signal) => {
    const config = configuration();
    const unavailable = () => new EyesRequestError('Image processing unavailable.', 503);
    if (!config || signal.aborted) throw unavailable();
    recheck();
    return new Promise((resolve, reject) => {
      // Do not inherit provider keys, database URLs or session secrets.
      const env = process.platform === 'win32' ? { SystemRoot: process.env.SystemRoot } : {};
      const child = spawn(config.executable, [...config.args, mime], {
        env, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, shell: false,
      });
      let output = '';
      let diagnostics = false;
      let failure: { error: unknown } | undefined;
      function stop(error: unknown) {
        if (failure) return;
        failure = { error };
        // Keep the admission slot occupied until the child actually closes.
        child.kill('SIGKILL');
      }
      const abort = () => stop(unavailable());
      const timer = setTimeout(() => stop(new EyesRequestError('Image processing timed out.', 504)), timeoutMs);
      const heart = setInterval(() => {
        if (failure) return;
        try { recheck(); } catch (error) { stop(error); }
      }, 100);
      signal.addEventListener('abort', abort, { once: true });
      if (signal.aborted) abort();
      child.once('error', abort);
      child.stderr.on('data', () => { diagnostics = true; });
      child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
        if (failure) return;
        if (output.length + chunk.length > 2048) abort();
        else output += chunk;
      });
      child.stdin.on('error', (error: NodeJS.ErrnoException) => {
        // A worker that rejects a payload early may close stdin before consuming it.
        if (error.code !== 'EPIPE' && error.code !== 'ERR_STREAM_DESTROYED') abort();
      });
      child.once('close', (code) => {
        clearInterval(heart);
        clearTimeout(timer);
        signal.removeEventListener('abort', abort);
        if (failure) return reject(failure.error);
        if (code === 2 || (code === 0 && diagnostics)) {
          return reject(new EyesRequestError('Invalid or unsupported image.', 400));
        }
        if (code !== 0) return reject(unavailable());
        try { resolve(parseResult(output)); } catch { reject(unavailable()); }
      });
      child.stdin.end(bytes);
    });
  };
}

export const processEyesImage = createEyesWorker(() => {
  const executable = eyesPython();
  return executable ? { executable, args: ['-I', '-B', path.resolve('tools/eyes/worker.py')] } : undefined;
});
