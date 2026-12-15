import path from 'node:path';

export type StartupMode = 'production' | 'development';

export function resolveListenHost(mode: StartupMode): '127.0.0.1' | '0.0.0.0' {
  // Production must stay behind a local TLS-terminating proxy or private ingress.
  // Keep this policy explicit so container convenience cannot widen the listener.
  return mode === 'production' ? '127.0.0.1' : '0.0.0.0';
}

export function assertStrongProductionSessionSecret(secret: string | undefined): void {
  const normalized = secret?.trim() || '';
  if (Buffer.byteLength(normalized, 'utf8') < 32) {
    throw new Error('FX1_SESSION_SECRET must contain at least 32 bytes in production.');
  }
}

export function resolveStartupMode(args: string[], env: NodeJS.ProcessEnv): StartupMode {
  const modeArgs = args.filter((arg) => arg.startsWith('--start-mode='));
  if (modeArgs.length !== 1) {
    throw new Error('An explicit --start-mode=production or --start-mode=development is required.');
  }

  const requestedMode = modeArgs[0].slice('--start-mode='.length);
  if (requestedMode !== 'production' && requestedMode !== 'development') {
    throw new Error('Invalid startup mode. Use production or development.');
  }

  if (requestedMode === 'production') {
    if (env.NODE_ENV !== 'production') {
      throw new Error('Production startup requires NODE_ENV=production.');
    }
    assertStrongProductionSessionSecret(env.FX1_SESSION_SECRET);
    const dataDirectory = env.FX1_DATA_DIR?.trim() || '';
    if (!dataDirectory || !path.isAbsolute(dataDirectory)) {
      throw new Error('FX1_DATA_DIR must be an absolute path on a durable local volume in production.');
    }
    return 'production';
  }

  if (env.NODE_ENV && env.NODE_ENV !== 'development') {
    throw new Error('Development startup requires NODE_ENV to be unset or development.');
  }
  return 'development';
}
