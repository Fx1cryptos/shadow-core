import path from 'node:path';

export type StartupMode = 'production' | 'development';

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

export class RestoreAuthorizationHoldError extends Error {
  constructor() { super('Restore authorization hold: independent reconciliation has not been verified.'); }
}

export function resolveStartupConfig(args: string[], env: NodeJS.ProcessEnv) {
  // This hold is supplied by the recovery host, outside the restored database and volume.
  // This build cannot validate reconciliation and offers no override for a declared restore.
  if (env.FX1_AUTH_RESTORE_HOLD !== undefined) {
    throw new RestoreAuthorizationHoldError();
  }
  if (env.VERCEL === '1') {
    throw new Error('This runtime requires a durable single-writer host.');
  }
  const mode = resolveStartupMode(args, env);
  const rawPort = env.PORT ?? '3000';
  if (!/^[1-9][0-9]{0,4}$/.test(rawPort) || Number(rawPort) > 65535) {
    throw new Error('PORT must be a decimal integer from 1 to 65535.');
  }
  return { mode, port: Number(rawPort), host: '127.0.0.1' };
}
