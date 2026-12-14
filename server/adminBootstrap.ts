import crypto from 'node:crypto';
import type { OperatorUser } from '../src/types/fx1.ts';
import { constantTimeStringEqual, hashPassword } from './security.ts';
import { createInitialAdmin } from './store.ts';

type BootstrapResult =
  | { status: 201; user: OperatorUser }
  | { status: 400 | 401 | 409 | 503; error: string };

export function bootstrapInitialAdmin(
  input: { username?: unknown; password?: unknown; bootstrapToken?: unknown },
  configuredToken = process.env.FX1_ADMIN_BOOTSTRAP_TOKEN
): BootstrapResult {
  const expectedToken = configuredToken?.trim() || '';
  if (Buffer.byteLength(expectedToken, 'utf8') < 32) {
    return { status: 503, error: 'Initial administrator bootstrap is not configured.' };
  }

  const suppliedToken = typeof input.bootstrapToken === 'string' ? input.bootstrapToken : '';
  if (!constantTimeStringEqual(suppliedToken, expectedToken)) {
    return { status: 401, error: 'Bootstrap authorization is invalid.' };
  }

  const username = typeof input.username === 'string' ? input.username.trim().toLowerCase() : '';
  const password = typeof input.password === 'string' ? input.password : '';
  if (username.length < 2 || password.length < 8) {
    return { status: 400, error: 'Username (>=2 chars) and password (>=8 chars) are required.' };
  }

  const now = new Date().toISOString();
  const admin = {
    id: crypto.randomUUID(),
    username,
    role: 'admin' as const,
    passwordHash: hashPassword(password),
    createdAt: now,
    lastLoginAt: now,
    authorizedSites: [],
  };
  if (!createInitialAdmin(admin)) {
    return { status: 409, error: 'Initial administrator is already configured.' };
  }

  const { passwordHash: _omit, ...user } = admin;
  return { status: 201, user };
}
