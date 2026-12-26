import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';
import type { OperatorUser, UserRole } from '../src/types/fx1.ts';
import { assertStrongProductionSessionSecret } from './startupConfig.ts';
import { appendAuditLog, loadState, updateState } from './store.ts';

const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 10;
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

function getSessionSecret(): string {
  const configured = process.env.FX1_SESSION_SECRET?.trim();
  if (process.env.NODE_ENV === 'production') {
    assertStrongProductionSessionSecret(configured);
  }
  if (configured) return configured;
  return process.env.FX1_SESSION_SECRET_DEV ||= crypto.randomBytes(32).toString('hex');
}

export function assertSessionSecretConfigured(): void {
  // Check presence without logging or returning the secret.
  getSessionSecret();
}

export function consumeAuthAttempt(key: string, now = Date.now()): boolean {
  const current = loginAttempts.get(key);
  if (!current || current.resetAt <= now) {
    loginAttempts.set(key, { count: 1, resetAt: now + LOGIN_WINDOW_MS });
    if (loginAttempts.size > 10_000) {
      for (const [entryKey, entry] of loginAttempts) {
        if (entry.resetAt <= now) loginAttempts.delete(entryKey);
      }
    }
    return true;
  }
  if (current.count >= LOGIN_MAX_ATTEMPTS) return false;
  current.count += 1;
  return true;
}

export function clearAuthAttempts(key: string): void {
  loginAttempts.delete(key);
}

export interface AuthenticatedRequest extends Request {
  operator?: OperatorUser;
  sessionId?: string;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, originalHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const original = Buffer.from(originalHex, 'hex');
  if (derived.length !== original.length) return false;
  return crypto.timingSafeEqual(derived, original);
}

export function hashWorkerToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export function constantTimeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function signSessionToken(user: OperatorUser): { token: string; expiresAt: string } {
  const exp = Date.now() + SESSION_TTL_MS;
  const payloadObj = {
    sub: user.id,
    username: user.username,
    role: user.role,
    exp,
    jti: crypto.randomUUID(),
  };
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(payload)
    .digest('base64url');
  const token = `${payload}.${sig}`;
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  updateState((draft) => {
    const now = Date.now();
    draft.sessions = draft.sessions.filter((session) => Date.parse(session.expiresAt) > now);
    draft.sessions.push({ id: payloadObj.jti, tokenHash, operatorId: user.id, expiresAt: new Date(exp).toISOString() });
  });
  return { token, expiresAt: new Date(exp).toISOString() };
}

export function verifySessionToken(token: string): OperatorUser | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  let expectedSig: string;
  try {
    expectedSig = crypto.createHmac('sha256', getSessionSecret()).update(payload).digest('base64url');
  } catch {
    return null;
  }
  if (!constantTimeStringEqual(sig, expectedSig)) return null;

  try {
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      sub: string;
      username: string;
      role: UserRole;
      exp: number;
      jti: string;
    };
    if (!decoded.exp || Date.now() >= decoded.exp || !decoded.jti) return null;
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const session = loadState().sessions.find((entry) => entry.tokenHash === tokenHash);
    if (!session || session.id !== decoded.jti || session.operatorId !== decoded.sub || !(Date.parse(session.expiresAt) > Date.now())) return null;
    if (decoded.sub === 'env-admin') {
      if (!process.env.FX1_ADMIN_PASSCODE?.trim()) return null;
      return {
        id: 'env-admin',
        username: decoded.username,
        role: 'admin',
        createdAt: new Date(0).toISOString(),
      };
    }
    const state = loadState();
    const op = state.operators.find((o) => o.id === decoded.sub);
    if (!op) return null;
    return {
      id: op.id,
      username: op.username,
      role: op.role,
      createdAt: op.createdAt,
      lastLoginAt: op.lastLoginAt,
      authorizedSites: op.authorizedSites || [],
    };
  } catch {
    return null;
  }
}

export function revokeSessionToken(token: string): boolean {
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  let revoked = false;
  updateState((draft) => {
    const before = draft.sessions.length;
    draft.sessions = draft.sessions.filter((session) => session.tokenHash !== tokenHash);
    revoked = draft.sessions.length !== before;
  });
  return revoked;
}

export function revokeOperatorSessions(operatorId: string): number {
  let revoked = 0;
  updateState((draft) => {
    const before = draft.sessions.length;
    draft.sessions = draft.sessions.filter((session) => session.operatorId !== operatorId);
    revoked = before - draft.sessions.length;
  });
  return revoked;
}

export function isAuthConfigured(): {
  hasEnvPasscode: boolean;
  hasClaimedAdmin: boolean;
  needsSetup: boolean;
} {
  const hasEnvPasscode = Boolean(process.env.FX1_ADMIN_PASSCODE && process.env.FX1_ADMIN_PASSCODE.trim().length > 0);
  const state = loadState();
  const hasClaimedAdmin = state.operators.some((o) => o.role === 'admin');
  return {
    hasEnvPasscode,
    hasClaimedAdmin,
    needsSetup: !hasEnvPasscode && !hasClaimedAdmin,
  };
}

export function requireAuth(roles?: UserRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }
    const token = authHeader.slice(7).trim();
    const user = verifySessionToken(token);
    if (!user) {
      res.status(401).json({ error: 'Session invalid or expired' });
      return;
    }
    if (roles && roles.length > 0 && !roles.includes(user.role)) {
      appendAuditLog({
        actor: user.username,
        role: user.role,
        action: `access:${req.method}:${req.path}`,
        outcome: 'denied',
        detail: `Role ${user.role} lacks required permission (${roles.join(', ')})`,
      });
      res.status(403).json({ error: 'Insufficient role permissions' });
      return;
    }
    req.operator = user;
    const hash = crypto.createHash('sha256').update(token).digest('hex');
    req.sessionId = loadState().sessions.find((session) =>
      session.tokenHash === hash && session.operatorId === user.id
    )?.id;
    next();
  };
}

export function authenticateOperatorCredentials(
  username: string,
  password: string
): OperatorUser | null {
  const cleanUser = username.trim().toLowerCase();
  const envPass = process.env.FX1_ADMIN_PASSCODE?.trim();
  if (envPass && envPass.length > 0 && (cleanUser === 'admin' || cleanUser === 'operator')) {
    if (constantTimeStringEqual(password, envPass)) {
      return {
        id: 'env-admin',
        username: cleanUser,
        role: 'admin',
        createdAt: new Date().toISOString(),
        lastLoginAt: new Date().toISOString(),
      };
    }
  }

  const state = loadState();
  const found = state.operators.find((o) => o.username.toLowerCase() === cleanUser);
  if (!found) return null;
  if (!verifyPassword(password, found.passwordHash)) return null;

  updateState((draft) => {
    const target = draft.operators.find((o) => o.id === found.id);
    if (target) {
      target.lastLoginAt = new Date().toISOString();
    }
  });

  return {
    id: found.id,
    username: found.username,
    role: found.role,
    createdAt: found.createdAt,
    lastLoginAt: new Date().toISOString(),
      authorizedSites: found.authorizedSites || [],
  };
}
