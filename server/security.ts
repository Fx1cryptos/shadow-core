import {strictRuntime} from './runtime.ts';
import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';
import type { OperatorUser, UserRole } from '../src/types/fx1.ts';
import { assertStrongProductionSessionSecret } from './startupConfig.ts';
import { appendAuditLog, loadState, updateState } from './store.ts';

const SESSION_SECRET =
  process.env.FX1_SESSION_SECRET || (strictRuntime ? '' : crypto.randomBytes(32).toString('hex'));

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
  const sid=crypto.randomUUID();
  updateState(s=>{
    s.authSessions=(s.authSessions ?? []).filter(r=>r.expires>Date.now());
    s.authSessions.push({id:sid,subject:user.id,expires:exp,touched:Date.now(),revoked:false});
  });
  const payloadObj = { sid,
    sub: user.id,
    username: user.username,
    role: user.role,
    exp,
    jti: crypto.randomUUID(),
  };
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update('fx1-session-v2:').update(payload)
    .digest('base64url');
  const token = `${payload}.${sig}`;
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  updateState((draft) => {
    const now = Date.now();
    draft.sessions = draft.sessions.filter((session) => Date.parse(session.expiresAt) > now);
    draft.sessions.push({ tokenHash, operatorId: user.id, expiresAt: new Date(exp).toISOString() });
  });
  return { token, expiresAt: new Date(exp).toISOString() };
}

export function verifySessionToken(token: string): OperatorUser | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update('fx1-session-v2:').update(payload)
    .digest('base64url');
  if (!constantTimeStringEqual(sig, expectedSig)) return null;

  let decoded: { sid: string; sub: string; username: string; exp: number };
  try { decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')); }
  catch { return null; }
  const now = Date.now();
  if (!decoded || typeof decoded.sid !== 'string' || typeof decoded.sub !== 'string' ||
      !Number.isFinite(decoded.exp) || now >= decoded.exp) return null;

  // Store failures are service failures, not an invalid-cookie result.
  const state = loadState();
  const record = state.authSessions?.find(r => r.id === decoded.sid && r.subject === decoded.sub);
  if (!record || record.revoked || record.expires <= now || now - record.touched >= 30 * 60_000) return null;
  const op = decoded.sub === 'env-admin' ? undefined : state.operators.find(o => o.id === decoded.sub);
  if (decoded.sub !== 'env-admin' && (!op || op.disabled)) return null;
  if (now - record.touched >= 60_000) {
    updateState(s => { s.authSessions!.find(r => r.id === decoded.sid)!.touched = now; });
  }
  if (!op) {
    return { id: 'env-admin', username: decoded.username, role: 'admin', createdAt: new Date(0).toISOString() };
  }
  return { id: op.id, username: op.username, role: op.role, createdAt: op.createdAt, lastLoginAt: op.lastLoginAt };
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

export function requestToken(req:Request):string {
  if(req.headers.authorization) return req.headers.authorization.match(/^Bearer (.+)$/)?.[1] ?? '';
  return req.headers.cookie?.match(/(?:^|; )__Host-fx1=([^;]+)/)?.[1] ?? '';
}
export function requireAuth(roles?: UserRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    const token=requestToken(req);
    if (!req.headers.authorization && !['GET','HEAD'].includes(req.method) && req.get('X-FX1-Client')!=='studio') {
      res.sendStatus(403); return;
    }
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
    next();
  };
}

const DUMMY_HASH=hashPassword(crypto.randomUUID());
export async function authenticateOperatorCredentials(
  username: string,
  password: string
): Promise<OperatorUser | null> {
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
  const [salt,stored]=(found?.passwordHash ?? DUMMY_HASH).split(':');
  const actual=await new Promise<Buffer>((resolve,reject)=>crypto.scrypt(password,salt,64,(e,key)=>e?reject(e):resolve(key)));
  const expected=Buffer.from(stored,'hex');
  const valid=actual.length===expected.length && crypto.timingSafeEqual(actual,expected);
  if(found && loadState().operators.find(o=>o.id===found.id)?.disabled) return null;
  if (!found || found.disabled || !valid) return null;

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
