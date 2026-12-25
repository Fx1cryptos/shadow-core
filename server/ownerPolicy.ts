import type { ServicePermission } from './store.ts';

export const VERSION = 'FX1-OWNER-SESSION-V1';
export const scopes = ['brain:query', 'learning:read', 'learning:write', 'learning:review',
  'feedback:write', 'observations:write', 'devices:manage'] as const;
export const session = (x: unknown): x is string => typeof x === 'string' && /^[a-f0-9]{24}$/.test(x);
export const workstation = (x: unknown): x is string =>
  typeof x === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/.test(x);
const account = (x: unknown): x is string => typeof x === 'string' && /^fx1_[a-f0-9]{64}$/.test(x);
export const device = (x: unknown): x is string =>
  typeof x === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(x);

export function accountOwner(id: unknown, owner: unknown): boolean {
  if (!account(id) || typeof owner !== 'string' || !owner) return false;
  try {
    return JSON.parse(process.env.FX1_HEART_ACCOUNT_OWNERS || '{}')[id] === owner;
  } catch { return false; }
}

interface Binding {
  accountId: string;
  ownerId: string;
  deviceId: string;
  expiresAt: number;
  scopes: ServicePermission[];
}
export interface Grant extends Binding {
  sessionRef: string;
  workstationId: string;
  rememberedDeviceId: string | null;
  keyId: string;
  approvedAt: number;
}
export interface Challenge extends Binding {
  keyId: string;
  challenge: string;
  deadline: number;
  publicKeyPem: string;
}
interface Revocation {
  version: typeof VERSION;
  subjectType: 'owner_session' | 'remembered_device' | 'device';
  accountId: string;
  sessionRef: string | null;
  deviceId: string | null;
  reason: string;
  revokedAt: string;
  idempotencyKey: string;
}
export interface HeartState {
  challenges: Challenge[];
  devices: Binding[];
  grants: Grant[];
  revocations: { record: Revocation; acceptedAt: number; keyId: string; ownerId: string }[];
}

export function validRevocation(r: any): r is Revocation {
  if (!r || Object.keys(r).length !== 8 || r.version !== VERSION || !account(r.accountId) ||
    typeof r.reason !== 'string' || !/^[a-zA-Z0-9_.:-]{1,100}$/.test(r.reason) ||
    typeof r.revokedAt !== 'string' || !Number.isFinite(Date.parse(r.revokedAt)) ||
    new Date(r.revokedAt).toISOString() !== r.revokedAt) return false;
  if (r.subjectType === 'owner_session') return session(r.sessionRef) &&
    (r.deviceId === null || workstation(r.deviceId)) && r.idempotencyKey === 'owner-session:' + r.sessionRef;
  return (r.subjectType === 'remembered_device' || r.subjectType === 'device') &&
    r.sessionRef === null && workstation(r.deviceId) &&
    r.idempotencyKey === r.subjectType.replace('_', '-') + ':' + r.deviceId;
}

export function validScopes(list: unknown): list is ServicePermission[] {
  return Array.isArray(list) && list.length > 0 && new Set(list).size === list.length &&
    list.every(x => scopes.includes(x));
}

function validBinding(b: Binding) {
  return account(b.accountId) && typeof b.ownerId === 'string' && !!b.ownerId &&
    device(b.deviceId) && Number.isSafeInteger(b.expiresAt) && validScopes(b.scopes);
}

export function validHeart(value: unknown): boolean {
  const h = value as HeartState;
  return !!h && Array.isArray(h.devices) && h.devices.every(validBinding) &&
    Array.isArray(h.challenges) && h.challenges.every(c => validBinding(c) &&
      device(c.challenge) && typeof c.keyId === 'string' && Number.isSafeInteger(c.deadline) && typeof c.publicKeyPem === 'string') &&
    Array.isArray(h.grants) && h.grants.every(g => validBinding(g) && session(g.sessionRef) &&
      workstation(g.workstationId) && (g.rememberedDeviceId === null || workstation(g.rememberedDeviceId)) &&
      typeof g.keyId === 'string' && Number.isSafeInteger(g.approvedAt)) &&
    Array.isArray(h.revocations) && h.revocations.every(r => validRevocation(r.record) &&
      Number.isSafeInteger(r.acceptedAt) && typeof r.keyId === 'string' && typeof r.ownerId === 'string');
}

export function revoked(h: HeartState, g: Grant) {
  return h.revocations.some(({ record: r }) => r.accountId === g.accountId &&
    (r.subjectType === 'owner_session' ? r.sessionRef === g.sessionRef :
      r.deviceId === (r.subjectType === 'device' ? g.workstationId : g.rememberedDeviceId)));
}
