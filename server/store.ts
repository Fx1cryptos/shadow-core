import type { CaseEvent } from '../src/types/investigation.ts';
import { validHeart } from './ownerPolicy.ts';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import type {
  AssessmentRecord,
  AuditLogEntry,
  BrainMessage,
  EvidenceItem,
  OperatorUser,
  PrivateCameraRegistration,
  PrivateCameraSite,
  CameraSiteGrantEvent,
  QueuedTask,
  SecurityReport,
  TargetScope,
  WorkerJob,
  WorkerRecord,
} from '../src/types/fx1.ts';

export interface StoredOperator extends OperatorUser {
  passwordHash: string;
  authorizedSites?: string[];
  legacyAuthorizedSites?: string[];
}

export interface StoredWorker extends WorkerRecord {
  tokenHash: string;
}

export interface StoredSession {
  id?: string;
  tokenHash: string;
  operatorId: string;
  expiresAt: string;
}

export interface ServicePublicKey {
  accountId?: string;
  ownerId?: string;
  id: string;
  publicKeyPem: string;
  createdAt: string;
  expiresAt: string;
  permissions: ServicePermission[];
  revokedAt?: string;
}

export type ServicePermission =
  | 'service:verify'
  | 'service:status:read'
  | 'learning:read'
  | 'learning:write'
  | 'learning:review'
  | 'learning:delete'
  | 'observations:write'
  | 'feedback:write'
  | 'devices:read'
  | 'devices:manage'
  | 'owner:session:revoke'
  | 'brain:query';

const LEGACY_SERVICE_PERMISSIONS: ServicePermission[] = ['service:verify', 'service:status:read'];
const ALL_SERVICE_PERMISSIONS: ServicePermission[] = [
  ...LEGACY_SERVICE_PERMISSIONS,
  'owner:session:revoke',
  'learning:read',
  'learning:write',
  'learning:review',
  'learning:delete',
  'observations:write',
  'feedback:write',
  'devices:read',
  'devices:manage',
  'brain:query',
];

export interface ServiceIntegration {
  heart?: import('./ownerPolicy.ts').HeartState;
  id: 'white-hacker';
  status: 'active' | 'revoked';
  permissions: ServicePermission[];
  createdAt: string;
  createdBy: string;
  revokedAt?: string;
  keys: ServicePublicKey[];
}

export interface ServiceReplayRecord {
  serviceId: string;
  keyId: string;
  nonce: string;
  expiresAt: string;
}

export interface StoredCaseEvent extends CaseEvent {
  operatorId: string;
  accountId?: string;
}

type AuditInput = Omit<AuditLogEntry, 'id' | 'timestamp'>;

export interface FX1PersistedState {
  pendingAudit?: { offset: number; entries: AuditLogEntry[] };
  providerBudget?: { day: string; reservedMicros: number };
  caseEvents: StoredCaseEvent[];
  version: number;
  operators: StoredOperator[];
  sessions: StoredSession[];
  serviceIntegrations: ServiceIntegration[];
  serviceReplayRecords: ServiceReplayRecord[];
  scopes: TargetScope[];
  assessments: AssessmentRecord[];
  evidence: EvidenceItem[];
  reports: SecurityReport[];
  brainMessages: BrainMessage[];
  mindMemories: MindMemory[];
  workers: StoredWorker[];
  cameraSources: PrivateCameraRegistration[];
  cameraSites: PrivateCameraSite[];
  cameraSiteGrantEvents: CameraSiteGrantEvent[];
  workerJobs: WorkerJob[];
  tasks: QueuedTask[];
  reconciledClientIds: string[];
  settings: {
    airGapForced: boolean;
    ollamaBaseUrl: string;
    ollamaModel: string;
    dataRetentionDays: number;
    supervisorIntervalMs: number;
    lastSyncAt: string | null;
  };
}

export type MindMemoryStatus = 'proposed' | 'approved' | 'rejected' | 'revoked';

export interface MindMemory {
  id: string;
  ownerOperatorId: string;
  ownerAccountId?: string;
  title: string;
  content: string;
  category: string;
  source: 'owner_entry' | 'owner_correction';
  sourceName: string;
  sourceSha256: string;
  confidence: number;
  status: MindMemoryStatus;
  revokedFrom?: 'proposed' | 'approved' | 'rejected';
  version: number;
  supersedesId?: string;
  createdByDeviceId?: string;
  reviewedByOperatorId?: string;
  reviewedAt?: string;
  deletedAt?: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateMindMemoryInput {
  title: string;
  content: string;
  category: string;
  sourceName: string;
  confidence: number;
}

export interface ReviewMindMemoryInput {
  decision: 'approve' | 'reject';
}

export const DATA_DIR = path.resolve(process.env.FX1_DATA_DIR?.trim() || path.join(process.cwd(), '.fx1-data'));
const STATE_FILE = path.join(DATA_DIR, 'state.json');
const AUDIT_FILE = path.join(DATA_DIR, 'audit.jsonl');
const PROCESS_LOCK_DIR = path.join(DATA_DIR, '.shadowcore-process-lock');
const INITIAL_ADMIN_CLAIM_FILE = path.join(DATA_DIR, '.initial-admin-claimed');
const DEFAULT_STATE: FX1PersistedState = {
  version: 1,
  operators: [],
  sessions: [],
  serviceIntegrations: [],
  serviceReplayRecords: [],
  scopes: [],
  assessments: [],
  evidence: [],
  reports: [],
  brainMessages: [],
  workers: [],
  cameraSources: [],
  cameraSites: [],
  cameraSiteGrantEvents: [],
  workerJobs: [],
  tasks: [],
  reconciledClientIds: [],
  caseEvents: [],
  mindMemories: [],
  settings: {
    airGapForced: false,
    ollamaBaseUrl: process.env.OLLAMA_BASE_URL || 'http://127.0.0.1:11434',
    ollamaModel: 'llama3.2',
    dataRetentionDays: 90,
    supervisorIntervalMs: 10000,
    lastSyncAt: null,
  },
};

export class PersistentStateError extends Error {
  constructor(options?: ErrorOptions) {
    super('Persisted application state is unavailable or invalid.', options);
    this.name = 'PersistentStateError';
  }
}

const ARRAY_FIELDS = [
  'operators', 'sessions', 'serviceIntegrations', 'serviceReplayRecords', 'scopes', 'assessments', 'evidence', 'reports',
  'brainMessages', 'caseEvents', 'mindMemories', 'workers', 'cameraSources', 'cameraSites', 'cameraSiteGrantEvents', 'workerJobs', 'tasks', 'reconciledClientIds',
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isStringRecord(value: unknown, requiredFields: string[]): boolean {
  return isRecord(value) && requiredFields.every((field) => typeof value[field] === 'string');
}

function isEd25519PublicKey(value: unknown): boolean {
  if (
    typeof value !== 'string' ||
    value.length > 5000 ||
    !value.startsWith('-----BEGIN PUBLIC KEY-----')
  ) return false;
  try {
    const key = crypto.createPublicKey(value);
    return key.type === 'public' &&
      key.asymmetricKeyType === 'ed25519' &&
      key.export({ type: 'spki', format: 'pem' }).toString() === value;
  } catch {
    return false;
  }
}

function normalizePersistedState(value: unknown): FX1PersistedState {
  if (!isRecord(value)) throw new PersistentStateError();
  if (value.version !== undefined && value.version !== DEFAULT_STATE.version) throw new PersistentStateError();

  const budget = value.providerBudget;
  if (budget !== undefined && (!isRecord(budget) || typeof budget.day !== 'string' ||
    !/^\d{4}-\d{2}-\d{2}$/.test(budget.day) || typeof budget.reservedMicros !== 'number' ||
    !Number.isSafeInteger(budget.reservedMicros) || budget.reservedMicros < 0)) throw new PersistentStateError();
  for (const field of ARRAY_FIELDS) {
    if (value[field] !== undefined && !Array.isArray(value[field])) throw new PersistentStateError();
    if (Array.isArray(value[field]) && value[field].some((entry) => !isRecord(entry) && field !== 'reconciledClientIds')) {
      throw new PersistentStateError();
    }
    if (Array.isArray(value[field]) && field === 'reconciledClientIds' && value[field].some((entry) => typeof entry !== 'string')) {
      throw new PersistentStateError();
    }
  }

  const operators = Array.isArray(value.operators) ? value.operators : [];
  if (operators.some((entry) =>
    !isStringRecord(entry, ['id', 'username', 'createdAt', 'passwordHash']) ||
    !['admin', 'analyst', 'viewer'].includes(String((entry as Record<string, unknown>).role))
  )) throw new PersistentStateError();
  if (new Set(operators.map((entry) => String((entry as Record<string, unknown>).id))).size !== operators.length) {
    throw new PersistentStateError();
  }

  const sessions = Array.isArray(value.sessions) ? value.sessions : [];
  if (sessions.some((entry) => !isStringRecord(entry, ['tokenHash', 'operatorId', 'expiresAt']))) {
    throw new PersistentStateError();
  }

  const serviceIntegrations = Array.isArray(value.serviceIntegrations) ? value.serviceIntegrations : [];
  const validServicePermissions = ALL_SERVICE_PERMISSIONS;
  const legacyServicePermissions = LEGACY_SERVICE_PERMISSIONS;
  if (serviceIntegrations.length > 1 || serviceIntegrations.some((entry) => {
    const service = entry as Record<string, unknown>;
    if (
      !isStringRecord(service, ['id', 'status', 'createdAt', 'createdBy']) ||
      !Number.isFinite(Date.parse(String(service.createdAt))) ||
      service.id !== 'white-hacker' ||
      !['active', 'revoked'].includes(String(service.status)) ||
      !Array.isArray(service.permissions) ||
      service.permissions.some((permission) => !validServicePermissions.includes(String(permission) as ServicePermission)) ||
      new Set(service.permissions).size !== service.permissions.length ||
      !Array.isArray(service.keys)
    ) return true;
    if (service.revokedAt !== undefined && (
      typeof service.revokedAt !== 'string' || !Number.isFinite(Date.parse(service.revokedAt))
    )) return true;
    if ((service.status === 'revoked') !== (service.revokedAt !== undefined)) return true;
    const keys = service.keys as unknown[];
    if (service.heart !== undefined && !validHeart(service.heart)) return true;
    return keys.some((entry) => {
      if (!isRecord(entry) || !isStringRecord(entry, ['id', 'publicKeyPem', 'createdAt', 'expiresAt'])) return true;
      if ((entry.accountId !== undefined || entry.ownerId !== undefined) &&
        (!service.heart || typeof entry.accountId !== 'string' || !/^fx1_[a-f0-9]{64}$/.test(entry.accountId) ||
          typeof entry.ownerId !== 'string' || !entry.ownerId)) return true;
      const permissions = entry.permissions === undefined ? legacyServicePermissions : entry.permissions;
      return typeof entry.id !== 'string' ||
        !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/.test(entry.id) ||
        !isEd25519PublicKey(entry.publicKeyPem) ||
        !Number.isFinite(Date.parse(String(entry.createdAt))) ||
        !Number.isFinite(Date.parse(String(entry.expiresAt))) ||
        !Array.isArray(permissions) ||
        permissions.some((permission) => !validServicePermissions.includes(String(permission) as ServicePermission)) ||
        new Set(permissions).size !== permissions.length ||
        (entry.revokedAt !== undefined && (
          typeof entry.revokedAt !== 'string' || !Number.isFinite(Date.parse(entry.revokedAt))
        ));
    }) || new Set(keys.map((entry) => String((entry as Record<string, unknown>).id))).size !== keys.length;
  })) throw new PersistentStateError();

  const serviceReplayRecords = Array.isArray(value.serviceReplayRecords) ? value.serviceReplayRecords : [];
  if (serviceReplayRecords.some((entry) =>
    !isStringRecord(entry, ['serviceId', 'keyId', 'nonce', 'expiresAt']) ||
    (entry as Record<string, unknown>).serviceId !== 'white-hacker' ||
    !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/.test(String((entry as Record<string, unknown>).keyId)) ||
    !/^[A-Za-z0-9_-]{22,128}$/.test(String((entry as Record<string, unknown>).nonce)) ||
    !Number.isFinite(Date.parse(String((entry as Record<string, unknown>).expiresAt)))
  ) || new Set(serviceReplayRecords.map((entry) => {
    const record = entry as Record<string, unknown>;
    return `${String(record.serviceId)}\0${String(record.keyId)}\0${String(record.nonce)}`;
  })).size !== serviceReplayRecords.length) throw new PersistentStateError();
  const normalizedServiceIntegrations = serviceIntegrations.map((entry) => ({
    ...(entry as ServiceIntegration),
    keys: (entry as ServiceIntegration).keys.map((key) => ({
      ...key,
      permissions: key.permissions || [...LEGACY_SERVICE_PERMISSIONS],
    })),
  }));

  const workers = Array.isArray(value.workers) ? value.workers : [];
  if (workers.some((entry) =>
    !isStringRecord(entry, ['id', 'name', 'environment', 'createdAt', 'tokenHash']) ||
    !Array.isArray((entry as Record<string, unknown>).capabilities) ||
    !Array.isArray((entry as Record<string, unknown>).installedTools) ||
    !['online', 'stale', 'offline', 'revoked'].includes(String((entry as Record<string, unknown>).status))
  )) throw new PersistentStateError();

  const mindMemories = Array.isArray(value.mindMemories) ? value.mindMemories : [];
  const validMindMemoryStatuses = ['proposed', 'approved', 'rejected', 'revoked'];
  const validMindMemorySources = ['owner_entry', 'owner_correction'];
  if (mindMemories.some((entry) => {
    const item = entry as Record<string, unknown>;
    return (
      typeof item.id !== 'string' ||
      typeof item.ownerOperatorId !== 'string' ||
      (item.ownerAccountId !== undefined && typeof item.ownerAccountId !== 'string') ||
      typeof item.title !== 'string' || item.title.length < 1 || item.title.length > 160 ||
      typeof item.content !== 'string' || item.content.length < 1 || item.content.length > 32000 ||
      typeof item.category !== 'string' || item.category.length < 1 || item.category.length > 80 ||
      !validMindMemorySources.includes(String(item.source)) ||
      typeof item.sourceName !== 'string' || item.sourceName.length < 1 || item.sourceName.length > 255 ||
      typeof item.sourceSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(String(item.sourceSha256)) ||
      typeof item.confidence !== 'number' || !Number.isFinite(item.confidence) || item.confidence < 0 || item.confidence > 1 ||
      !validMindMemoryStatuses.includes(String(item.status)) ||
      (item.revokedFrom !== undefined && !['proposed', 'approved', 'rejected'].includes(String(item.revokedFrom))) ||
      typeof item.version !== 'number' || !Number.isFinite(item.version) || item.version < 1 ||
      (item.supersedesId !== undefined && typeof item.supersedesId !== 'string') ||
      (item.createdByDeviceId !== undefined && typeof item.createdByDeviceId !== 'string') ||
      (item.reviewedByOperatorId !== undefined && typeof item.reviewedByOperatorId !== 'string') ||
      (item.reviewedAt !== undefined && typeof item.reviewedAt !== 'string') ||
      (item.deletedAt !== undefined && typeof item.deletedAt !== 'string') ||
      typeof item.createdAt !== 'string' ||
      typeof item.updatedAt !== 'string'
    );
  })) throw new PersistentStateError();
  if (new Set(mindMemories.map((entry) => String((entry as Record<string, unknown>).id))).size !== mindMemories.length) {
    throw new PersistentStateError();
  }

  const evidence = Array.isArray(value.evidence) ? value.evidence : [];
  const validClassifications = ['private_camera', 'public_osiris', 'user_upload', 'unclassified_visual'];
  if (evidence.some((entry) => {
    const item = entry as Record<string, unknown>;
    return (item.dataClassification !== undefined && !validClassifications.includes(String(item.dataClassification))) ||
      (item.cameraSourceId !== undefined && typeof item.cameraSourceId !== 'string') ||
      (item.cameraSiteId !== undefined && typeof item.cameraSiteId !== 'string') ||
      (item.dataClassification === 'private_camera' && (!item.cameraSourceId || !item.cameraSiteId));
  })) throw new PersistentStateError();

  const cameraSources = Array.isArray(value.cameraSources) ? value.cameraSources : [];
  if (cameraSources.some((entry) =>
    !isStringRecord(entry, ['id', 'name', 'siteId', 'createdAt', 'createdBy']) ||
    !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/.test(String((entry as Record<string, unknown>).siteId)) ||
    (entry as Record<string, unknown>).classification !== 'private_camera' ||
    (entry as Record<string, unknown>).accessScope !== 'authorized_sites' ||
    typeof (entry as Record<string, unknown>).enabled !== 'boolean'
  )) throw new PersistentStateError();
  if (new Set(cameraSources.map((entry) => String((entry as Record<string, unknown>).id))).size !== cameraSources.length) {
    throw new PersistentStateError();
  }

  const cameraSourcesById = new Map(cameraSources.map((entry) => [
    String((entry as Record<string, unknown>).id), entry as Record<string, unknown>,
  ]));
  if (evidence.some((entry) => {
    const item = entry as Record<string, unknown>;
    if (item.dataClassification === 'public_osiris') return true; // No approved public-feed registry exists in this release.
    if (item.cameraSourceId === undefined && item.cameraSiteId === undefined) return item.dataClassification === 'private_camera';
    if (typeof item.cameraSourceId !== 'string' || typeof item.cameraSiteId !== 'string' || item.dataClassification !== 'private_camera') return true;
    const source = cameraSourcesById.get(item.cameraSourceId);
    return !source || source.siteId !== item.cameraSiteId || source.classification !== 'private_camera' || source.accessScope !== 'authorized_sites';
  })) throw new PersistentStateError();

  const validatedOperators: Record<string, unknown>[] = operators.map((entry) => {
    const operator = entry as Record<string, unknown>;
    const validateSiteList = (sites: unknown): sites is string[] => sites === undefined || (
      Array.isArray(sites) && sites.length <= 100 && sites.every((site) =>
        typeof site === 'string' && site.length <= 80 && /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(site)
      )
    );
    if (!validateSiteList(operator.legacyAuthorizedSites) || !validateSiteList(operator.authorizedSites)) {
      throw new PersistentStateError();
    }
    const legacySites = [...new Set([
      ...(Array.isArray(operator.legacyAuthorizedSites) ? operator.legacyAuthorizedSites as string[] : []),
      ...(Array.isArray(operator.authorizedSites) ? operator.authorizedSites as string[] : []),
    ])];
    return { ...operator, legacyAuthorizedSites: legacySites };
  });

  const cameraSites = Array.isArray(value.cameraSites) ? value.cameraSites : [];
  if (cameraSites.some((entry) =>
    !isStringRecord(entry, ['id', 'name', 'createdAt', 'createdBy']) ||
    !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/.test(String((entry as Record<string, unknown>).id)) ||
    !String((entry as Record<string, unknown>).name).trim() ||
    String((entry as Record<string, unknown>).name).length > 120 ||
    ((entry as Record<string, unknown>).status !== undefined && !['pending', 'approved', 'rejected'].includes(String((entry as Record<string, unknown>).status)))
  )) throw new PersistentStateError();
  if (new Set(cameraSites.map((entry) => String((entry as Record<string, unknown>).id))).size !== cameraSites.length) {
    throw new PersistentStateError();
  }
  const normalizedCameraSites: PrivateCameraSite[] = cameraSites.map((entry) => ({
    ...(entry as unknown as PrivateCameraSite),
    status: ((entry as Record<string, unknown>).status as PrivateCameraSite['status'] | undefined) || 'pending',
  }));
  const knownSiteIds = new Set(normalizedCameraSites.map((site) => site.id));
  // Additive migration: legacy site IDs are preserved as pending and never authorize access.
  const legacySiteIds = new Set<string>();
  for (const entry of cameraSources) legacySiteIds.add(String((entry as Record<string, unknown>).siteId));
  for (const entry of validatedOperators) {
    for (const siteId of (entry as Record<string, unknown>).legacyAuthorizedSites as string[]) legacySiteIds.add(siteId);
  }
  for (const id of legacySiteIds) {
    if (!knownSiteIds.has(id)) normalizedCameraSites.push({
      id, name: id, status: 'pending', createdAt: new Date(0).toISOString(), createdBy: 'legacy-migration',
    });
  }
  if (cameraSources.some((entry) => !normalizedCameraSites.some((site) => site.id === (entry as Record<string, unknown>).siteId))) {
    throw new PersistentStateError();
  }

  const rawGrantEvents = value.cameraSiteGrantEvents;
  if (rawGrantEvents !== undefined && (!Array.isArray(rawGrantEvents) || rawGrantEvents.some((entry) =>
    !isStringRecord(entry, ['id', 'operatorId', 'siteId', 'status', 'createdAt', 'createdBy', 'source']) ||
    !['pending', 'active', 'rejected', 'revoked'].includes(String((entry as Record<string, unknown>).status)) ||
    !['legacy_migration', 'administrator'].includes(String((entry as Record<string, unknown>).source)) ||
    ((entry as Record<string, unknown>).source === 'legacy_migration' && (entry as Record<string, unknown>).status !== 'pending') ||
    ((entry as Record<string, unknown>).source === 'administrator' && (entry as Record<string, unknown>).status === 'pending')
  ))) throw new PersistentStateError();
  const normalizedGrantEvents: CameraSiteGrantEvent[] = (Array.isArray(rawGrantEvents) ? rawGrantEvents : [])
    .map((entry) => entry as unknown as CameraSiteGrantEvent);
  if (new Set(normalizedGrantEvents.map((event) => event.id)).size !== normalizedGrantEvents.length) {
    throw new PersistentStateError();
  }
  const grantPairs = new Set(normalizedGrantEvents.map((grant) => `${grant.operatorId}\0${grant.siteId}`));
  for (const entry of validatedOperators) {
    const operator = entry as Record<string, unknown>;
    for (const siteId of new Set(operator.legacyAuthorizedSites as string[])) {
      const pair = `${String(operator.id)}\0${siteId}`;
      // Preserve existing pending/active/rejected/revoked history. Only absent legacy pairs get a pending event.
      if (!grantPairs.has(pair)) {
        normalizedGrantEvents.push({
          id: crypto.createHash('sha256').update(`legacy-site-grant\0${String(operator.id)}\0${siteId}`).digest('hex'),
          operatorId: String(operator.id), siteId, status: 'pending',
          createdAt: new Date(0).toISOString(), createdBy: 'legacy-migration', source: 'legacy_migration',
        });
        grantPairs.add(pair);
      }
    }
  }
  if (normalizedGrantEvents.some((grant) =>
    !validatedOperators.some((operator) => operator.id === grant.operatorId) ||
    !normalizedCameraSites.some((site) => site.id === grant.siteId)
  )) throw new PersistentStateError();
  const latestGrantStatus = new Map<string, CameraSiteGrantEvent>();
  for (const grant of normalizedGrantEvents) latestGrantStatus.set(`${grant.operatorId}\0${grant.siteId}`, grant);
  const approvedSiteIds = new Set(normalizedCameraSites.filter((site) => site.status === 'approved').map((site) => site.id));
  const operatorsWithSiteGrants = validatedOperators.map((entry) => {
    const operator = entry as Record<string, unknown>;
    const authorizedSites = [...latestGrantStatus.values()]
      .filter((grant) => grant.operatorId === operator.id && grant.status === 'active' && approvedSiteIds.has(grant.siteId))
      .map((grant) => grant.siteId);
    return { ...operator, authorizedSites };
  });

  if (value.settings !== undefined && !isRecord(value.settings)) throw new PersistentStateError();
  const settings = (value.settings || {}) as Record<string, unknown>;
  const settingTypes: Record<string, (entry: unknown) => boolean> = {
    airGapForced: (entry) => typeof entry === 'boolean',
    ollamaBaseUrl: (entry) => typeof entry === 'string',
    ollamaModel: (entry) => typeof entry === 'string',
    dataRetentionDays: (entry) => typeof entry === 'number' && Number.isFinite(entry),
    supervisorIntervalMs: (entry) => typeof entry === 'number' && Number.isFinite(entry),
    lastSyncAt: (entry) => entry === null || typeof entry === 'string',
  };
  for (const [field, valid] of Object.entries(settingTypes)) {
    if (settings[field] !== undefined && !valid(settings[field])) throw new PersistentStateError();
  }

  const pendingAudit = value.pendingAudit;
  if (pendingAudit !== undefined && (
    !isRecord(pendingAudit) || typeof pendingAudit.offset !== 'number' ||
    !Number.isSafeInteger(pendingAudit.offset) || pendingAudit.offset < 0 ||
    !Array.isArray(pendingAudit.entries) || !pendingAudit.entries.length ||
    pendingAudit.entries.some(entry =>
      !isStringRecord(entry, ['id', 'timestamp', 'actor', 'role', 'action', 'outcome', 'detail']))
  )) throw new PersistentStateError();

  return {
    ...structuredClone(DEFAULT_STATE),
    ...value,
    operators: operatorsWithSiteGrants,
    serviceIntegrations: normalizedServiceIntegrations,
    serviceReplayRecords,
    cameraSites: normalizedCameraSites,
    cameraSiteGrantEvents: normalizedGrantEvents,
    settings: {
      ...DEFAULT_STATE.settings,
      ...settings,
    },
  } as FX1PersistedState;
}

function readExistingState(): FX1PersistedState | null {
  let raw: string;
  try {
    raw = fs.readFileSync(STATE_FILE, 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw new PersistentStateError();
  }
  try {
    return normalizePersistedState(JSON.parse(raw) as unknown);
  } catch {
    throw new PersistentStateError();
  }
}

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
}

function replaceStateFileDurably(temporaryFile: string): void {
  if (process.platform === 'win32') {
    // MoveFileExW performs the required atomic replace on Windows. Passing
    // UTF-8 paths as Base64 avoids quoting/escaping paths from the workspace.
    const source = Buffer.from(temporaryFile, 'utf8').toString('base64');
    const destination = Buffer.from(STATE_FILE, 'utf8').toString('base64');
    const script = `$src=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${source}')); $dst=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${destination}')); Add-Type -TypeDefinition 'using System.ComponentModel; using System.Runtime.InteropServices; public static class Fx1AtomicReplace { [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool MoveFileEx(string a,string b,int flags); }'; if (-not [Fx1AtomicReplace]::MoveFileEx($src,$dst,9)) { throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error()) }`;
    const encodedScript = Buffer.from(script, 'utf16le').toString('base64');
    const result = spawnSync('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', encodedScript], {
      windowsHide: true,
      encoding: 'utf8',
      timeout: 30_000,
    });
    if (result.error || result.status !== 0) throw result.error ?? new Error('Atomic state replacement failed on Windows.');
  } else {
    fs.renameSync(temporaryFile, STATE_FILE);
    syncDataDirectory();
  }
}

function syncDataDirectory(): void {
  if (process.platform === 'win32') return;
  const directoryDescriptor = fs.openSync(DATA_DIR, fs.constants.O_RDONLY);
  try {
    fs.fsyncSync(directoryDescriptor);
  } finally {
    fs.closeSync(directoryDescriptor);
  }
}

export class PersistentStateLockError extends Error {
  constructor() {
    super('Another SHADOWCORE process holds the persistent-state lock.');
    this.name = 'PersistentStateLockError';
  }
}

export function acquireSingleProcessLock(): () => void {
  ensureDataDir();
  fs.mkdirSync(PROCESS_LOCK_DIR, { recursive: true, mode: 0o700 });
  const token = crypto.randomUUID();
  const ownerFile = path.join(PROCESS_LOCK_DIR, 'owner.json');
  if (fs.readdirSync(PROCESS_LOCK_DIR).some((entry) => entry !== 'owner.json')) {
    throw new Error('Persistent-state lock directory contains an unrecognized owner record.');
  }
  let descriptor: number | undefined;
  try {
    descriptor = fs.openSync(ownerFile, 'wx', 0o600);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') {
      throw new PersistentStateLockError();
    }
    throw err;
  }

  try {
    fs.writeFileSync(descriptor, JSON.stringify({ pid: process.pid, token, startedAt: new Date().toISOString() }), 'utf8');
    fs.fsyncSync(descriptor);
  } catch (err) {
    fs.closeSync(descriptor);
    try {
      fs.unlinkSync(ownerFile);
    } catch (cleanupError) {
      if ((cleanupError as NodeJS.ErrnoException).code !== 'ENOENT') throw cleanupError;
    }
    throw err;
  }
  fs.closeSync(descriptor);

  let released = false;
  return () => {
    if (released) return;
    try {
      const current = JSON.parse(fs.readFileSync(ownerFile, 'utf8')) as { token?: unknown };
      if (current.token !== token) {
        throw new Error('Persistent-state lock ownership changed.');
      }
      fs.unlinkSync(ownerFile);
      released = true;
    } catch (err) {
      throw new Error('Unable to verify or release the SHADOWCORE persistent-state lock.');
    }
  };
}

let stateCache: FX1PersistedState | null = null;

export function loadState(): FX1PersistedState {
  ensureDataDir();
  if (stateCache) {
    try {
      if (!readExistingState()) throw new PersistentStateError();
      return reconcilePendingAudit(stateCache);
    } catch (error) {
      stateCache = null;
      throw new PersistentStateError({ cause: error });
    }
  }
  const existing = readExistingState();
  if (existing) {
    stateCache = existing;
    return reconcilePendingAudit(stateCache);
  }
  const initialState = structuredClone(DEFAULT_STATE);
  saveState(initialState);
  return initialState;
}

export function saveState(next: FX1PersistedState): void {
  ensureDataDir();
  const tmpFile = `${STATE_FILE}.${process.pid}.${crypto.randomUUID()}.tmp`;
  let temporaryFileExists = false;
  try {
    const existing = readExistingState();
    if (!existing && stateCache !== null) throw new PersistentStateError();
    const validatedNext = normalizePersistedState(next);
    const descriptor = fs.openSync(tmpFile, 'wx', 0o600);
    temporaryFileExists = true;
    try {
      fs.writeFileSync(descriptor, JSON.stringify(validatedNext, null, 2), 'utf8');
      fs.fsyncSync(descriptor);
    } finally {
      fs.closeSync(descriptor);
    }

    replaceStateFileDurably(tmpFile);
    temporaryFileExists = false;
    stateCache = validatedNext;
  } catch (error) {
    stateCache = null;
    if (temporaryFileExists) {
      try {
        fs.unlinkSync(tmpFile);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
          throw new PersistentStateError({ cause: error });
        }
      }
    }
    throw new PersistentStateError({ cause: error });
  }
}

export function updateState(mutator: (draft: FX1PersistedState) => void): FX1PersistedState {
  // A throwing mutator must not leave an uncommitted change in the read cache.
  const draft = structuredClone(loadState());
  mutator(draft);
  saveState(draft);
  return draft;
}

// The single writer journals the audit batch in the same replacement as the
// grant. No caller may use that state until the audit has reached the JSONL log.
export function updateStateWithAudit(
  mutator: (draft: FX1PersistedState, audit: (entry: AuditInput) => void) => void,
): void {
  updateState(draft => {
    const entries: AuditLogEntry[] = [];
    mutator(draft, entry => entries.push(createAuditEntry(entry)));
    if (entries.length) {
      draft.pendingAudit = { offset: fs.statSync(AUDIT_FILE, { throwIfNoEntry: false })?.size ?? 0, entries };
    }
  });
  loadState();
}

function reconcilePendingAudit(state: FX1PersistedState): FX1PersistedState {
  const pending = state.pendingAudit;
  if (!pending) return state;
  const { offset, entries } = pending;
  try {
    const descriptor = fs.openSync(AUDIT_FILE, 'a+', 0o600);
    try {
      const size = fs.fstatSync(descriptor).size;
      const boundary = Buffer.alloc(1);
      if (size < offset || (offset > 0 && fs.readSync(descriptor, boundary, 0, 1, offset - 1) !== 1)) {
        throw new Error('Audit log changed during a pending transaction.');
      }
      const lines = entries.map((entry, index) => Buffer.from(
        (index === 0 && offset > 0 && boundary[0] !== 0x0a ? '\n' : '') + JSON.stringify(entry) + '\n'
      ));
      const expected = Buffer.concat(lines);
      let remaining = size - offset;
      if (remaining > expected.length) throw new Error('Audit log changed during a pending transaction.');
      const written = Buffer.alloc(remaining);
      let read = 0;
      while (read < written.length) {
        const count = fs.readSync(descriptor, written, read, written.length - read, offset + read);
        if (!count) throw new Error('Audit log changed during a pending transaction.');
        read += count;
      }
      if (!written.equals(expected.subarray(0, remaining))) {
        throw new Error('Audit log changed during a pending transaction.');
      }
      // Resume after the exact prefix already written, including a torn line.
      for (const line of lines) {
        if (remaining < line.length) fs.appendFileSync(descriptor, line.subarray(remaining));
        remaining = Math.max(0, remaining - line.length);
      }
      fs.fsyncSync(descriptor);
    } finally {
      fs.closeSync(descriptor);
    }
    syncDataDirectory();
    const { pendingAudit: _completed, ...completed } = state;
    saveState(completed);
    return completed;
  } catch (error) {
    throw new PersistentStateError({ cause: error });
  }
}

function finishPendingAudit(): void {
  // Audit writers must not append behind an unfinished transaction.
  const state = stateCache ?? readExistingState();
  if (state?.pendingAudit) loadState();
}

export function createInitialAdmin(operator: StoredOperator): boolean {
  ensureDataDir();
  // Validate or initialize state before reserving the one-time claim marker.
  loadState();
  let claimFile: number;
  try {
    // O_EXCL makes the one-time claim atomic across requests and processes sharing this data directory.
    claimFile = fs.openSync(INITIAL_ADMIN_CLAIM_FILE, 'wx', 0o600);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') return false;
    throw err;
  }

  try {
    // Refresh after acquiring the claim so another process cannot rely on a stale state cache.
    stateCache = null;
    const state = loadState();
    if (state.operators.some((entry) => entry.role === 'admin')) return false;
    state.operators.push(operator);
    saveState(state);
    return true;
  } finally {
    fs.closeSync(claimFile);
  }
}

function createAuditEntry(entry: AuditInput): AuditLogEntry {
  return {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ...entry,
  };
}

export function appendAuditLog(entry: AuditInput): AuditLogEntry {
  finishPendingAudit();
  ensureDataDir();
  const full = createAuditEntry(entry);
  fs.appendFileSync(AUDIT_FILE, JSON.stringify(full) + '\n', { mode: 0o600, flush: true });
  if (entry.actorType === 'service') observeService(entry.outcome === 'denied');
  return full;
}

// Coalesce bursts; no user identifiers, request data or configuration values in findings.
let pendingScan = false;
let denials = 0;
let windowStart = 0;
let baseline: string | undefined;
function observeService(denied: boolean) {
  const now = Date.now();
  if (now - windowStart >= 60_000) {
    denials = 0;
    windowStart = now;
  }
  if (denied) denials++;
  if (pendingScan) return;
  pendingScan = true;
  setImmediate(() => {
    pendingScan = false;
    try {
      const fingerprint = crypto.createHash('sha256').update(JSON.stringify([
        process.env.FX1_HEART_ACCOUNT_OWNERS, process.env.ALTARE_ENABLED,
        loadState().settings.airGapForced,
      ])).digest('hex');
      const drift = baseline !== undefined && baseline !== fingerprint;
      baseline = fingerprint;
      const finding = (detail: string) => appendAuditLog({ actor: 'sentinel', role: 'observer',
        actorType: 'system', action: 'sentinel:finding', outcome: 'error', detail });
      if (drift) finding('Authorization or provider policy changed.');
      if (denials >= 5) {
        denials = 0;
        finding('Repeated service authorization denials.');
      }
    } catch { /* Advisory only. Required authorization audits remain synchronous. */ }
  }).unref();
}

// A status request must never scan an unbounded audit record on the Node event loop.
const AUDIT_TAIL_MAX_BYTES = 256 * 1024;

function readAuditTail(filePath: string, limit: number): string[] {
  if (!limit) return [];
  const descriptor = fs.openSync(filePath, 'r');
  try {
    const size = fs.fstatSync(descriptor).size;
    const length = Math.min(size, AUDIT_TAIL_MAX_BYTES);
    const start = size - length;
    const buffer = Buffer.alloc(length);
    let bytesRead = 0;
    while (bytesRead < length) {
      const count = fs.readSync(descriptor, buffer, bytesRead, length - bytesRead, start + bytesRead);
      if (!count) break; // The file was shortened after stat.
      bytesRead += count;
    }
    const tail = buffer.subarray(0, bytesRead);
    // Never parse a leading fragment cut by the byte ceiling, or a trailing
    // record without the newline written by appendAuditLog.
    const first = start ? tail.indexOf(0x0a) + 1 : 0;
    const last = tail.lastIndexOf(0x0a);
    if ((start && !first) || last < first) return [];
    return tail.subarray(first, last).toString('utf8').split('\n').slice(-limit);
  } finally {
    fs.closeSync(descriptor);
  }
}

export function readAuditLogs(limit = 100): AuditLogEntry[] {
  finishPendingAudit();
  ensureDataDir();
  if (!fs.existsSync(AUDIT_FILE)) return [];
  const boundedLimit = Math.max(0, Math.min(Math.trunc(limit), 500));
  const slice = readAuditTail(AUDIT_FILE, boundedLimit);
  const entries: AuditLogEntry[] = [];
  for (let i = slice.length - 1; i >= 0; i--) {
    try {
      entries.push(JSON.parse(slice[i]) as AuditLogEntry);
    } catch {
      // Skip malformed line
    }
  }
  return entries;
}

export function checkStorageHealth(): { healthy: boolean; bytes: number; error?: string } {
  try {
    ensureDataDir();
    let bytes = 0;
    if (fs.existsSync(STATE_FILE)) {
      bytes += fs.statSync(STATE_FILE).size;
    }
    if (fs.existsSync(AUDIT_FILE)) {
      bytes += fs.statSync(AUDIT_FILE).size;
    }
    fs.accessSync(DATA_DIR, fs.constants.R_OK | fs.constants.W_OK);
    return { healthy: true, bytes };
  } catch (err) {
    return {
      healthy: false,
      bytes: 0,
      error: err instanceof Error ? err.message : 'Storage access check failed',
    };
  }
}

export function purgeExpiredRecords(): number {
  const state = structuredClone(loadState());
  const days = Math.max(1, state.settings.dataRetentionDays || 90);
  const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;
  let removed = 0;
  const expiredRestrictedEvidenceIds = new Set(state.evidence.filter((entry) => {
    const createdAt = Date.parse(entry.createdAt);
    const restricted = entry.dataClassification === 'private_camera' || entry.dataClassification === 'unclassified_visual' ||
      entry.kind === 'camera_capture' || Boolean(entry.cameraSourceId || entry.cameraSiteId) ||
      (!entry.dataClassification && (entry.mimeType.startsWith('image/') || Boolean(entry.previewDataUrl)));
    return restricted && !Number.isNaN(createdAt) && createdAt < cutoff;
  }).map((entry) => entry.id));
  const keepAfter = (iso: string) => {
    const ts = Date.parse(iso);
    if (Number.isNaN(ts) || ts >= cutoff) return true;
    removed++;
    return false;
  };
  state.caseEvents = state.caseEvents.filter((event) => keepAfter(event.createdAt));
  state.assessments = state.assessments.filter((a) => keepAfter(a.completedAt || a.startedAt));
  state.evidence = state.evidence.filter((e) => keepAfter(e.createdAt));
  state.tasks = state.tasks.filter((t) => {
    const terminal = t.status === 'completed' || t.status === 'failed' || t.status === 'cancelled';
    return !terminal || Boolean(t.claim) || keepAfter(t.updatedAt);
  });
  if (expiredRestrictedEvidenceIds.size > 0) {
    const previousReportCount = state.reports.length;
    state.reports = state.reports.filter((report) =>
      !report.evidenceIds.some((evidenceId) => expiredRestrictedEvidenceIds.has(evidenceId))
    );
    removed += previousReportCount - state.reports.length;
  }
  if (removed > 0) {
    saveState(state);
  }
  return removed;
}

/* ------------------------------------------------------------------ */
/* MIND memory CRUD (account-isolated, file-backed store)             */
/* ------------------------------------------------------------------ */

// The workstation account is fixed at startup, never derived from the request.
// An unscoped installation cannot read memories from a previously bound account.
const workstationAccount = process.env.FX1_WORKSTATION_ACCOUNT_ID;

function ownedBy(memory: MindMemory, operator: string) {
  return Boolean(workstationAccount) && memory.ownerOperatorId === operator && memory.ownerAccountId === workstationAccount;
}

function approvedHeads(records: MindMemory[], operator: string) {
  // Legacy revoked revisions lack a prior status: conservatively suppress the
  // predecessor rather than accidentally restoring a revoked instruction.
  const lineage = records.filter(m => ownedBy(m, operator) &&
    (m.status === 'approved' || (m.status === 'revoked' && (!m.revokedFrom || m.revokedFrom === 'approved'))));
  // Traverse from roots so a missing, foreign or unapproved ancestor breaks
  // the entire chain. Keep tombstones in the walk but never return them.
  const children = new Map<string, MindMemory[]>();
  const reachable: MindMemory[] = [];
  for (const memory of lineage) {
    if (memory.supersedesId === undefined) {
      reachable.push(memory);
    } else {
      const siblings = children.get(memory.supersedesId) ?? [];
      siblings.push(memory);
      children.set(memory.supersedesId, siblings);
    }
  }
  for (const parent of reachable) {
    for (const child of children.get(parent.id) ?? []) {
      if (child.version === parent.version + 1) reachable.push(child);
    }
  }
  return reachable.filter(m => m.status === 'approved' && !m.deletedAt && !children.has(m.id));
}

export function createMindMemory(
  input: {
    ownerOperatorId: string;
    ownerAccountId?: string;
    input: CreateMindMemoryInput;
    createdByDeviceId?: string;
  },
): MindMemory {
  if (!workstationAccount || input.ownerAccountId !== workstationAccount) throw new PersistentStateError();
  const now = new Date().toISOString();
  const id = crypto.randomUUID();
  const sourceSha256 = crypto.createHash('sha256').update(input.input.content, 'utf8').digest('hex');
  const memory: MindMemory = {
    id,
    ownerOperatorId: input.ownerOperatorId,
    ownerAccountId: input.ownerAccountId,
    title: input.input.title,
    content: input.input.content,
    category: input.input.category,
    source: 'owner_entry',
    sourceName: input.input.sourceName,
    sourceSha256,
    confidence: input.input.confidence,
    status: 'proposed',
    version: 1,
    createdByDeviceId: input.createdByDeviceId,
    createdAt: now,
    updatedAt: now,
  };
  updateStateWithAudit((draft, audit) => {
    draft.mindMemories.push(memory);
    audit({
      actor: input.ownerOperatorId, role: 'operator', action: 'mind:memory:create',
      target: id, outcome: 'success', detail: 'Created proposed memory.',
    });
  });
  return memory;
}

export function listMindMemories(ownerOperatorId: string): MindMemory[] {
  const state = loadState();
  return state.mindMemories
    .filter((m) => ownedBy(m, ownerOperatorId) && !m.deletedAt)
    .sort((a, b) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime());
}

export function getMindMemoryById(id: string, ownerOperatorId: string): MindMemory | null {
  const state = loadState();
  const memory = state.mindMemories.find((m) => m.id === id && ownedBy(m, ownerOperatorId) && !m.deletedAt);
  return memory ?? null;
}

export function reviewMindMemory(
  id: string,
  ownerOperatorId: string,
  input: ReviewMindMemoryInput,
): MindMemory | null {
  let reviewed: MindMemory | null = null;
  updateStateWithAudit((draft, audit) => {
    const memory = draft.mindMemories.find((m) => m.id === id && ownedBy(m, ownerOperatorId) && !m.deletedAt);
    if (!memory) return;
    if (memory.status !== 'proposed') return;
    if (input.decision === 'approve' && memory.supersedesId &&
        !approvedHeads(draft.mindMemories, ownerOperatorId).some(parent =>
          parent.id === memory.supersedesId && parent.version + 1 === memory.version)) return;
    memory.status = input.decision === 'approve' ? 'approved' : 'rejected';
    memory.reviewedByOperatorId = ownerOperatorId;
    memory.reviewedAt = new Date().toISOString();
    memory.updatedAt = memory.reviewedAt;
    audit({
      actor: ownerOperatorId, role: 'operator', action: `mind:memory:${input.decision}`,
      target: id, outcome: 'success', detail: `Reviewed memory version ${memory.version}.`,
    });
    reviewed = memory;
  });
  return reviewed;
}

export function reviewMindMemoryAsAdmin(
  id: string,
  reviewerOperatorId: string,
  input: ReviewMindMemoryInput,
): MindMemory | null {
  let reviewed: MindMemory | null = null;
  updateStateWithAudit((draft, audit) => {
    if (!workstationAccount) return;
    const memory = draft.mindMemories.find((m) =>
      m.id === id && m.ownerAccountId === workstationAccount && !m.deletedAt);
    if (!memory || memory.status !== 'proposed') return;
    const memoryOwnerOperatorId = memory.ownerOperatorId;
    if (input.decision === 'approve' && memory.supersedesId &&
        !approvedHeads(draft.mindMemories, memoryOwnerOperatorId).some(parent =>
          parent.id === memory.supersedesId && parent.version + 1 === memory.version)) return;
    memory.status = input.decision === 'approve' ? 'approved' : 'rejected';
    memory.reviewedByOperatorId = reviewerOperatorId;
    memory.reviewedAt = new Date().toISOString();
    memory.updatedAt = memory.reviewedAt;
    audit({
      actor: reviewerOperatorId, role: 'admin', action: 'mind:memory:' + input.decision,
      target: id, outcome: 'success',
      detail: 'Administrator reviewed memory version ' + memory.version + ' owned by ' + memoryOwnerOperatorId + '.',
    });
    reviewed = memory;
  });
  return reviewed;
}
export function revokeMindMemory(id: string, ownerOperatorId: string): MindMemory | null {
  let revoked: MindMemory | null = null;
  updateStateWithAudit((draft, audit) => {
    const memory = draft.mindMemories.find(m => m.id === id && ownedBy(m, ownerOperatorId) && !m.deletedAt);
    if (!memory || memory.status === 'revoked') return;
    memory.revokedFrom = memory.status;
    memory.status = 'revoked';
    memory.deletedAt = new Date().toISOString();
    memory.updatedAt = memory.deletedAt;
    audit({
      actor: ownerOperatorId, role: 'operator', action: 'mind:memory:revoke',
      target: id, outcome: 'success', detail: `Revoked memory version ${memory.version}.`,
    });
    revoked = memory;
  });
  return revoked;
}

export function revokeMindMemoryAsAdmin(id: string, reviewerOperatorId: string): MindMemory | null {
  let revoked: MindMemory | null = null;
  updateStateWithAudit((draft, audit) => {
    if (!workstationAccount) return;
    const memory = draft.mindMemories.find((m) =>
      m.id === id && m.ownerAccountId === workstationAccount && !m.deletedAt);
    if (!memory || memory.status === 'revoked') return;
    memory.revokedFrom = memory.status;
    memory.status = 'revoked';
    memory.deletedAt = new Date().toISOString();
    memory.updatedAt = memory.deletedAt;
    audit({
      actor: reviewerOperatorId, role: 'admin', action: 'mind:memory:revoke',
      target: id, outcome: 'success',
      detail: 'Administrator revoked memory version ' + memory.version + ' owned by ' + memory.ownerOperatorId + '.',
    });
    revoked = memory;
  });
  return revoked;
}
export function correctMindMemory(
  originalId: string,
  ownerOperatorId: string,
  input: {
    input: CreateMindMemoryInput;
    createdByDeviceId?: string;
  },
): MindMemory | null {
  let correctionId: string | null = null;
  updateStateWithAudit((draft, audit) => {
    const original = approvedHeads(draft.mindMemories, ownerOperatorId).find(m => m.id === originalId);
    if (!original || draft.mindMemories.some(m => ownedBy(m, ownerOperatorId) &&
        m.supersedesId === originalId && m.status === 'proposed' && !m.deletedAt)) return;
    const now = new Date().toISOString();
    const sourceSha256 = crypto
      .createHash('sha256')
      .update(input.input.content, 'utf8')
      .digest('hex');
    const correction: MindMemory = {
      id: crypto.randomUUID(),
      ownerOperatorId,
      ownerAccountId: original.ownerAccountId,
      title: input.input.title,
      content: input.input.content,
      category: input.input.category,
      source: 'owner_correction',
      sourceName: input.input.sourceName,
      sourceSha256,
      confidence: input.input.confidence,
      status: 'proposed',
      version: original.version + 1,
      supersedesId: originalId,
      createdByDeviceId: input.createdByDeviceId,
      createdAt: now,
      updatedAt: now,
    };
    correctionId = correction.id;
    draft.mindMemories.push(correction);
    audit({
      actor: ownerOperatorId, role: 'operator', action: 'mind:memory:correct',
      target: correction.id, outcome: 'success', detail: `Proposed correction version ${correction.version}.`,
    });
  });
  return correctionId ? getMindMemoryById(correctionId, ownerOperatorId) : null;
}

export function getApprovedMindMemories(ownerOperatorId: string, limit = 20): MindMemory[] {
  return approvedHeads(loadState().mindMemories, ownerOperatorId)
    .sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt) || a.id.localeCompare(b.id))
    .slice(0, limit);
}

export function getMindStatus(ownerOperatorId: string): {
  status: 'operational' | 'degraded' | 'unavailable';
  storageAvailable: boolean;
  storageType: 'file';
  approvedCount: number;
  proposedCount: number;
  rejectedCount: number;
  revokedCount: number;
  recentActivity: { id: string; title: string; status: string; updatedAt: string }[];
  retrievalAvailable: boolean;
  accountIsolated: boolean;
  governanceEnabled: boolean;
} {
  const state = loadState();
  const storage = checkStorageHealth();
  const ownMemories = state.mindMemories.filter((m) => ownedBy(m, ownerOperatorId));
  const approvedCount = approvedHeads(ownMemories, ownerOperatorId).length;
  const proposedCount = ownMemories.filter((m) => m.status === 'proposed' && !m.deletedAt).length;
  const rejectedCount = ownMemories.filter((m) => m.status === 'rejected' && !m.deletedAt).length;
  const revokedCount = ownMemories.filter((m) => m.status === 'revoked').length;
  const recentActivity = ownMemories
    .filter((m) => !m.deletedAt)
    .sort((a, b) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime())
    .slice(0, 5)
    .map((m) => ({ id: m.id, title: m.title, status: m.status, updatedAt: m.updatedAt }));

  return {
    status: storage.healthy && Boolean(workstationAccount) ? 'operational' : 'degraded',
    storageAvailable: storage.healthy,
    storageType: 'file',
    approvedCount,
    proposedCount,
    rejectedCount,
    revokedCount,
    recentActivity,
    retrievalAvailable: storage.healthy && Boolean(workstationAccount) && approvedCount > 0,
    accountIsolated: Boolean(workstationAccount),
    governanceEnabled: Boolean(workstationAccount),
  };
}
