import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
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
  tokenHash: string;
  operatorId: string;
  expiresAt: string;
}

export interface FX1PersistedState {
  version: number;
  operators: StoredOperator[];
  sessions: StoredSession[];
  scopes: TargetScope[];
  assessments: AssessmentRecord[];
  evidence: EvidenceItem[];
  reports: SecurityReport[];
  brainMessages: BrainMessage[];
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

const DATA_DIR = path.resolve(process.cwd(), '.fx1-data');
const STATE_FILE = path.join(DATA_DIR, 'state.json');
const AUDIT_FILE = path.join(DATA_DIR, 'audit.jsonl');
const INITIAL_ADMIN_CLAIM_FILE = path.join(DATA_DIR, '.initial-admin-claimed');

const DEFAULT_STATE: FX1PersistedState = {
  version: 1,
  operators: [],
  sessions: [],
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
  constructor() {
    super('Persisted application state is unavailable or invalid.');
    this.name = 'PersistentStateError';
  }
}

const ARRAY_FIELDS = [
  'operators', 'sessions', 'scopes', 'assessments', 'evidence', 'reports',
  'brainMessages', 'workers', 'cameraSources', 'cameraSites', 'cameraSiteGrantEvents', 'workerJobs', 'tasks', 'reconciledClientIds',
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isStringRecord(value: unknown, requiredFields: string[]): boolean {
  return isRecord(value) && requiredFields.every((field) => typeof value[field] === 'string');
}

function normalizePersistedState(value: unknown): FX1PersistedState {
  if (!isRecord(value)) throw new PersistentStateError();
  if (value.version !== undefined && value.version !== DEFAULT_STATE.version) throw new PersistentStateError();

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

  const workers = Array.isArray(value.workers) ? value.workers : [];
  if (workers.some((entry) =>
    !isStringRecord(entry, ['id', 'name', 'environment', 'createdAt', 'tokenHash']) ||
    !Array.isArray((entry as Record<string, unknown>).capabilities) ||
    !Array.isArray((entry as Record<string, unknown>).installedTools) ||
    !['online', 'stale', 'offline', 'revoked'].includes(String((entry as Record<string, unknown>).status))
  )) throw new PersistentStateError();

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

  return {
    ...structuredClone(DEFAULT_STATE),
    ...value,
    operators: operatorsWithSiteGrants,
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

let stateCache: FX1PersistedState | null = null;

export function loadState(): FX1PersistedState {
  ensureDataDir();
  if (stateCache) {
    try {
      if (!readExistingState()) throw new PersistentStateError();
      return stateCache;
    } catch {
      stateCache = null;
      throw new PersistentStateError();
    }
  }
  const existing = readExistingState();
  if (existing) {
    stateCache = existing;
    return stateCache;
  }
  const initialState = structuredClone(DEFAULT_STATE);
  saveState(initialState);
  return initialState;
}

export function saveState(next: FX1PersistedState): void {
  ensureDataDir();
  try {
    const existing = readExistingState();
    if (!existing && stateCache !== null) throw new PersistentStateError();
    const validatedNext = normalizePersistedState(next);
    const tmpFile = `${STATE_FILE}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(validatedNext, null, 2), { mode: 0o600 });
    fs.renameSync(tmpFile, STATE_FILE);
    stateCache = validatedNext;
  } catch {
    stateCache = null;
    throw new PersistentStateError();
  }
}

export function updateState(mutator: (draft: FX1PersistedState) => void): FX1PersistedState {
  const current = loadState();
  mutator(current);
  saveState(current);
  return current;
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

export function appendAuditLog(entry: Omit<AuditLogEntry, 'id' | 'timestamp'>): AuditLogEntry {
  ensureDataDir();
  const full: AuditLogEntry = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ...entry,
  };
  fs.appendFileSync(AUDIT_FILE, JSON.stringify(full) + '\n', { mode: 0o600 });
  return full;
}

export function readAuditLogs(limit = 100): AuditLogEntry[] {
  ensureDataDir();
  if (!fs.existsSync(AUDIT_FILE)) {
    return [];
  }
  const content = fs.readFileSync(AUDIT_FILE, 'utf8').trim();
  if (!content) return [];
  const lines = content.split('\n');
  const slice = lines.slice(-Math.min(limit, 500));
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
  const state = loadState();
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
  state.assessments = state.assessments.filter((a) => keepAfter(a.completedAt || a.startedAt));
  state.evidence = state.evidence.filter((e) => keepAfter(e.createdAt));
  state.tasks = state.tasks.filter((t) => keepAfter(t.updatedAt));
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
