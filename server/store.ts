import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import type {
  AssessmentRecord,
  AuditLogEntry,
  BrainMessage,
  EvidenceItem,
  OperatorUser,
  QueuedTask,
  SecurityReport,
  TargetScope,
  WorkerJob,
  WorkerRecord,
} from '../src/types/fx1.ts';

export interface StoredOperator extends OperatorUser {
  passwordHash: string;
}

export interface StoredWorker extends WorkerRecord {
  tokenHash: string;
}

export interface FX1PersistedState {
  version: number;
  operators: StoredOperator[];
  scopes: TargetScope[];
  assessments: AssessmentRecord[];
  evidence: EvidenceItem[];
  reports: SecurityReport[];
  brainMessages: BrainMessage[];
  workers: StoredWorker[];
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

const DEFAULT_STATE: FX1PersistedState = {
  version: 1,
  operators: [],
  scopes: [],
  assessments: [],
  evidence: [],
  reports: [],
  brainMessages: [],
  workers: [],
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

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
}

let stateCache: FX1PersistedState | null = null;

export function loadState(): FX1PersistedState {
  if (stateCache) {
    return stateCache;
  }
  ensureDataDir();
  if (!fs.existsSync(STATE_FILE)) {
    stateCache = structuredClone(DEFAULT_STATE);
    saveState(stateCache);
    return stateCache;
  }
  try {
    const raw = fs.readFileSync(STATE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<FX1PersistedState>;
    stateCache = {
      ...structuredClone(DEFAULT_STATE),
      ...parsed,
      settings: {
        ...DEFAULT_STATE.settings,
        ...(parsed.settings || {}),
      },
    };
    return stateCache;
  } catch {
    stateCache = structuredClone(DEFAULT_STATE);
    return stateCache;
  }
}

export function saveState(next: FX1PersistedState): void {
  ensureDataDir();
  stateCache = next;
  const tmpFile = `${STATE_FILE}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(next, null, 2), { mode: 0o600 });
  fs.renameSync(tmpFile, STATE_FILE);
}

export function updateState(mutator: (draft: FX1PersistedState) => void): FX1PersistedState {
  const current = loadState();
  mutator(current);
  saveState(current);
  return current;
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
  const keepAfter = (iso: string) => {
    const ts = Date.parse(iso);
    if (Number.isNaN(ts) || ts >= cutoff) return true;
    removed++;
    return false;
  };
  state.assessments = state.assessments.filter((a) => keepAfter(a.completedAt || a.startedAt));
  state.evidence = state.evidence.filter((e) => keepAfter(e.createdAt));
  state.tasks = state.tasks.filter((t) => keepAfter(t.updatedAt));
  if (removed > 0) {
    saveState(state);
  }
  return removed;
}
