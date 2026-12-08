import {strictRuntime} from './runtime.ts';
import { spawnSync } from 'node:child_process';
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
  disabled?: boolean;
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
  walletWatchlist?: (import('../src/types/wallet.ts').WatchedWallet & { ownerId: string })[];
  operators: StoredOperator[];
  lessons?:import('./knowledge.ts').Lesson[];
  briefs?:import('./knowledge.ts').Brief[];
  nextBriefAt?:number;
  authSessions?: { id: string; subject: string; expires: number; touched: number; revoked: boolean }[];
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

if (process.env.FX1_DATA_DIR !== undefined && !path.isAbsolute(process.env.FX1_DATA_DIR))
  throw new Error('FX1_DATA_DIR must be absolute.');
const DATA_DIR = process.env.FX1_DATA_DIR ?? path.resolve(process.cwd(), '.fx1-data');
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

let volume:{dir:number;dev:number;audit:number;state:number}|undefined;
function verifyMountedStore():void {
  if(!strictRuntime)return;
  const d=fs.lstatSync(DATA_DIR), a=fs.lstatSync(AUDIT_FILE), f=fs.lstatSync(STATE_FILE);
  if(!volume || d.dev!==volume.dev || d.ino!==volume.dir || a.ino!==volume.audit || f.ino!==volume.state ||
    !d.isDirectory() || !a.isFile() || !f.isFile() || [d,a,f].some(s=>s.dev!==d.dev || s.uid!==process.getuid?.() || (s.mode&0o077)))
    throw new Error('Configured storage unavailable.');
}
function ensureDataDir(): void {
  if(strictRuntime){verifyMountedStore();return}
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
}

let stateCache: FX1PersistedState | null = null;

export function loadState(): FX1PersistedState {
  if (stateCache) {
    verifyMountedStore();
    return stateCache;
  }
  const production = strictRuntime;
  if (!production) ensureDataDir();
  if (!fs.existsSync(STATE_FILE)) {
    if (production) throw new Error('Existing operator store unavailable.');
    stateCache = structuredClone(DEFAULT_STATE);
    saveState(stateCache);
    return stateCache;
  }
  try {
    if (production) {
      for (const [file,dir] of [[DATA_DIR,true],[STATE_FILE,false],[AUDIT_FILE,false]] as const) {
        const st = fs.lstatSync(file);
        if ((dir ? !st.isDirectory() : !st.isFile() || st.nlink !== 1) || fs.realpathSync(file) !== file ||
            st.uid !== process.getuid?.() || (st.mode & 0o077)) throw new Error('Unsafe storage.');
        fs.accessSync(file, fs.constants.R_OK | fs.constants.W_OK | (dir ? fs.constants.X_OK : 0));
      }
      // A kernel lock survives child exit via the shared open file description.
      // It is released on process exit, including a crash.
      const fd = fs.openSync(DATA_DIR, 'r');
      if (spawnSync('flock',['-n','3'],{stdio:['ignore','ignore','ignore',fd]}).status !== 0) {
        fs.closeSync(fd); throw new Error('Exclusive storage unavailable.');
      }
      const audit = fs.readFileSync(AUDIT_FILE,'utf8');
      if (!audit.endsWith('\n') || !audit.trimEnd().split('\n').every(line => {
        const e=JSON.parse(line); return typeof e.id==='string' && Number.isFinite(Date.parse(e.timestamp)) && typeof e.action==='string';
      })) throw new Error('Invalid audit history.');
    }
    const raw = fs.readFileSync(STATE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<FX1PersistedState>;
    if (production && (parsed.version !== 1 || !Array.isArray(parsed.operators) ||
        !parsed.operators.some(op=>op.role==='admin' && !op.disabled && op.id===process.env.FX1_OWNER_ID) ||
        new Set(parsed.operators.map(op=>op.id)).size !== parsed.operators.length ||
        new Set(parsed.operators.map(op=>op.username.trim().toLowerCase())).size !== parsed.operators.length ||
        !parsed.operators.every(op => op && typeof op.id === 'string' && typeof op.username === 'string' && !!op.username.trim() && op.username===op.username.trim() && !!op.id.trim() && op.id!=='env-admin' && (op.disabled===undefined || typeof op.disabled==='boolean') &&
          ['admin', 'analyst', 'viewer'].includes(op.role) &&
          typeof op.passwordHash === 'string' && /^[0-9a-f]{32}:[0-9a-f]{128}$/i.test(op.passwordHash)))) {
      throw new Error('Invalid operator records.');
    }
    if(production){
      for(const k of ['scopes','assessments','evidence','reports','brainMessages','workers','workerJobs','tasks','reconciledClientIds','lessons','briefs','authSessions'] as const)
        if(parsed[k]!==undefined && !Array.isArray(parsed[k]))throw new Error('Invalid state collection.');
      if (parsed.walletWatchlist !== undefined && (!Array.isArray(parsed.walletWatchlist) || !parsed.walletWatchlist.every(
        entry => entry && [entry.ownerId, entry.network, entry.address, entry.createdAt].every(v => typeof v === 'string' && v.length > 0 && v.length <= 128)
      ))) throw new Error('Invalid wallet watchlist.');
      if(parsed.authSessions && !parsed.authSessions.every(r=>r && typeof r.subject==='string' && typeof r.id==='string' && typeof r.revoked==='boolean' && Number.isFinite(r.expires) && Number.isFinite(r.touched)))throw new Error('Invalid sessions.');
      const d=fs.statSync(DATA_DIR);volume={dev:d.dev,dir:d.ino,audit:fs.statSync(AUDIT_FILE).ino,state:fs.statSync(STATE_FILE).ino};
    }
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
    if (production) throw new Error('Existing operator store unreadable.');
    stateCache = structuredClone(DEFAULT_STATE);
    return stateCache;
  }
  const initialState = structuredClone(DEFAULT_STATE);
  saveState(initialState);
  return initialState;
}

export function saveState(next: FX1PersistedState): void {
  ensureDataDir();
  const tmpFile = `${STATE_FILE}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(next, null, 2), { mode: 0o600, flag: 'wx', flush: true });
  fs.renameSync(tmpFile, STATE_FILE);
  if(volume)volume.state=fs.statSync(STATE_FILE).ino;
  const dir=fs.openSync(DATA_DIR,'r');try{fs.fsyncSync(dir)}finally{fs.closeSync(dir)}
  stateCache = next;
}

export function updateState(mutator: (draft: FX1PersistedState) => void): FX1PersistedState {
  const current = structuredClone(loadState());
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
  const fd=fs.openSync(AUDIT_FILE, fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW |
    (strictRuntime?0:fs.constants.O_CREAT),0o600);
  try {fs.writeFileSync(fd,JSON.stringify(full)+'\n');fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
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
