import type {
  AssessmentRecord,
  EvidenceItem,
  SecurityReport,
  SyncQueueItem,
  SystemHealthSnapshot,
  TargetScope,
} from '../types/fx1';

const DB_NAME = 'fx1-local-db';
const DB_VERSION = 1;
const LEGACY_BRAIN_KEY = 'brainMessages';

const STORES = {
  CACHE: 'cache',
  SYNC_QUEUE: 'sync_queue',
} as const;

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORES.CACHE)) {
        db.createObjectStore(STORES.CACHE, { keyPath: 'key' });
      }
      if (!db.objectStoreNames.contains(STORES.SYNC_QUEUE)) {
        db.createObjectStore(STORES.SYNC_QUEUE, { keyPath: 'clientMutationId' });
      }
    };
    let blocked = false;
    req.onblocked = () => {
      blocked = true;
      reject(new Error('IndexedDB upgrade blocked'));
    };
    req.onsuccess = () => blocked ? req.result.close() : resolve(req.result);
    req.onerror = () => reject(req.error || new Error('Failed to open IndexedDB'));
  });
}

export async function cacheSet<T>(key: string, value: T): Promise<void> {
  if (key === LEGACY_BRAIN_KEY) return;
  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORES.CACHE, 'readwrite');
      tx.objectStore(STORES.CACHE).put({
        key,
        value,
        updatedAt: new Date().toISOString(),
      });
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    // Gracefully ignore when IndexedDB is restricted
  }
}

export async function cacheGet<T>(key: string): Promise<T | null> {
  if (key === LEGACY_BRAIN_KEY) return null;
  try {
    const db = await openDb();
    return await new Promise<T | null>((resolve, reject) => {
      const tx = db.transaction(STORES.CACHE, 'readonly');
      const req = tx.objectStore(STORES.CACHE).get(key);
      req.onsuccess = () => {
        const res = req.result as { value: T } | undefined;
        resolve(res ? res.value : null);
      };
      req.onerror = () => reject(req.error);
    });
  } catch {
    return null;
  }
}

export async function purgeLegacyBrainHistory(): Promise<boolean> {
  try {
    const db = await openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORES.CACHE, 'readwrite');
        tx.oncomplete = () => resolve();
        tx.onabort = () => reject(tx.error);
        tx.onerror = () => reject(tx.error);
        tx.objectStore(STORES.CACHE).delete(LEGACY_BRAIN_KEY);
      });
    } finally {
      db.close();
    }
    return true;
  } catch {
    return false;
  }
}

export interface OfflineWorkspaceSnapshot {
  health: SystemHealthSnapshot | null;
  scopes: TargetScope[];
  assessments: AssessmentRecord[];
  evidence: EvidenceItem[];
  reports: SecurityReport[];
}

export async function saveWorkspaceSnapshot(snapshot: Partial<OfflineWorkspaceSnapshot>): Promise<void> {
  for (const [k, v] of Object.entries(snapshot)) {
    if (v !== undefined) {
      await cacheSet(k, v);
    }
  }
}

export async function loadWorkspaceSnapshot(): Promise<OfflineWorkspaceSnapshot & { historyCleared: boolean }> {
  const [health, scopes, assessments, evidence, reports, historyCleared] = await Promise.all([
    cacheGet<SystemHealthSnapshot>('health'),
    cacheGet<TargetScope[]>('scopes'),
    cacheGet<AssessmentRecord[]>('assessments'),
    cacheGet<EvidenceItem[]>('evidence'),
    cacheGet<SecurityReport[]>('reports'),
    purgeLegacyBrainHistory(),
  ]);
  return {
    historyCleared,
    health,
    scopes: scopes || [],
    assessments: assessments || [],
    evidence: evidence || [],
    reports: reports || [],
  };
}

export async function enqueueOfflineMutation(
  item: Omit<SyncQueueItem, 'status'>
): Promise<SyncQueueItem> {
  const full: SyncQueueItem = {
    ...item,
    status: 'pending',
  };
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORES.SYNC_QUEUE, 'readwrite');
    tx.objectStore(STORES.SYNC_QUEUE).put(full);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  return full;
}

export async function listSyncQueue(): Promise<SyncQueueItem[]> {
  try {
    const db = await openDb();
    return await new Promise<SyncQueueItem[]>((resolve, reject) => {
      const tx = db.transaction(STORES.SYNC_QUEUE, 'readonly');
      const req = tx.objectStore(STORES.SYNC_QUEUE).getAll();
      req.onsuccess = () => {
        const items = (req.result as SyncQueueItem[]) || [];
        items.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
        resolve(items);
      };
      req.onerror = () => reject(req.error);
    });
  } catch {
    return [];
  }
}

export async function updateSyncQueueItem(item: SyncQueueItem): Promise<void> {
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORES.SYNC_QUEUE, 'readwrite');
    tx.objectStore(STORES.SYNC_QUEUE).put(item);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function clearSyncedQueueItems(): Promise<void> {
  const items = await listSyncQueue();
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORES.SYNC_QUEUE, 'readwrite');
    const store = tx.objectStore(STORES.SYNC_QUEUE);
    for (const item of items) {
      if (item.status === 'synced') {
        store.delete(item.clientMutationId);
      }
    }
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}
