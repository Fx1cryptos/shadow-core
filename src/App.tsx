import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Brain,
  Eye,
  HeartPulse,
  LayoutDashboard,
  LogOut,
  Mic,
  Server,
  Settings,
  Shield,
  WifiOff,
} from 'lucide-react';
import type {
  AssessmentModuleId,
  AssessmentRecord,
  AuthSession,
  BrainActionProposal,
  BrainMessage,
  EvidenceItem,
  ModuleState,
  OrganId,
  SecurityReport,
  SyncQueueItem,
  SystemHealthSnapshot,
  TargetScope,
  ValidationStatus,
} from './types/fx1';
import { AuthGate } from './components/AuthGate';
import { BrainPanel } from './components/BrainPanel';
import { EmailOsintPanel } from './components/EmailOsintPanel';
import { EarsPanel } from './components/EarsPanel';
import { EyesPanel } from './components/EyesPanel';
import { HeartBreathingPanel } from './components/HeartBreathingPanel';
import { OrganTopology } from './components/OrganTopology';
import { MindPanel } from './components/MindPanel';
import { PWAInstallButton } from './components/PWAInstallButton';
import { SecurityToolsPanel } from './components/SecurityToolsPanel';
import { ShadowToolPanel } from './components/ShadowToolPanel';
import { ScannersWorkspace } from './components/ScannersWorkspace';
import { SettingsPanel } from './components/SettingsPanel';
import { WorkersPanel } from './components/WorkersPanel';
import { apiFetch, setAuthToken, signOut } from './lib/api';
import { createBrainSessionBoundary } from './lib/brainSession';
import {
  clearSyncedQueueItems,
  enqueueOfflineMutation,
  listSyncQueue,
  loadWorkspaceSnapshot,
  purgeLegacyBrainHistory,
  saveWorkspaceSnapshot,
  updateSyncQueueItem,
} from './lib/offlineStore';

type PrimaryTab = 'command' | 'brain' | 'perception' | 'scanners' | 'system';
type PerceptionSubTab = 'eyes' | 'ears';
type SystemSubTab = 'heart' | 'workers' | 'settings' | 'mind';

function isRestrictedEvidence(item: EvidenceItem): boolean {
  return item.dataClassification === 'private_camera' || item.kind === 'camera_capture' ||
    item.dataClassification === 'unclassified_visual' || item.mimeType.startsWith('image/') ||
    Boolean(item.cameraSourceId || item.cameraSiteId || item.previewDataUrl);
}

function withoutVisualPreviews(items: EvidenceItem[]): EvidenceItem[] {
  return items.map((item) =>
    item.dataClassification === 'private_camera' || item.dataClassification === 'unclassified_visual' ||
    item.kind === 'camera_capture' || item.mimeType.startsWith('image/')
      ? { ...item, previewDataUrl: undefined }
      : item
  );
}

function filterBrainEvidence(messages: BrainMessage[], evidence: EvidenceItem[], username: string, authorizedSites: string[]): BrainMessage[] {
  const evidenceById = new Map(evidence.map((item) => [item.id, item]));
  return messages.filter((message) => Array.isArray(message.contextEvidenceIds) &&
    message.contextEvidenceIds.every((id) => {
      const item = evidenceById.get(id);
      if (!item) return false;
      if (item.dataClassification === 'private_camera' || item.cameraSourceId || item.cameraSiteId || item.kind === 'camera_capture') {
        return Boolean(item.cameraSiteId && authorizedSites.includes(item.cameraSiteId));
      }
      return !isRestrictedEvidence(item) || item.createdBy === username;
    })
  );
}

export default function App() {
  const [authStatus, setAuthStatus] = useState<{
    loaded: boolean;
    needsSetup: boolean;
    hasEnvPasscode: boolean;
  }>({ loaded: false, needsSetup: false, hasEnvPasscode: false });
  const [session, setSession] = useState<AuthSession | null>(null);
  const [cleanupPending, setCleanupPending] = useState(false);
  const [brainBoundary] = useState(createBrainSessionBoundary);

  const [activeTab, setActiveTab] = useState<PrimaryTab>('command');
  const [scannerTab, setScannerTab] = useState<'assessments' | 'email' | 'wifi' | 'screen' | 'security'>('assessments');
  const scannerLabels = { assessments: 'Assessments', email: 'EmailOSINT', wifi: 'WiFi Tools', screen: 'Screen Reader', security: 'Security Tools' };
  const [perceptionTab, setPerceptionTab] = useState<PerceptionSubTab>('eyes');
  const [systemTab, setSystemTab] = useState<SystemSubTab>('heart');

  const [browserOnline, setBrowserOnline] = useState(
    typeof navigator !== 'undefined' ? navigator.onLine : true
  );
  const [health, setHealth] = useState<SystemHealthSnapshot | null>(null);
  const [scopes, setScopes] = useState<TargetScope[]>([]);
  const [assessments, setAssessments] = useState<AssessmentRecord[]>([]);
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [reports, setReports] = useState<SecurityReport[]>([]);
  const [brainMessages, setBrainMessages] = useState<BrainMessage[]>([]);
  const [syncQueue, setSyncQueue] = useState<SyncQueueItem[]>([]);

  const [eyesState, setEyesState] = useState<ModuleState>('ready');
  const [earsState, setEarsState] = useState<ModuleState>('ready');
  const [globalNotice, setGlobalNotice] = useState<string | null>(null);

  // Connectivity listeners
  useEffect(() => {
    const onOnline = () => setBrowserOnline(true);
    const onOffline = () => setBrowserOnline(false);
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    return () => {
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
    };
  }, []);

  // Load initial auth status and IndexedDB offline cache
  useEffect(() => {
    void (async () => {
      const cached = await loadWorkspaceSnapshot();
      setCleanupPending(!cached.historyCleared);
      if (cached.health) setHealth(cached.health);
      if (cached.scopes.length) setScopes(cached.scopes);
      if (cached.assessments.length) setAssessments(cached.assessments);
      if (cached.evidence.length) {
        setEvidence(cached.evidence.filter((item) => !isRestrictedEvidence(item)));
        void saveWorkspaceSnapshot({ evidence: withoutVisualPreviews(cached.evidence) });
      }
      if (cached.reports.length) setReports(cached.reports);
      setSyncQueue(await listSyncQueue());

      try {
        const status = await apiFetch<{ needsSetup: boolean; hasEnvPasscode: boolean }>(
          '/api/auth/status'
        );
        setAuthStatus({
          loaded: true,
          needsSetup: status.needsSetup,
          hasEnvPasscode: status.hasEnvPasscode,
        });
      } catch {
        setAuthStatus({ loaded: true, needsSetup: false, hasEnvPasscode: false });
      }
    })();
  }, []);

  const refreshHealth = useCallback(async (forceProbe = false) => {
    try {
      const snap = await apiFetch<SystemHealthSnapshot>(
        `/api/health${forceProbe ? '?probe=1' : ''}`
      );
      setHealth(snap);
      void saveWorkspaceSnapshot({ health: snap });
    } catch {
      // Keep last known snapshot when offline
    }
  }, []);

  const loadWorkspaceData = useCallback(async () => {
    if (!brainBoundary.isCurrent(session)) return;
    try {
      const [sRes, aRes, eRes, rRes, bRes] = await Promise.all([
        apiFetch<{ scopes: TargetScope[] }>('/api/scopes'),
        apiFetch<{ assessments: AssessmentRecord[] }>('/api/assessments'),
        apiFetch<{ evidence: EvidenceItem[] }>('/api/evidence'),
        apiFetch<{ reports: SecurityReport[] }>('/api/reports'),
        apiFetch<{ messages: BrainMessage[] }>('/api/brain/messages'),
      ]);
      if (!brainBoundary.isCurrent(session)) return;
      setScopes(sRes.scopes);
      setAssessments(aRes.assessments);
      setEvidence(eRes.evidence);
      setReports(rRes.reports);
      setBrainMessages((current) => {
        const owned = brainBoundary.ownMessages(session, bRes.messages);
        return owned === null ? current :
          filterBrainEvidence(owned, eRes.evidence, session.user.username, session.user.authorizedSites || []);
      });
      void saveWorkspaceSnapshot({
        scopes: sRes.scopes,
        assessments: aRes.assessments,
        evidence: withoutVisualPreviews(eRes.evidence),
        reports: rRes.reports,
      });
    } catch {
      // The offline workspace contains no private history. Never restore old history on failure.
      setBrainMessages((current) => brainBoundary.isCurrent(session) ? [] : current);
    }
  }, [session, brainBoundary]);

  useEffect(() => {
    const authorizedSites = new Set(session?.user.authorizedSites || []);
    setEvidence((current) => current.filter((item) =>
      item.dataClassification === 'private_camera' || item.cameraSourceId || item.cameraSiteId || item.kind === 'camera_capture'
        ? Boolean(item.cameraSiteId && authorizedSites.has(item.cameraSiteId))
        : !isRestrictedEvidence(item) || item.createdBy === session?.user.username
    ));
    setBrainMessages((current) => {
      const owned = brainBoundary.ownMessages(session, current);
      return owned === null ? current :
        filterBrainEvidence(owned, evidence, session!.user.username, [...authorizedSites]);
    });
  }, [session?.user.id, session?.user.username, session?.user.authorizedSites]);

  useEffect(() => {
    if (!session) return;
    void refreshHealth(true);
    void loadWorkspaceData();
    const timer = setInterval(() => {
      void refreshHealth(false);
    }, 10_000);
    return () => clearInterval(timer);
  }, [session, refreshHealth, loadWorkspaceData]);

  // Reconcile IndexedDB offline queue
  const handleReconcileSync = useCallback(async () => {
    if (!session || !browserOnline) return;
    const queue = await listSyncQueue();
    const pending = queue.filter((q) => q.status === 'pending');
    if (pending.length === 0) return;

    try {
      const res = await apiFetch<{
        results: Array<{ clientMutationId: string; status: 'synced' | 'conflict' | 'failed'; detail?: string }>;
      }>('/api/sync/reconcile', {
        method: 'POST',
        body: JSON.stringify({ items: pending }),
      });

      for (const r of res.results) {
        const orig = pending.find((p) => p.clientMutationId === r.clientMutationId);
        if (orig) {
          await updateSyncQueueItem({
            ...orig,
            status: r.status,
            error: r.detail,
          });
        }
      }
      await clearSyncedQueueItems();
      setSyncQueue(await listSyncQueue());
      await loadWorkspaceData();
      await refreshHealth(true);
      setGlobalNotice(`Synchronized ${res.results.length} queued offline record(s).`);
    } catch {
      // Remain queued until connectivity stabilizes
    }
  }, [session, browserOnline, loadWorkspaceData, refreshHealth]);

  useEffect(() => {
    if (browserOnline && health?.internetConnected && session) {
      void handleReconcileSync();
    }
  }, [browserOnline, health?.internetConnected, session, handleReconcileSync]);

  const handleQueueOfflineTask = async (
    scopeId: string,
    target: string,
    moduleId: AssessmentModuleId
  ) => {
    await enqueueOfflineMutation({
      clientMutationId: crypto.randomUUID(),
      kind: 'queue_assessment',
      payload: { scopeId, target, moduleId },
      createdAt: new Date().toISOString(),
    });
    setSyncQueue(await listSyncQueue());
  };

  const handleSelectOrgan = (organ: OrganId) => {
    if (organ === 'brain') {
      setActiveTab('brain');
    } else if (organ === 'eyes') {
      setActiveTab('perception');
      setPerceptionTab('eyes');
    } else if (organ === 'ears') {
      setActiveTab('perception');
      setPerceptionTab('ears');
    } else {
      setActiveTab('system');
      setSystemTab('heart');
    }
  };

  const handleApproveBrainProposal = async (proposal: BrainActionProposal) => {
    if (!proposal.scopeId) {
      setActiveTab('scanners');
      return;
    }
    try {
      const res = await apiFetch<{ assessment?: AssessmentRecord; queued?: boolean; message?: string }>(
        '/api/assessments/run',
        {
          method: 'POST',
          body: JSON.stringify({
            scopeId: proposal.scopeId,
            target: proposal.target,
            moduleId: proposal.moduleId,
            queueIfOffline: true,
          }),
        }
      );
      if (res.assessment) {
        setAssessments((prev) => [res.assessment!, ...prev]);
        setGlobalNotice(`Completed approved action: ${res.assessment.summary}`);
      } else if (res.queued) {
        setGlobalNotice(res.message || 'Queued authorized action in Breathing.');
      }
      await refreshHealth(false);
    } catch (err) {
      setGlobalNotice(err instanceof Error ? err.message : 'Proposal blocked by policy.');
    }
  };

  const appendBrainMessages = (u: BrainMessage, b: BrainMessage) => {
    setBrainMessages((previous) => {
      const owned = brainBoundary.ownMessages(session, [u, b]);
      return owned === null ? previous : [...previous, ...owned];
    });
  };

  const changeSession = (next: AuthSession | null) => {
    brainBoundary.change(next, () => setBrainMessages([]));
    setSession(next);
    retryCleanup();
  };

  const handleDispatchVoiceToBrain = async (transcript: string, confirmationToken: string, transcriptSha256: string): Promise<string | null> => {
    if (!brainBoundary.isCurrent(session)) return null;
    const res = await apiFetch<{ userMessage: BrainMessage; brainMessage: BrainMessage }>(
      '/api/brain/query',
      {
        method: 'POST',
        body: JSON.stringify({ prompt: transcript, earsDispatchToken: confirmationToken, earsTranscriptSha256: transcriptSha256 }),
      }
    );
    const owned = brainBoundary.ownMessages(session, [res.userMessage, res.brainMessage]);
    if (owned?.length !== 2) return null;
    appendBrainMessages(res.userMessage, res.brainMessage);
    return res.brainMessage.content;
  };

  const handleSignOut = () => {
    signOut(() => {
      changeSession(null);
      setEvidence((current) => current.filter((item) => !isRestrictedEvidence(item)));
    });
  };

  function retryCleanup() {
    void purgeLegacyBrainHistory().then((ok) => setCleanupPending(!ok));
  }
  const cleanupNotice = cleanupPending && (
    <div role="alert" className="fixed bottom-20 inset-x-4 z-50 bg-amber-100 text-black p-3">
      Private history cleanup is pending. Close other tabs and allow browser storage.
      <button className="ml-2 underline" onClick={retryCleanup}>Retry cleanup</button>
    </div>
  );

  if (!authStatus.loaded) {
    return (
      <div className="min-h-screen bg-[#0b0f14] flex items-center justify-center text-sm text-slate-400">
        Initializing FX1 Heart...
      </div>
    );
  }

  if (!session) {
    return (
      <>{cleanupNotice}<AuthGate
        needsSetup={authStatus.needsSetup}
        hasEnvPasscode={authStatus.hasEnvPasscode}
        onAuthenticated={changeSession}
      /></>
    );
  }

  const effectiveOnline = Boolean(browserOnline && (health?.internetConnected ?? true));

  return (
    <div className="min-h-screen bg-[#0b0f14] text-slate-100 pb-20 md:pb-10">
      {cleanupNotice}
      {/* Desktop 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-30 border-b border-slate-800 bg-[#0b0f14]/95 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-8 px-4 py-3 sm:px-6">
          {/* Zone 1: Single text element wordmark */}
          <button
            type="button"
            onClick={() => setActiveTab('command')}
            className="text-lg font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0"
          >
            FX1 White Hacker
          </button>

          {/* Zone 2: 5 concise single-line nav links */}
          <nav aria-label="Primary" className="hidden md:flex items-center gap-6 text-sm font-medium">
            {(
              [
                { id: 'command', label: 'Command' },
                { id: 'brain', label: 'Brain' },
                { id: 'perception', label: 'Perception' },
                { id: 'scanners', label: 'Scanners' },
                { id: 'system', label: 'System' },
              ] as Array<{ id: PrimaryTab; label: string }>
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`py-1 transition-colors whitespace-nowrap shrink-0 border-b-2 ${
                  activeTab === item.id
                    ? 'border-emerald-500 text-slate-100'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>

          {/* Zone 3: 1 primary action */}
          <div className="flex items-center gap-3 shrink-0">
            <PWAInstallButton />
            <button
              type="button"
              onClick={handleSignOut}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-lg border border-slate-700 bg-[#121821] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-slate-500 whitespace-nowrap shrink-0"
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
              Sign Out
            </button>
          </div>
        </div>
      </header>

      {/* Honest Offline / Global Notice Strip */}
      {(!effectiveOnline || globalNotice) && (
        <div className="border-b border-slate-800 bg-[#121821]">
          <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 px-4 py-2 text-xs sm:px-6">
            {!effectiveOnline && (
              <div className="flex items-center gap-2 text-amber-300">
                <WifiOff className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>
                  {health?.airGapForced
                    ? 'Air-Gap Forced Mode: Cloud services disabled. Local deterministic engine & IndexedDB active.'
                    : 'Offline Mode: Cached records, local Nmap parsing, and deterministic reasoning remain operational.'}
                </span>
              </div>
            )}
            {globalNotice && (
              <div className="flex items-center gap-3 text-emerald-300">
                <span>{globalNotice}</span>
                <button
                  type="button"
                  onClick={() => setGlobalNotice(null)}
                  className="text-slate-400 hover:text-slate-200"
                >
                  Dismiss
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Main Content Container */}
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 space-y-8">
        {activeTab === 'command' && (
          <>
            <OrganTopology
              health={health}
              eyesState={eyesState}
              earsState={earsState}
              browserOnline={browserOnline}
              onSelectOrgan={handleSelectOrgan}
            />

            {/* Command Summary Row */}
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
              <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
                <h3 className="text-sm font-semibold text-slate-100">Authorized Scopes & Assessments</h3>
                <div className="mt-3 grid grid-cols-2 gap-4 text-xs tabular-nums">
                  <div>
                    <div className="text-slate-400">Approved Scopes</div>
                    <div className="mt-1 text-2xl font-bold text-slate-100">
                      {scopes.filter((s) => s.approved).length}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-400">Assessments Run</div>
                    <div className="mt-1 text-2xl font-bold text-slate-100">{assessments.length}</div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveTab('scanners')}
                  className="mt-4 min-h-[40px] w-full rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs font-medium text-slate-200 hover:border-emerald-500"
                >
                  Open Security Assessment Workspace
                </button>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
                <h3 className="text-sm font-semibold text-slate-100">Evidence & Validation Gate</h3>
                <div className="mt-3 grid grid-cols-2 gap-4 text-xs tabular-nums">
                  <div>
                    <div className="text-slate-400">Visual / Doc Items</div>
                    <div className="mt-1 text-2xl font-bold text-slate-100">{evidence.length}</div>
                  </div>
                  <div>
                    <div className="text-slate-400">Unverified Items</div>
                    <div className="mt-1 text-2xl font-bold text-amber-400">
                      {evidence.filter((e) => e.validationStatus === 'unverified').length}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setActiveTab('perception');
                    setPerceptionTab('eyes');
                  }}
                  className="mt-4 min-h-[40px] w-full rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs font-medium text-slate-200 hover:border-emerald-500"
                >
                  Inspect Evidence in Eyes
                </button>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
                <h3 className="text-sm font-semibold text-slate-100">Continuity & Workers</h3>
                <div className="mt-3 grid grid-cols-2 gap-4 text-xs tabular-nums">
                  <div>
                    <div className="text-slate-400">Online Workers</div>
                    <div className="mt-1 text-2xl font-bold text-slate-100">
                      {health?.activeWorkerCount ?? 0}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-400">Pending Sync</div>
                    <div className="mt-1 text-2xl font-bold text-slate-100">
                      {syncQueue.filter((s) => s.status === 'pending').length}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setActiveTab('system');
                    setSystemTab('workers');
                  }}
                  className="mt-4 min-h-[40px] w-full rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs font-medium text-slate-200 hover:border-emerald-500"
                >
                  Manage Kali WSL Workers
                </button>
              </div>
            </div>
          </>
        )}

        {activeTab === 'brain' && (
          <BrainPanel
            messages={brainMessages}
            providers={health?.providers || []}
            evidence={evidence}
            internetConnected={effectiveOnline}
            onNewMessages={appendBrainMessages}
            onApproveProposal={(p) => void handleApproveBrainProposal(p)}
          />
        )}

        {activeTab === 'perception' && (
          <div className="space-y-6">
            <div className="inline-flex rounded-lg border border-slate-800 bg-[#121821] p-1">
              <button
                type="button"
                onClick={() => setPerceptionTab('eyes')}
                className={`inline-flex min-h-[40px] items-center gap-2 rounded-md px-4 py-1.5 text-xs font-medium transition-colors ${
                  perceptionTab === 'eyes'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Eye className="h-4 w-4" aria-hidden="true" />
                The Eyes (Visual)
              </button>
              <button
                type="button"
                onClick={() => setPerceptionTab('ears')}
                className={`inline-flex min-h-[40px] items-center gap-2 rounded-md px-4 py-1.5 text-xs font-medium transition-colors ${
                  perceptionTab === 'ears'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Mic className="h-4 w-4" aria-hidden="true" />
                The Ears (Voice)
              </button>
            </div>

            {perceptionTab === 'eyes' ? (
              <EyesPanel
                evidence={evidence}
                scopes={scopes}
                internetConnected={effectiveOnline}
                eyesState={eyesState}
                userRole={session.user.role}
                onStateChange={setEyesState}
                onEvidenceAdded={(item) =>
                  setEvidence((prev) => {
                    const next = [item, ...prev];
                    void saveWorkspaceSnapshot({ evidence: withoutVisualPreviews(next) });
                    return next;
                  })
                }
                onEvidenceUpdated={(item) =>
                  setEvidence((prev) => prev.map((e) => (e.id === item.id ? item : e)))
                }
                onEvidenceDeleted={(id) => {
                  setEvidence((prev) => {
                    const next = prev.filter((item) => item.id !== id);
                    void saveWorkspaceSnapshot({ evidence: withoutVisualPreviews(next) });
                    return next;
                  });
                  setReports((prev) => {
                    const next = prev.filter((report) => !report.evidenceIds.includes(id));
                    void saveWorkspaceSnapshot({ reports: next });
                    return next;
                  });
                  setBrainMessages((prev) => brainBoundary.isCurrent(session)
                    ? prev.filter((message) => !message.contextEvidenceIds?.includes(id)) : prev);
                }}
              />
            ) : (
              <EarsPanel
                earsState={earsState}
                internetConnected={effectiveOnline}
                onStateChange={setEarsState}
                onDispatchToBrain={handleDispatchVoiceToBrain}
              />
            )}
          </div>
        )}

        {activeTab === 'scanners' && (
          <nav aria-label="Scanner tools" className="mb-4 flex flex-wrap gap-2">
            {(Object.keys(scannerLabels) as (keyof typeof scannerLabels)[]).filter(tab =>
              tab === 'assessments' || (tab === 'screen' ? session.user.role === 'admin' : session.user.role !== 'viewer')
            ).map(tab => (
              <button key={tab} type="button" aria-pressed={scannerTab === tab}
                className="rounded border border-slate-700 px-3 py-2 text-sm aria-pressed:border-emerald-400"
                onClick={() => setScannerTab(tab)}>
                {scannerLabels[tab]}
              </button>
            ))}
          </nav>
        )}
        {activeTab === 'scanners' && scannerTab === 'security' && session.user.role !== 'viewer' && <SecurityToolsPanel key={session.user.id} />}
        {activeTab === 'scanners' && scannerTab === 'email' && session.user.role !== 'viewer' && (
          <EmailOsintPanel key={session.user.id} />
        )}
        {activeTab === 'scanners' && ((scannerTab === 'wifi' && session.user.role !== 'viewer') ||
          (scannerTab === 'screen' && session.user.role === 'admin')) && (
          <ShadowToolPanel key={session.user.id + scannerTab} tool={scannerTab} />
        )}
        {activeTab === 'scanners' && (scannerTab === 'assessments' || session.user.role === 'viewer') && (
          <ScannersWorkspace
            scopes={scopes}
            assessments={assessments}
            reports={reports}
            userRole={session.user.role}
            internetConnected={effectiveOnline}
            onScopeAdded={(s) => setScopes((prev) => [s, ...prev])}
            onScopeUpdated={(s) =>
              setScopes((prev) => prev.map((item) => (item.id === s.id ? s : item)))
            }
            onAssessmentAdded={(a) =>
              setAssessments((prev) => {
                const next = [a, ...prev];
                void saveWorkspaceSnapshot({ assessments: next });
                return next;
              })
            }
            onFindingValidated={(assessmentId, findingId, status: ValidationStatus) =>
              setAssessments((prev) =>
                prev.map((a) =>
                  a.id === assessmentId
                    ? {
                        ...a,
                        findings: a.findings.map((f) =>
                          f.id === findingId ? { ...f, validationStatus: status } : f
                        ),
                      }
                    : a
                )
              )
            }
            onReportAdded={(r) => setReports((prev) => [r, ...prev])}
            onQueueOfflineTask={handleQueueOfflineTask}
          />
        )}

        {activeTab === 'system' && (
          <div className="space-y-6">
            <div className="inline-flex flex-wrap rounded-lg border border-slate-800 bg-[#121821] p-1">
              <button
                type="button"
                onClick={() => setSystemTab('heart')}
                className={`inline-flex min-h-[40px] items-center gap-2 rounded-md px-4 py-1.5 text-xs font-medium transition-colors ${
                  systemTab === 'heart'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <HeartPulse className="h-4 w-4" aria-hidden="true" />
                Heart & Breathing
              </button>
              <button
                type="button"
                onClick={() => setSystemTab('mind')}
                className={`inline-flex min-h-[40px] items-center gap-2 rounded-md px-4 py-1.5 text-xs font-medium transition-colors ${
                  systemTab === 'mind'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Shield className="h-4 w-4" aria-hidden="true" />
                MIND Memory
              </button>
              <button
                type="button"
                onClick={() => setSystemTab('workers')}
                className={`inline-flex min-h-[40px] items-center gap-2 rounded-md px-4 py-1.5 text-xs font-medium transition-colors ${
                  systemTab === 'workers'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Server className="h-4 w-4" aria-hidden="true" />
                Kali Workers
              </button>
              <button
                type="button"
                onClick={() => setSystemTab('settings')}
                className={`inline-flex min-h-[40px] items-center gap-2 rounded-md px-4 py-1.5 text-xs font-medium transition-colors ${
                  systemTab === 'settings'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Settings className="h-4 w-4" aria-hidden="true" />
                Settings & RBAC
              </button>
            </div>

            {systemTab === 'heart' && (
              <HeartBreathingPanel
                health={health}
                browserOnline={browserOnline}
                syncQueue={syncQueue}
                onRefreshHealth={() => refreshHealth(true)}
                onReconcileSync={handleReconcileSync}
              />
            )}
            {systemTab === 'workers' && (
              <WorkersPanel scopes={scopes} userRole={session.user.role} />
            )}
            {systemTab === 'settings' && (
              <SettingsPanel
                health={health}
                userRole={session.user.role}
                currentOperatorId={session.user.id}
                onSettingsUpdated={() => refreshHealth(true)}
              />
            )}
            {systemTab === 'mind' && (
              <MindPanel
                userRole={session.user.role}
                currentOperatorId={session.user.id}
              />
            )}
          </div>
        )}
      </main>

      {/* Mobile Thumb-Zone Bottom Navigation Bar (56px height, <=15% combined cap) */}
      <nav
        aria-label="Mobile Navigation"
        className="fixed bottom-0 left-0 right-0 z-40 grid h-14 grid-cols-5 border-t border-slate-800 bg-[#0b0f14]/95 backdrop-blur-md pb-safe md:hidden"
      >
        {(
          [
            { id: 'command', label: 'Command', icon: <LayoutDashboard className="h-5 w-5" /> },
            { id: 'brain', label: 'Brain', icon: <Brain className="h-5 w-5" /> },
            { id: 'perception', label: 'Sensors', icon: <Eye className="h-5 w-5" /> },
            { id: 'scanners', label: 'Scans', icon: <Shield className="h-5 w-5" /> },
            { id: 'system', label: 'Heart', icon: <Activity className="h-5 w-5" /> },
          ] as Array<{ id: PrimaryTab; label: string; icon: React.ReactNode }>
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={`flex min-h-[44px] flex-col items-center justify-center text-[10px] font-medium ${
              activeTab === tab.id ? 'text-emerald-400' : 'text-slate-400'
            }`}
          >
            {tab.icon}
            <span className="mt-0.5">{tab.label}</span>
          </button>
        ))}
      </nav>
    </div>
  );
}
