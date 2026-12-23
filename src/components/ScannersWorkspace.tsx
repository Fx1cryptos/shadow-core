import { InvestigationDesk } from "./InvestigationDesk";
import React, { useState } from 'react';
import { CheckCircle2, FileDown, FileText, Play, Plus, Shield, ShieldCheck } from 'lucide-react';
import type {
  AssessmentModuleId,
  AssessmentRecord,
  SecurityReport,
  TargetScope,
  UserRole,
  ValidationStatus,
} from '../types/fx1';
import { apiFetch } from '../lib/api';

interface ScannersWorkspaceProps {
  scopes: TargetScope[];
  assessments: AssessmentRecord[];
  reports: SecurityReport[];
  userRole: UserRole;
  internetConnected: boolean;
  onScopeAdded: (scope: TargetScope) => void;
  onScopeUpdated: (scope: TargetScope) => void;
  onAssessmentAdded: (assessment: AssessmentRecord) => void;
  onFindingValidated: (assessmentId: string, findingId: string, status: ValidationStatus) => void;
  onReportAdded: (report: SecurityReport) => void;
  onQueueOfflineTask: (scopeId: string, target: string, moduleId: AssessmentModuleId) => Promise<void>;
}

const MODULE_OPTIONS: Array<{ id: AssessmentModuleId; label: string; desc: string }> = [
  { id: 'dns_intel', label: 'DNS & Domain Intelligence', desc: 'A, AAAA, MX, NS, TXT, SOA passive DNS resolution' },
  { id: 'ip_intel', label: 'IP & Reverse DNS Intelligence', desc: 'Public IP verification and PTR lookup' },
  { id: 'email_sec', label: 'Email Security (SPF/DKIM/DMARC)', desc: 'Inspect SPF syntax, DMARC policy, and DKIM selectors' },
  { id: 'http_headers', label: 'HTTP Security Headers Audit', desc: 'Check HSTS, CSP, X-Frame-Options, Referrer-Policy' },
  { id: 'nmap_import', label: 'Nmap XML / Text Evidence Import', desc: 'Parse Nmap output as unverified evidence for review' },
];

export const ScannersWorkspace: React.FC<ScannersWorkspaceProps> = ({
  scopes,
  assessments,
  reports,
  userRole,
  internetConnected,
  onScopeAdded,
  onScopeUpdated,
  onAssessmentAdded,
  onFindingValidated,
  onReportAdded,
  onQueueOfflineTask,
}) => {
  // Scope form
  const [scopeName, setScopeName] = useState('');
  const [scopeTarget, setScopeTarget] = useState('');
  const [authRef, setAuthRef] = useState('');
  const [ownerContact, setOwnerContact] = useState('');
  const [scopeError, setScopeError] = useState<string | null>(null);
  const [creatingScope, setCreatingScope] = useState(false);

  // Runner form
  const [selectedScopeId, setSelectedScopeId] = useState('');
  const [selectedModule, setSelectedModule] = useState<AssessmentModuleId>('http_headers');
  const [nmapContent, setNmapContent] = useState('');
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [runNotice, setRunNotice] = useState<string | null>(null);
  const [generatingReport, setGeneratingReport] = useState(false);

  const activeScope = scopes.find((s) => s.id === selectedScopeId) || scopes.find((s) => s.approved);

  const handleCreateScope = async (e: React.FormEvent) => {
    e.preventDefault();
    setScopeError(null);
    setCreatingScope(true);
    try {
      const res = await apiFetch<{ scope: TargetScope }>('/api/scopes', {
        method: 'POST',
        body: JSON.stringify({
          name: scopeName,
          target: scopeTarget,
          authorizationRef: authRef,
          ownerContact,
          approved: userRole === 'admin',
        }),
      });
      onScopeAdded(res.scope);
      setSelectedScopeId(res.scope.id);
      setScopeName('');
      setScopeTarget('');
      setAuthRef('');
      setOwnerContact('');
    } catch (err) {
      setScopeError(err instanceof Error ? err.message : 'Failed to create target scope.');
    } finally {
      setCreatingScope(false);
    }
  };

  const handleToggleApproval = async (scope: TargetScope) => {
    try {
      const res = await apiFetch<{ scope: TargetScope }>(`/api/scopes/${scope.id}/approve`, {
        method: 'PATCH',
        body: JSON.stringify({ approved: !scope.approved }),
      });
      onScopeUpdated(res.scope);
    } catch (err) {
      setScopeError(err instanceof Error ? err.message : 'Failed to update approval.');
    }
  };

  const handleRunAssessment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeScope) {
      setRunError('Create and approve an Authorized Target Scope before running an assessment.');
      return;
    }
    setRunError(null);
    setRunNotice(null);
    setRunning(true);

    try {
      if (!internetConnected && selectedModule !== 'nmap_import') {
        await onQueueOfflineTask(activeScope.id, activeScope.target, selectedModule);
        setRunNotice(
          `Offline mode active: queued ${selectedModule} for ${activeScope.target} in local sync/Breathing queue.`
        );
        return;
      }

      const res = await apiFetch<{ assessment?: AssessmentRecord; queued?: boolean; message?: string }>(
        '/api/assessments/run',
        {
          method: 'POST',
          body: JSON.stringify({
            scopeId: activeScope.id,
            target: activeScope.target,
            moduleId: selectedModule,
            nmapContent: selectedModule === 'nmap_import' ? nmapContent : undefined,
            queueIfOffline: true,
          }),
        }
      );

      if (res.assessment) {
        onAssessmentAdded(res.assessment);
        setRunNotice(res.assessment.summary);
      } else if (res.queued) {
        setRunNotice(res.message || 'Queued for execution when connectivity returns.');
      }
    } catch (err) {
      setRunError(err instanceof Error ? err.message : 'Assessment execution failed.');
    } finally {
      setRunning(false);
    }
  };

  const handleValidateFinding = async (assessmentId: string, findingId: string, status: ValidationStatus) => {
    try {
      await apiFetch(`/api/assessments/${assessmentId}/findings/${findingId}`, {
        method: 'PATCH',
        body: JSON.stringify({ validationStatus: status }),
      });
      onFindingValidated(assessmentId, findingId, status);
    } catch (err) {
      setRunError(err instanceof Error ? err.message : 'Failed to update finding.');
    }
  };

  const handleGenerateReport = async () => {
    if (!activeScope) return;
    setGeneratingReport(true);
    try {
      const res = await apiFetch<{ report: SecurityReport }>('/api/reports/generate', {
        method: 'POST',
        body: JSON.stringify({ scopeId: activeScope.id }),
      });
      onReportAdded(res.report);
    } catch (err) {
      setRunError(err instanceof Error ? err.message : 'Report generation failed.');
    } finally {
      setGeneratingReport(false);
    }
  };

  const downloadMarkdown = (report: SecurityReport) => {
    const blob = new Blob([report.markdownContent], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${report.target.replace(/[^a-z0-9.-]/gi, '_')}-fx1-report.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {userRole === "admin" && <InvestigationDesk scopes={scopes} />}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Authorized Target Scopes */}
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <h2 className="text-lg font-semibold text-slate-100">Authorized Target Scopes</h2>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            All security assessments require an explicit approved target, public hostname, and authorization reference. Private/loopback IPs are blocked.
          </p>

          <form onSubmit={handleCreateScope} className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <input
              type="text"
              required
              value={scopeName}
              onChange={(e) => setScopeName(e.target.value)}
              placeholder="Scope Name (e.g., Prod Edge)"
              className="min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
            />
            <input
              type="text"
              required
              value={scopeTarget}
              onChange={(e) => setScopeTarget(e.target.value)}
              placeholder="Domain or URL (e.g., example.com)"
              className="min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
            />
            <input
              type="text"
              required
              value={authRef}
              onChange={(e) => setAuthRef(e.target.value)}
              placeholder="Authorization Ref (e.g., ROE-2026-04)"
              className="min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
            />
            <input
              type="text"
              value={ownerContact}
              onChange={(e) => setOwnerContact(e.target.value)}
              placeholder="System Owner Contact"
              className="min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
            />
            <button
              type="submit"
              disabled={creatingScope}
              className="sm:col-span-2 inline-flex min-h-[44px] items-center justify-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20"
            >
              <Plus className="h-4 w-4" aria-hidden="true" />
              {creatingScope ? 'Registering Scope...' : 'Register Authorized Target Scope'}
            </button>
          </form>

          {scopeError && (
            <div role="alert" className="mt-3 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {scopeError}
            </div>
          )}

          <div className="mt-4 divide-y divide-slate-800/80 max-h-56 overflow-y-auto">
            {scopes.length === 0 ? (
              <p className="py-4 text-xs text-slate-500">No target scopes registered yet.</p>
            ) : (
              scopes.map((s) => (
                <div key={s.id} className="py-3 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-slate-100">
                      {s.name} · <span className="font-mono text-emerald-300">{s.target}</span>
                    </div>
                    <div className="text-xs text-slate-400 font-mono">
                      Ref: {s.authorizationRef} · {s.approved ? 'Approved' : 'Pending Approval'}
                    </div>
                  </div>
                  {userRole === 'admin' && (
                    <button
                      type="button"
                      onClick={() => void handleToggleApproval(s)}
                      className="min-h-[36px] rounded-md border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800 shrink-0"
                    >
                      {s.approved ? 'Revoke' : 'Approve'}
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </div>

        {/* Assessment Execution */}
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Shield className="h-5 w-5 text-emerald-400" aria-hidden="true" />
              <h2 className="text-lg font-semibold text-slate-100">Security Assessment Modules</h2>
            </div>
            {activeScope && (
              <button
                type="button"
                disabled={generatingReport}
                onClick={() => void handleGenerateReport()}
                className="inline-flex min-h-[38px] items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-500"
              >
                <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                {generatingReport ? 'Generating...' : 'Generate Report'}
              </button>
            )}
          </div>

          <form onSubmit={handleRunAssessment} className="mt-4 space-y-4">
            <div>
              <label htmlFor="scanner-scope" className="block text-xs font-medium text-slate-300">
                Target Scope
              </label>
              <select
                id="scanner-scope"
                value={activeScope?.id || ''}
                onChange={(e) => setSelectedScopeId(e.target.value)}
                className="mt-1 w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
              >
                {scopes.length === 0 && <option value="">Register a scope first...</option>}
                {scopes.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} — {s.target} ({s.approved ? 'Approved' : 'Unapproved'})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="scanner-module" className="block text-xs font-medium text-slate-300">
                Controlled Adapter Module
              </label>
              <select
                id="scanner-module"
                value={selectedModule}
                onChange={(e) => setSelectedModule(e.target.value as AssessmentModuleId)}
                className="mt-1 w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
              >
                {MODULE_OPTIONS.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.label}
                  </option>
                ))}
              </select>
              <p className="mt-1 text-xs text-slate-400">
                {MODULE_OPTIONS.find((m) => m.id === selectedModule)?.desc}
              </p>
            </div>

            {selectedModule === 'nmap_import' && (
              <div>
                <label htmlFor="nmap-paste" className="block text-xs font-medium text-slate-300">
                  Paste Nmap XML (-oX) or Standard Port Output
                </label>
                <textarea
                  id="nmap-paste"
                  rows={4}
                  required
                  value={nmapContent}
                  onChange={(e) => setNmapContent(e.target.value)}
                  placeholder="443/tcp open https nginx 1.24&#10;22/tcp open ssh OpenSSH 9.2"
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0b0f14] p-3 font-mono text-xs text-slate-100"
                />
              </div>
            )}

            {runError && (
              <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                {runError}
              </div>
            )}
            {runNotice && (
              <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
                {runNotice}
              </div>
            )}

            <button
              type="submit"
              disabled={running || !activeScope}
              className="inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              <Play className="h-4 w-4" aria-hidden="true" />
              {running
                ? 'Running Policy-Checked Assessment...'
                : !internetConnected && selectedModule !== 'nmap_import'
                  ? 'Queue Assessment for Reconnection'
                  : 'Execute Authorized Assessment'}
            </button>
          </form>
        </div>
      </div>

      {/* Assessment History & Findings Validation */}
      <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
        <h3 className="text-base font-semibold text-slate-100">
          Assessment History & Evidence Validation ({assessments.length})
        </h3>
        {assessments.length === 0 ? (
          <p className="mt-3 text-xs text-slate-400">
            No assessments executed yet. Run DNS, Email Security, HTTP Header, or Nmap Import modules on an approved scope.
          </p>
        ) : (
          <div className="mt-4 space-y-4">
            {assessments.map((a) => (
              <div key={a.id} className="rounded-xl border border-slate-800 bg-[#0b0f14] p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-sm font-semibold text-slate-100">
                    {a.moduleId} · <span className="font-mono text-emerald-300">{a.target}</span>
                  </div>
                  <div className="text-xs font-mono tabular-nums text-slate-400">
                    {a.source} · {a.durationMs}ms · {new Date(a.completedAt).toLocaleString()}
                  </div>
                </div>
                <p className="mt-1.5 text-xs text-slate-300">{a.summary}</p>

                <div className="mt-3 space-y-2">
                  {a.findings.map((f) => (
                    <div
                      key={f.id}
                      className="flex flex-col gap-2 rounded-lg border border-slate-800/80 bg-[#121821] p-3 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <span
                            className={`font-mono font-semibold uppercase ${
                              f.severity === 'high' || f.severity === 'critical'
                                ? 'text-red-400'
                                : f.severity === 'medium'
                                  ? 'text-amber-400'
                                  : 'text-slate-300'
                            }`}
                          >
                            {f.severity}
                          </span>
                          <span aria-hidden="true" className="text-slate-600">·</span>
                          <span className="font-medium text-slate-100">{f.title}</span>
                          <span aria-hidden="true" className="text-slate-600">·</span>
                          <span
                            className={
                              f.validationStatus === 'verified'
                                ? 'text-emerald-400'
                                : f.validationStatus === 'unverified'
                                  ? 'text-amber-400'
                                  : 'text-slate-400'
                            }
                          >
                            {f.validationStatus}
                          </span>
                        </div>
                        <p className="mt-1 text-xs text-slate-400">{f.description}</p>
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => void handleValidateFinding(a.id, f.id, 'verified')}
                          className="inline-flex min-h-[34px] items-center gap-1 rounded-md border border-emerald-500/35 px-2.5 py-1 text-xs text-emerald-300 hover:bg-emerald-500/15"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Verify
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleValidateFinding(a.id, f.id, 'false_positive')}
                          className="min-h-[34px] rounded-md border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
                        >
                          False Positive
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Generated Reports */}
      {reports.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
          <h3 className="text-base font-semibold text-slate-100">Generated Security Reports ({reports.length})</h3>
          <div className="mt-3 divide-y divide-slate-800">
            {reports.map((rep) => (
              <div key={rep.id} className="py-3 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-sm font-medium text-slate-100">{rep.title}</div>
                  <div className="text-xs text-slate-400">
                    {rep.executiveSummary}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => downloadMarkdown(rep)}
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-500"
                >
                  <FileDown className="h-3.5 w-3.5" aria-hidden="true" />
                  Export Markdown
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
