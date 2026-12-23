import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Delete,
  Edit,
  History,
  Mic,
  Plus,
  RefreshCw,
  Shield,
  XCircle,
} from 'lucide-react';
import type { MindMemory, MindMemoryStatus } from '../types/fx1';
import { apiFetch } from '../lib/api';

type MindMemoryForDisplay = MindMemory & {
  isEditable: boolean;
  isReviewable: boolean;
  isRevocable: boolean;
};

interface MindPanelProps {
  userRole: string;
  currentOperatorId: string;
}

function statusColor(status: MindMemoryStatus): string {
  switch (status) {
    case 'approved':
      return 'text-emerald-400';
    case 'proposed':
      return 'text-amber-400';
    case 'rejected':
      return 'text-rose-400';
    case 'revoked':
      return 'text-slate-500';
  }
}

function statusBadge(status: MindMemoryStatus): React.ReactNode {
  switch (status) {
    case 'approved':
      return (
        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-xs font-medium text-emerald-300">
          Approved
        </span>
      );
    case 'proposed':
      return (
        <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-xs font-medium text-amber-300">
          Proposed
        </span>
      );
    case 'rejected':
      return (
        <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-xs font-medium text-rose-300">
          Rejected
        </span>
      );
    case 'revoked':
      return (
        <span className="inline-flex items-center gap-1 rounded-full border border-slate-600/30 bg-slate-600/10 px-2 py-0.5 text-xs font-medium text-slate-400">
          Revoked
        </span>
      );
  }
}

export const MindPanel: React.FC<MindPanelProps> = ({
  userRole,
  currentOperatorId,
}) => {
  const [status, setStatus] = useState<{
    status: 'operational' | 'degraded' | 'unavailable';
    storageAvailable: boolean;
    storageType: string;
    approvedCount: number;
    proposedCount: number;
    rejectedCount: number;
    revokedCount: number;
    recentActivity: { id: string; title: string; status: string; updatedAt: string }[];
    retrievalAvailable: boolean;
    accountIsolated: boolean;
    governanceEnabled: boolean;
  } | null>(null);
  const [memories, setMemories] = useState<MindMemory[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [openForm, setOpenForm] = useState(false);
  const [openCorrect, setOpenCorrect] = useState(false);
  const [formTitle, setFormTitle] = useState('');
  const [formContent, setFormContent] = useState('');
  const [formCategory, setFormCategory] = useState('general');
  const [formSourceName, setFormSourceName] = useState('Owner entry');
  const [formConfidence, setFormConfidence] = useState(0.5);
  const [correctingId, setCorrectingId] = useState<string | null>(null);
  const [correctTitle, setCorrectTitle] = useState('');
  const [correctContent, setCorrectContent] = useState('');
  const [correctCategory, setCorrectCategory] = useState('general');
  const [correctSourceName, setCorrectSourceName] = useState('Owner correction');
  const [correctConfidence, setCorrectConfidence] = useState(0.5);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{
        status: string;
        storageAvailable: boolean;
        storageType: string;
        approvedCount: number;
        proposedCount: number;
        rejectedCount: number;
        revokedCount: number;
        recentActivity: { id: string; title: string; status: string; updatedAt: string }[];
        retrievalAvailable: boolean;
        accountIsolated: boolean;
        governanceEnabled: boolean;
      }>('/api/mind/status');
      setStatus({
        ...res,
        status: res.status as 'operational' | 'degraded' | 'unavailable',
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load MIND status.');
      setStatus(null);
    } finally {
      setLoading(false);
    }
  }, []);

  const loadMemories = useCallback(async () => {
    try {
      const res = await apiFetch<{ memories: MindMemory[] }>('/api/mind/memory');
      setMemories(res.memories);
    } catch {
      // Silent: memory listing failure is reflected in status error
    }
  }, []);

  useEffect(() => {
    void loadStatus();
    void loadMemories();
  }, [loadStatus, loadMemories]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await apiFetch<{ memory: MindMemory }>('/api/mind/memory', {
        method: 'POST',
        body: JSON.stringify({
          title: formTitle.trim(),
          content: formContent.trim(),
          category: formCategory.trim() || 'general',
          sourceName: formSourceName.trim() || 'Owner entry',
          confidence: Number(formConfidence),
        }),
      });
      setOpenForm(false);
      setFormTitle('');
      setFormContent('');
      setFormCategory('general');
      setFormSourceName('Owner entry');
      setFormConfidence(0.5);
      await loadMemories();
      await loadStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create memory.');
    } finally {
      setSaving(false);
    }
  };

  const handleReview = async (id: string, decision: 'approve' | 'reject') => {
    setSaving(true);
    setError(null);
    try {
      await apiFetch<{ memory: MindMemory }>(`/api/mind/memory/${id}/review`, {
        method: 'PATCH',
        body: JSON.stringify({ decision }),
      });
      await loadMemories();
      await loadStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to ${decision} memory.`);
    } finally {
      setSaving(false);
    }
  };

  const handleRevoke = async (id: string) => {
    if (!window.confirm('Are you sure you want to revoke this memory?')) return;
    setSaving(true);
    setError(null);
    try {
      await apiFetch(`/api/mind/memory/${id}`, { method: 'DELETE' });
      await loadMemories();
      await loadStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke memory.');
    } finally {
      setSaving(false);
    }
  };

  const handleCorrect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!correctingId) return;
    setSaving(true);
    setError(null);
    try {
      await apiFetch<{ memory: MindMemory }>(`/api/mind/memory/${correctingId}/correct`, {
        method: 'POST',
        body: JSON.stringify({
          title: correctTitle.trim(),
          content: correctContent.trim(),
          category: correctCategory.trim() || 'general',
          sourceName: correctSourceName.trim() || 'Owner correction',
          confidence: Number(correctConfidence),
        }),
      });
      setOpenCorrect(false);
      setCorrectingId(null);
      setCorrectTitle('');
      setCorrectContent('');
      setCorrectCategory('general');
      setCorrectSourceName('Owner correction');
      setCorrectConfidence(0.5);
      await loadMemories();
      await loadStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create correction.');
    } finally {
      setSaving(false);
    }
  };

  const openCorrection = (memory: MindMemory) => {
    setCorrectingId(memory.id);
    setCorrectTitle(memory.title);
    setCorrectContent(memory.content);
    setCorrectCategory(memory.category);
    setCorrectSourceName(`Correction of ${memory.sourceName}`);
    setCorrectConfidence(memory.confidence);
    setOpenCorrect(true);
  };

  const canReview = userRole === 'admin';
  const canManage = userRole === 'admin' || userRole === 'analyst';

  const displayMemories = memories.map((m): MindMemoryForDisplay => ({
    ...m,
    isEditable: canManage && m.status === 'proposed',
    isReviewable: canReview && m.status === 'proposed',
    isRevocable: canManage && m.status !== 'revoked' && !m.deletedAt,
  }));

  const truncatedContent = (content: string, length = 200): string =>
    content.length > length ? `${content.slice(0, length)}…` : content;

  if (!status) {
    return (
      <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
        <div className="flex items-center gap-2">
          <Shield className="h-5 w-5 text-slate-400" aria-hidden="true" />
          <h2 className="text-lg font-semibold text-slate-100">MIND — Memory Governance</h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">Loading MIND status…</p>
        {loading && <p className="text-xs text-slate-500">Fetching storage state and memory counts.</p>}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header + Status */}
      <div className="rounded-xl border border-slate-800 bg-[#121821] p-5 sm:p-6">
        <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <Shield className="h-5 w-5 text-emerald-400" aria-hidden="true" />
              <h2 className="text-lg font-semibold text-slate-100">MIND — Memory Governance</h2>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Persistent, account-isolated memory. Owner-approved knowledge only.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span
              className={`text-xs font-medium capitalize ${
                status.status === 'operational'
                  ? 'text-emerald-400'
                  : status.status === 'degraded'
                    ? 'text-amber-400'
                    : 'text-rose-400'
              }`}
            >
              {status.status} · {status.storageType}
            </span>
            {status.storageAvailable ? (
              <span className="text-[10px] text-slate-500">Storage available</span>
            ) : (
              <span className="text-[10px] text-rose-400">Storage unavailable</span>
            )}
          </div>
        </div>

        {/* Status metrics row */}
        <div className="mt-4 grid grid-cols-2 sm:grid-cols-4 gap-3">
          <div className="rounded-lg border border-slate-700 bg-[#0b0f14] p-3">
            <div className="text-[10px] text-slate-500 uppercase tracking-wider">Approved</div>
            <div className="text-2xl font-bold text-emerald-400">{status.approvedCount}</div>
          </div>
          <div className="rounded-lg border border-slate-700 bg-[#0b0f14] p-3">
            <div className="text-[10px] text-slate-500 uppercase tracking-wider">Proposed</div>
            <div className="text-2xl font-bold text-amber-400">{status.proposedCount}</div>
          </div>
          <div className="rounded-lg border border-slate-700 bg-[#0b0f14] p-3">
            <div className="text-[10px] text-slate-500 uppercase tracking-wider">Rejected</div>
            <div className="text-2xl font-bold text-rose-400">{status.rejectedCount}</div>
          </div>
          <div className="rounded-lg border border-slate-700 bg-[#0b0f14] p-3">
            <div className="text-[10px] text-slate-500 uppercase tracking-wider">Revoked</div>
            <div className="text-2xl font-bold text-slate-400">{status.revokedCount}</div>
          </div>
        </div>

        {/* Error / availability notice */}
        {!status.storageAvailable && (
          <div className="mt-4 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3">
            <div className="flex items-start gap-2">
              <AlertTriangle className="h-4 w-4 text-rose-400 shrink-0" aria-hidden="true" />
              <div className="text-xs text-rose-300 leading-relaxed">
                MIND storage is not available. Memory operations will fail until storage recovers.
              </div>
            </div>
          </div>
        )}
        {!status.retrievalAvailable && status.approvedCount === 0 && status.storageAvailable && (
          <div className="mt-4 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3">
            <div className="flex items-start gap-2">
              <Mic className="h-4 w-4 text-amber-400 shrink-0" aria-hidden="true" />
              <div className="text-xs text-amber-300 leading-relaxed">
                No approved memories yet. Create a memory and have it approved by an administrator to
                make it available for BRAIN context retrieval.
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Memory creation form */}
      {openForm && canManage && (
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5 sm:p-6">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-base font-semibold text-slate-100">Remember this</h3>
            <button
              type="button"
              onClick={() => setOpenForm(false)}
              className="text-xs text-slate-400 hover:text-slate-200"
            >
              Cancel
            </button>
          </div>
          <p className="text-xs text-slate-400 mb-4">
            Submit a memory for MIND review. Approved memories become context for BRAIN inference.
          </p>
          <form onSubmit={handleCreate} className="space-y-3">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <label className="text-xs text-slate-400">Title</label>
              <input
                type="text"
                value={formTitle}
                onChange={(e) => setFormTitle(e.target.value)}
                placeholder="Memory title"
                className="min-h-[38px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
              <label className="text-xs text-slate-400">Category</label>
              <select
                value={formCategory}
                onChange={(e) => setFormCategory(e.target.value)}
                className="min-h-[38px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
              >
                <option value="general">General</option>
                <option value="personal">Personal</option>
                <option value="work">Work</option>
                <option value="security">Security</option>
              </select>
            </div>
            <label className="text-xs text-slate-400 block mb-1">Content</label>
            <textarea
              value={formContent}
              onChange={(e) => setFormContent(e.target.value)}
              rows={4}
              placeholder="What should SHADOWCORE remember?"
              className="w-full rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <label className="text-xs text-slate-400">Source name</label>
              <input
                type="text"
                value={formSourceName}
                onChange={(e) => setFormSourceName(e.target.value)}
                placeholder="Owner entry"
                className="min-h-[38px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
              <label className="text-xs text-slate-400">Confidence</label>
              <input
                type="number"
                min="0"
                max="1"
                step="0.1"
                value={formConfidence}
                onChange={(e) => setFormConfidence(parseFloat(e.target.value) || 0.5)}
                className="min-h-[38px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <div className="flex justify-end pt-2">
              <button
                type="submit"
                disabled={saving || !formTitle.trim() || !formContent.trim()}
                className="inline-flex min-h-[40px] items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-emerald-500 disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                {saving ? 'Saving…' : 'Submit for review'}
              </button>
            </div>
          </form>
          {error && (
            <div role="alert" className="mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">
              {error}
            </div>
          )}
        </div>
      )}

      {/* Correction form */}
      {openCorrect && correctingId && canManage && (
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5 sm:p-6">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-base font-semibold text-slate-100">Correct what you learned</h3>
            <button
              type="button"
              onClick={() => {
                setOpenCorrect(false);
                setCorrectingId(null);
              }}
              className="text-xs text-slate-400 hover:text-slate-200"
            >
              Cancel
            </button>
          </div>
          <p className="text-xs text-slate-400 mb-4">
            Create a correction record linked to the original. The original is preserved; the correction
            enters proposed review.
          </p>
          <form onSubmit={handleCorrect} className="space-y-3">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <label className="text-xs text-slate-400">Title</label>
              <input
                type="text"
                value={correctTitle}
                onChange={(e) => setCorrectTitle(e.target.value)}
                className="min-h-[38px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
              <label className="text-xs text-slate-400">Category</label>
              <select
                value={correctCategory}
                onChange={(e) => setCorrectCategory(e.target.value)}
                className="min-h-[38px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
              >
                <option value="general">General</option>
                <option value="personal">Personal</option>
                <option value="work">Work</option>
                <option value="security">Security</option>
              </select>
            </div>
            <label className="text-xs text-slate-400 block mb-1">Corrected content</label>
            <textarea
              value={correctContent}
              onChange={(e) => setCorrectContent(e.target.value)}
              rows={4}
              className="w-full rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <label className="text-xs text-slate-400">Source name</label>
              <input
                type="text"
                value={correctSourceName}
                onChange={(e) => setCorrectSourceName(e.target.value)}
                className="min-h-[38px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
              <label className="text-xs text-slate-400">Confidence</label>
              <input
                type="number"
                min="0"
                max="1"
                step="0.1"
                value={correctConfidence}
                onChange={(e) => setCorrectConfidence(parseFloat(e.target.value) || 0.5)}
                className="min-h-[38px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <div className="flex justify-end pt-2">
              <button
                type="submit"
                disabled={saving || !correctTitle.trim() || !correctContent.trim()}
                className="inline-flex min-h-[40px] items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-emerald-500 disabled:opacity-50"
              >
                <Edit className="h-3.5 w-3.5" aria-hidden="true" />
                {saving ? 'Saving…' : 'Submit correction'}
              </button>
            </div>
          </form>
          {error && (
            <div role="alert" className="mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">
              {error}
            </div>
          )}
        </div>
      )}

      {/* Memory list */}
      <div className="rounded-xl border border-slate-800 bg-[#121821] p-5 sm:p-6">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-base font-semibold text-slate-100">What do you remember?</h3>
            <p className="text-xs text-slate-400">
              Account-isolated memory list. Only your own memories are visible.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={!canManage || saving || !status.storageAvailable}
              onClick={() => setOpenForm(true)}
              className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-slate-700 bg-[#0b0f14] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-slate-500 disabled:opacity-50"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              Add memory
            </button>
            <button
              type="button"
              onClick={() => void loadMemories()}
              className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-slate-700 bg-[#0b0f14] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-slate-500"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>

        {memories.length === 0 && (
          <div className="rounded-lg border border-slate-700/50 bg-[#0b0f14] p-8 text-center">
            <History className="h-6 w-6 text-slate-600 mx-auto mb-2" aria-hidden="true" />
            <p className="text-xs text-slate-400">No memories recorded yet.</p>
            {canManage && (
              <p className="mt-1 text-xs text-slate-500">
                Use "Add memory" to create your first entry.
              </p>
            )}
          </div>
        )}

        <div className="divide-y divide-slate-800/50">
          {displayMemories.map((m) => (
            <div
              key={m.id}
              className="p-3 rounded-lg border border-slate-700/50 bg-[#0b0f14] hover:border-slate-600/50 transition-colors"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-2">
                <div className="flex items-center gap-2">
                  <h4 className="text-xs font-semibold text-slate-100 truncate sm:max-w-[200px]">
                    {m.title}
                  </h4>
                  {statusBadge(m.status)}
                </div>
                <div className="flex items-center gap-1 text-[10px] text-slate-500">
                  <span>{m.category}</span>
                  <span>·</span>
                  <span>v{m.version}</span>
                  <span>·</span>
                  <span>{new Date(m.updatedAt).toLocaleDateString()}</span>
                </div>
              </div>
              <p className="text-xs text-slate-300 line-clamp-2 mb-2">
                {truncatedContent(m.content)}
              </p>
              <div className="flex items-center gap-2 text-[10px] text-slate-500 mb-2">
                <span>Source: {m.sourceName}</span>
                <span>·</span>
                <span>Confidence: {(m.confidence * 100).toFixed(0)}%</span>
                {m.supersedesId && (
                  <>
                    <span>·</span>
                    <span className="text-amber-400">Corrects v{m.version - 1}</span>
                  </>
                )}
              </div>
              <div className="flex items-center gap-2">
                {m.isReviewable && (
                  <>
                    <button
                      type="button"
                      onClick={() => handleReview(m.id, 'approve')}
                      disabled={saving}
                      className="text-xs text-emerald-400 hover:text-emerald-300 disabled:opacity-50"
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      onClick={() => handleReview(m.id, 'reject')}
                      disabled={saving}
                      className="text-xs text-rose-400 hover:text-rose-300 disabled:opacity-50"
                    >
                      Reject
                    </button>
                  </>
                )}
                {m.isEditable && (
                  <button
                    type="button"
                    onClick={() => openCorrection(m)}
                    className="text-xs text-amber-400 hover:text-amber-300"
                  >
                    Correct
                  </button>
                )}
                {m.isRevocable && (
                  <button
                    type="button"
                    onClick={() => handleRevoke(m.id)}
                    disabled={saving}
                    className="text-xs text-rose-400 hover:text-rose-300 disabled:opacity-50"
                  >
                    Forget
                  </button>
                )}
                {!m.isReviewable && !m.isEditable && !m.isRevocable && (
                  <span className="text-xs text-slate-600">No actions available</span>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Governance info */}
      <div className="rounded-lg border border-slate-800 bg-[#0b0f14] p-4">
        <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2">
          MIND governance
        </h4>
        <div className="space-y-1 text-xs text-slate-400">
          <p>
            <span className="text-slate-200">Account isolation:</span>{' '}
            {status.accountIsolated ? 'Active' : 'Inactive'}
          </p>
          <p>
            <span className="text-slate-200">Governance:</span>{' '}
            {status.governanceEnabled ? 'Enabled (approval required)' : 'Disabled'}
          </p>
          <p>
            <span className="text-slate-200">Retrieval:</span>{' '}
            {status.retrievalAvailable
              ? 'Available for BRAIN context'
              : 'No approved memories'}
          </p>
          <p>
            <span className="text-slate-200">Storage:</span>{' '}
            {status.storageAvailable ? 'Available' : 'Unavailable'}
          </p>
        </div>
      </div>
    </div>
  );
};
