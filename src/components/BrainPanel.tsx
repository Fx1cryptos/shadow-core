import React, { useState } from 'react';
import { AlertTriangle, ArrowRight, Brain, CheckCircle2, Send } from 'lucide-react';
import type {
  AIProviderId,
  BrainActionProposal,
  BrainMessage,
  EvidenceItem,
  ProviderStatus,
} from '../types/fx1';
import { speakLocalText, stopSpeaking } from '../lib/earsEngine';
import { apiFetch } from '../lib/api';

interface BrainPanelProps {
  messages: BrainMessage[];
  providers: ProviderStatus[];
  evidence: EvidenceItem[];
  internetConnected: boolean;
  onNewMessages: (userMsg: BrainMessage, brainMsg: BrainMessage) => void;
  onApproveProposal: (proposal: BrainActionProposal) => void;
}

export const BrainPanel: React.FC<BrainPanelProps> = ({
  messages,
  providers,
  evidence,
  internetConnected,
  onNewMessages,
  onApproveProposal,
}) => {
  const [prompt, setPrompt] = useState('');
  const [preferredProvider, setPreferredProvider] = useState<AIProviderId | ''>('');
  React.useEffect(() => stopSpeaking, []);
  const [selectedEvidenceIds, setSelectedEvidenceIds] = useState<string[]>([]);
  const [shareMindMemoryWithCloud, setShareMindMemoryWithCloud] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const toggleEvidence = (id: string) => {
    setSelectedEvidenceIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!prompt.trim() || loading) return;
    setError(null);
    setLoading(true);
    try {
      const res = await apiFetch<{ userMessage: BrainMessage; brainMessage: BrainMessage }>(
        '/api/brain/query',
        {
          method: 'POST',
          body: JSON.stringify({
            prompt: prompt.trim(),
            preferredProvider: preferredProvider || localProvider,
            contextEvidenceIds: selectedEvidenceIds,
            shareMindMemoryWithCloud,
          }),
        }
      );
      onNewMessages(res.userMessage, res.brainMessage);
      setPrompt('');
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to reach FX1 Brain server. Check local engine status.'
      );
    } finally {
      setShareMindMemoryWithCloud(false);
      setLoading(false);
    }
  };

  const localProvider = providers.find(p => p.kind === 'local' && p.reachable)?.id ?? 'deterministic';

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
      {/* Left 2 Columns: Reasoning Stream */}
      <div className="lg:col-span-2 flex flex-col rounded-xl border border-slate-800 bg-[#121821]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <Brain className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <div>
              <h2 className="text-lg font-semibold text-slate-100">FX1 Brain — Intelligence Core</h2>
              <p className="text-xs text-slate-400">
                Multi-provider reasoning · Evidence-grounded · Policy-gated proposals
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <label htmlFor="brain-provider-select" className="text-xs text-slate-400">
              Provider
            </label>
            <select
              id="brain-provider-select"
              value={preferredProvider}
              onChange={(e) => setPreferredProvider(e.target.value as AIProviderId)}
              className="min-h-[38px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
            >
              <option value="">Local only ({localProvider})</option>
              {providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} {p.reachable ? '(Verified)' : p.availability === 'unverified' ? '(Configured; unverified)' : '(Unavailable)'}
                </option>
              ))}
            </select>
          </div>
        </div>

        {!internetConnected && (
          <div className="border-b border-amber-500/30 bg-amber-500/10 px-5 py-2.5 text-xs text-amber-200">
            Offline mode active: Cloud AI providers are disabled.
          </div>
        )}

        <div className="flex-1 space-y-4 overflow-y-auto p-5 min-h-[360px] max-h-[540px]">
          {messages.length === 0 ? (
            <div className="py-12 text-center">
              <p className="text-sm font-medium text-slate-300">
                No Brain reasoning sessions recorded yet.
              </p>
              <p className="mt-1 text-xs text-slate-400">
                Ask FX1 Brain to correlate assessments, inspect unverified evidence, or propose safe next steps within approved scopes.
              </p>
            </div>
          ) : (
            messages.map((msg) => (
              <div
                key={msg.id}
                className={`rounded-xl border p-4 ${
                  msg.role === 'user'
                    ? 'border-slate-700 bg-[#0b0f14] ml-0 sm:ml-10'
                    : 'border-slate-800 bg-[#161e29] mr-0 sm:mr-6'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
                  <span className="font-semibold text-slate-200">
                    {msg.role === 'user' ? 'Operator' : 'FX1 Brain'}
                  </span>
                  <div className="flex items-center gap-2 font-mono tabular-nums">
                    {msg.providerUsed && <span>{msg.providerUsed}</span>}
                    {msg.modelUsed && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>{msg.modelUsed}</span>
                      </>
                    )}
                    <span aria-hidden="true">·</span>
                    <span>{new Date(msg.createdAt).toLocaleTimeString()}</span>
                  </div>
                </div>

                {msg.role === 'brain' && (
                  <div className="flex gap-4 text-xs text-emerald-400">
                    <button type="button" onClick={() => {
                      if (!speakLocalText(msg.content)) setError('Local speech unavailable. Read the response below.');
                    }}>Read aloud</button>
                    <button type="button" onClick={stopSpeaking}>Stop speech</button>
                  </div>
                )}
                <div className="mt-2.5 break-words whitespace-pre-wrap text-sm leading-relaxed text-slate-100">
                  {msg.content}
                </div>

                {msg.inconsistencies && msg.inconsistencies.length > 0 && (
                  <div className="mt-3 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-300">
                      <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                      Detected Inconsistencies & Validation Gates
                    </div>
                    <ul className="mt-1.5 list-disc pl-4 space-y-1 text-xs text-amber-100/90">
                      {msg.inconsistencies.map((inc, idx) => (
                        <li key={idx}>{inc}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {msg.nextSteps && msg.nextSteps.length > 0 && (
                  <div className="mt-3 border-t border-slate-800 pt-2.5">
                    <div className="text-xs font-semibold text-slate-300">Recommended Next Steps</div>
                    <ul className="mt-1 list-disc pl-4 space-y-1 text-xs text-slate-300">
                      {msg.nextSteps.map((step, idx) => (
                        <li key={idx}>{step}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {msg.proposals && msg.proposals.length > 0 && (
                  <div className="mt-3 flex flex-wrap gap-2">
                    {msg.proposals.map((prop) => (
                      <button
                        key={prop.id}
                        type="button"
                        onClick={() => onApproveProposal(prop)}
                        className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                        Approve & Queue: {prop.label}
                        <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    ))}
                  </div>
                )}
              </div>
            ))
          )}
        </div>

        <form onSubmit={handleSubmit} className="border-t border-slate-800 p-4">
          {error && (
            <div role="alert" className="mb-3 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {error}
            </div>
          )}
          <label className="mb-3 flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/5 p-3 cursor-pointer">
            <input
              type="checkbox"
              checked={shareMindMemoryWithCloud}
              onChange={(e) => setShareMindMemoryWithCloud(e.target.checked)}
              disabled={!internetConnected || loading}
              className="mt-0.5 h-4 w-4 accent-amber-500"
            />
            <span>
              <span className="block text-xs font-medium text-slate-200">Allow approved MIND memories to be sent to a cloud provider for this request</span>
              <span className="mt-1 block text-xs text-slate-400">Off by default. Only applies when a cloud provider is selected. This consent resets after the request.</span>
            </span>
          </label>

          <div className="flex flex-col gap-2 sm:flex-row">
            <input
              type="text"
              aria-label="Message SHADOWCORE"
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              placeholder="Ask Brain to summarize findings, check scope gaps, or correlate evidence..."
              className="flex-1 min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={loading || !prompt.trim()}
              className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-lg bg-emerald-600 px-5 py-2 text-sm font-semibold text-white transition-colors hover:bg-emerald-500 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Send className="h-4 w-4" aria-hidden="true" />
              {loading ? 'Reasoning...' : 'Query Brain'}
            </button>
          </div>
        </form>
      </div>

      {/* Right Column: Provider Availability & Evidence Context */}
      <div className="space-y-6">
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
          <h3 className="text-sm font-semibold text-slate-100">AI Provider Abstraction Layer</h3>
          <p className="mt-1 text-xs text-slate-400">
            Local reachability is probed; cloud providers stay unverified until a real request succeeds.
          </p>
          <div className="mt-4 divide-y divide-slate-800/80">
            {providers.map((p) => (
              <div key={p.id} className="py-2.5 flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-xs font-medium text-slate-200">{p.name}</div>
                  <div className="text-xs text-slate-400 truncate">{p.note}</div>
                </div>
                <span
                  className={`text-xs font-mono shrink-0 ${
                    p.reachable ? 'text-emerald-400' : 'text-slate-500'
                  }`}
                >
                  {p.reachable ? 'Verified' : p.availability === 'unverified' ? 'Unverified' : 'Unavailable'}
                </span>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
          <h3 className="text-sm font-semibold text-slate-100">Evidence Context Selection</h3>
          <p className="mt-1 text-xs text-slate-400">
            Select specific evidence items to include in Brain reasoning. Unverified items are flagged automatically.
          </p>
          {evidence.length === 0 ? (
            <p className="mt-4 text-xs text-slate-500">
              No evidence stored yet. Capture or upload evidence in Eyes or Scanners.
            </p>
          ) : (
            <div className="mt-3 space-y-2 max-h-60 overflow-y-auto">
              {evidence.slice(0, 12).map((ev) => {
                const checked = selectedEvidenceIds.includes(ev.id);
                return (
                  <label
                    key={ev.id}
                    className="flex items-start gap-2.5 rounded-lg border border-slate-800 bg-[#0b0f14] p-2.5 cursor-pointer hover:border-slate-700"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleEvidence(ev.id)}
                      className="mt-0.5 h-4 w-4 accent-emerald-500"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-medium text-slate-200 truncate">{ev.title}</div>
                      <div className="text-xs text-slate-400">
                        {ev.kind} · {ev.validationStatus}
                      </div>
                    </div>
                  </label>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
