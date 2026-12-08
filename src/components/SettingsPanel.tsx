import React, { useEffect, useState } from 'react';
import { Settings, ShieldOff, UserPlus, WifiOff } from 'lucide-react';
import type { CameraSiteGrantEvent, OperatorUser, PrivateCameraSite, SystemHealthSnapshot, UserRole } from '../types/fx1';
import { apiFetch } from '../lib/api';

interface SettingsPanelProps {
  health: SystemHealthSnapshot | null;
  userRole: UserRole;
  currentOperatorId: string;
  onSettingsUpdated: () => Promise<void>;
}

export const SettingsPanel: React.FC<SettingsPanelProps> = ({
  health,
  userRole,
  currentOperatorId,
  onSettingsUpdated,
}) => {
  const [airGapForced, setAirGapForced] = useState(Boolean(health?.airGapForced));
  const [ollamaUrl, setOllamaUrl] = useState(health?.ollamaBaseUrl || 'http://127.0.0.1:11434');
  const [ollamaModel, setOllamaModel] = useState('llama3.2');
  const [retentionDays, setRetentionDays] = useState(health?.dataRetentionDays || 90);
  const [operators, setOperators] = useState<OperatorUser[]>([]);
  const [cameraSites, setCameraSites] = useState<PrivateCameraSite[]>([]);
  const [grantEvents, setGrantEvents] = useState<CameraSiteGrantEvent[]>([]);
  const [siteGrantDrafts, setSiteGrantDrafts] = useState<Record<string, string>>({});
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('analyst');
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadSettings = async () => {
    try {
      const res = await apiFetch<{
        settings: {
          airGapForced: boolean;
          ollamaBaseUrl: string;
          ollamaModel: string;
          dataRetentionDays: number;
        };
        operators: OperatorUser[];
        cameraSites?: PrivateCameraSite[];
        cameraSiteGrantEvents?: CameraSiteGrantEvent[];
      }>('/api/settings');
      setAirGapForced(res.settings.airGapForced);
      setOllamaUrl(res.settings.ollamaBaseUrl);
      setOllamaModel(res.settings.ollamaModel);
      setRetentionDays(res.settings.dataRetentionDays);
      setOperators(res.operators);
      setCameraSites(res.cameraSites || []);
      setGrantEvents(res.cameraSiteGrantEvents || []);
      setSiteGrantDrafts(Object.fromEntries(res.operators.map((operator) => [operator.id, (operator.authorizedSites || []).join(', ')])));
    } catch {
      // ignore offline
    }
  };

  useEffect(() => {
    void loadSettings();
  }, []);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setNotice(null);
    setError(null);
    try {
      await apiFetch('/api/settings', {
        method: 'PATCH',
        body: JSON.stringify({
          airGapForced,
          ollamaBaseUrl: ollamaUrl,
          ollamaModel,
          dataRetentionDays: Number(retentionDays),
        }),
      });
      await onSettingsUpdated();
      setNotice('System configuration saved and applied.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save settings.');
    }
  };

  const handleCreateOperator = async (e: React.FormEvent) => {
    e.preventDefault();
    setNotice(null);
    setError(null);
    try {
      await apiFetch('/api/settings/operators', {
        method: 'POST',
        body: JSON.stringify({
          username: newUsername,
          password: newPassword,
          role: newRole,
        }),
      });
      setNewUsername('');
      setNewPassword('');
      await loadSettings();
      setNotice('Operator account created.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create operator.');
    }
  };

  const handleRevokeSessions = async (operator: OperatorUser) => {
    setNotice(null);
    setError(null);
    try {
      const result = await apiFetch<{ revoked: number }>(`/api/settings/operators/${encodeURIComponent(operator.id)}/revoke-sessions`, { method: 'POST' });
      setNotice(`Revoked ${result.revoked} session(s) for ${operator.username}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke operator sessions.');
    }
  };

  const handleSaveSiteGrants = async (operator: OperatorUser) => {
    setNotice(null);
    setError(null);
    try {
      const authorizedSites = (siteGrantDrafts[operator.id] || '').split(',').map((site) => site.trim()).filter(Boolean);
      await apiFetch(`/api/settings/operators/${encodeURIComponent(operator.id)}/authorized-sites`, {
        method: 'PATCH',
        body: JSON.stringify({ authorizedSites }),
      });
      await loadSettings();
      setNotice(`Updated site access for ${operator.username}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update site access.');
    }
  };

  const handleRejectLegacyGrant = async (grant: CameraSiteGrantEvent) => {
    setNotice(null);
    setError(null);
    try {
      await apiFetch(`/api/settings/operators/${encodeURIComponent(grant.operatorId)}/authorized-sites/${encodeURIComponent(grant.siteId)}/reject`, { method: 'POST' });
      await loadSettings();
      setNotice(`Pending legacy grant for ${grant.siteId} rejected.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Grant review failed.');
    }
  };

  const latestGrantEvents = new Map<string, CameraSiteGrantEvent>();
  for (const grant of grantEvents) latestGrantEvents.set(`${grant.operatorId}\0${grant.siteId}`, grant);
  const pendingLegacyGrants = [...latestGrantEvents.values()].filter((grant) => grant.status === 'pending' && grant.source === 'legacy_migration');

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      <div className="rounded-xl border border-slate-800 bg-[#121821] p-5 sm:p-6">
        <div className="flex items-center gap-2">
          <Settings className="h-5 w-5 text-emerald-400" aria-hidden="true" />
          <h2 className="text-lg font-semibold text-slate-100">System & Privacy Configuration</h2>
        </div>

        <form onSubmit={handleSaveSettings} className="mt-5 space-y-4">
          <label className="flex items-start gap-3 rounded-xl border border-slate-800 bg-[#0b0f14] p-4 cursor-pointer">
            <input
              type="checkbox"
              checked={airGapForced}
              disabled={userRole !== 'admin'}
              onChange={(e) => setAirGapForced(e.target.checked)}
              className="mt-1 h-4 w-4 accent-emerald-500"
            />
            <div>
              <div className="flex items-center gap-2 text-sm font-medium text-slate-100">
                <WifiOff className="h-4 w-4 text-amber-400" aria-hidden="true" />
                Force Air-Gapped / Offline Simulation Mode
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Disables all cloud AI providers and external network probes on the backend to verify local-first autonomy and deterministic fallback.
              </p>
            </div>
          </label>

          <div>
            <label htmlFor="ollama-url" className="block text-xs font-medium text-slate-300">
              Local Ollama Endpoint URL
            </label>
            <input
              id="ollama-url"
              type="url"
              disabled={userRole !== 'admin'}
              value={ollamaUrl}
              onChange={(e) => setOllamaUrl(e.target.value)}
              className="mt-1 w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 font-mono text-xs text-slate-100"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="ollama-model" className="block text-xs font-medium text-slate-300">
                Preferred Local Model
              </label>
              <input
                id="ollama-model"
                type="text"
                disabled={userRole !== 'admin'}
                value={ollamaModel}
                onChange={(e) => setOllamaModel(e.target.value)}
                className="mt-1 w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 font-mono text-xs text-slate-100"
              />
            </div>

            <div>
              <label htmlFor="retention-days" className="block text-xs font-medium text-slate-300">
                Data Retention (Days)
              </label>
              <input
                id="retention-days"
                type="number"
                min={1}
                max={3650}
                disabled={userRole !== 'admin'}
                value={retentionDays}
                onChange={(e) => setRetentionDays(Number(e.target.value))}
                className="mt-1 w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 font-mono text-xs text-slate-100 tabular-nums"
              />
            </div>
          </div>

          {notice && (
            <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
              {notice}
            </div>
          )}
          {error && (
            <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {error}
            </div>
          )}

          {userRole === 'admin' && (
            <button
              type="submit"
              className="min-h-[44px] w-full rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500"
            >
              Save System Policy
            </button>
          )}
        </form>
      </div>

      {/* RBAC Operator Accounts */}
      <div className="rounded-xl border border-slate-800 bg-[#121821] p-5 sm:p-6">
        <div className="flex items-center gap-2">
          <UserPlus className="h-5 w-5 text-emerald-400" aria-hidden="true" />
          <h2 className="text-lg font-semibold text-slate-100">Operator Access & Roles (RBAC)</h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Cloud AI provider keys (Gemini, OpenAI, Anthropic, Cerebras) are read strictly from server environment secrets and never exposed to client code.
        </p>

        {userRole === 'admin' && (
          <form onSubmit={handleCreateOperator} className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
            <input
              type="text"
              required
              value={newUsername}
              onChange={(e) => setNewUsername(e.target.value)}
              placeholder="Username"
              className="min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
            />
            <input
              type="password"
              required
              minLength={8}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="Passphrase (>=8)"
              className="min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
            />
            <select
              aria-label="Operator Role"
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as UserRole)}
              className="min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
            >
              <option value="analyst">Analyst</option>
              <option value="viewer">Viewer</option>
              <option value="admin">Admin</option>
            </select>
            <button
              type="submit"
              className="sm:col-span-3 min-h-[44px] rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20"
            >
              Add Operator Account
            </button>
          </form>
        )}

        <p className="mt-4 text-xs text-slate-400">Private camera access requires an explicit site grant and is checked against current server state on every request. Registered sites: {cameraSites.map((site) => `${site.name} (${site.id})`).join(', ') || 'none'}.</p>
        {userRole === 'admin' && pendingLegacyGrants.length > 0 && (
          <div className="mt-3 rounded border border-amber-700/50 bg-amber-950/20 p-3 text-xs">
            <p className="font-semibold text-amber-200">Legacy grants pending review; they do not authorize access.</p>
            {pendingLegacyGrants.map((grant) => {
              const operator = operators.find((entry) => entry.id === grant.operatorId);
              const site = cameraSites.find((entry) => entry.id === grant.siteId);
              return <div key={grant.id} className="mt-2 flex items-center justify-between gap-2 text-slate-300">
                <span>{operator?.username || grant.operatorId} · {site?.name || grant.siteId} ({site?.status || 'pending site'})</span>
                <button type="button" onClick={() => void handleRejectLegacyGrant(grant)} className="rounded border border-red-800 px-2 py-1 text-red-300">Reject grant</button>
              </div>;
            })}
            <p className="mt-2 text-slate-400">To activate a legacy grant: verify its site in Eyes, then explicitly add that registered site to the operator’s grants below.</p>
          </div>
        )}
        <div className="mt-3 divide-y divide-slate-800">
          {operators.map((op) => (
            <div key={op.id} className="grid grid-cols-1 gap-2 py-3 text-xs sm:grid-cols-2">
              <div className="flex items-center justify-between gap-3">
                <span className="font-medium text-slate-100">{op.username}</span>
                <span className="font-mono capitalize text-slate-400">{op.role}</span>
              </div>
              {userRole === 'admin' && op.id !== 'env-admin' && (
                <div className="flex gap-2 sm:col-span-2">
                  <input
                    aria-label={`Authorized sites for ${op.username}`}
                    value={siteGrantDrafts[op.id] ?? (op.authorizedSites || []).join(', ')}
                    onChange={(event) => setSiteGrantDrafts((current) => ({ ...current, [op.id]: event.target.value }))}
                    placeholder="Authorized site IDs, comma separated"
                    className="min-h-[38px] min-w-0 flex-1 rounded border border-slate-700 bg-[#0b0f14] px-2 text-xs text-slate-100"
                  />
                  <button type="button" onClick={() => void handleSaveSiteGrants(op)} className="rounded border border-emerald-700 px-2 text-emerald-300">Save sites</button>
                </div>
              )}
              {userRole === 'admin' && currentOperatorId !== op.id && (
                <button
                  type="button"
                  onClick={() => void handleRevokeSessions(op)}
                  className="inline-flex min-h-[36px] items-center gap-1 rounded-md border border-amber-500/30 px-2 py-1 text-amber-300 hover:bg-amber-500/10"
                  aria-label={`Revoke sessions for ${op.username}`}
                >
                  <ShieldOff className="h-3.5 w-3.5" aria-hidden="true" />
                  Revoke sessions
                </button>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
