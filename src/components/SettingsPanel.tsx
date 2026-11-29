import React, { useEffect, useState } from 'react';
import { Settings, UserPlus, WifiOff } from 'lucide-react';
import type { OperatorUser, SystemHealthSnapshot, UserRole } from '../types/fx1';
import { apiFetch } from '../lib/api';

interface SettingsPanelProps {
  health: SystemHealthSnapshot | null;
  userRole: UserRole;
  onSettingsUpdated: () => Promise<void>;
}

export const SettingsPanel: React.FC<SettingsPanelProps> = ({
  health,
  userRole,
  onSettingsUpdated,
}) => {
  const [airGapForced, setAirGapForced] = useState(Boolean(health?.airGapForced));
  const [ollamaUrl, setOllamaUrl] = useState(health?.ollamaBaseUrl || 'http://127.0.0.1:11434');
  const [ollamaModel, setOllamaModel] = useState('llama3.2');
  const [retentionDays, setRetentionDays] = useState(health?.dataRetentionDays || 90);
  const [operators, setOperators] = useState<OperatorUser[]>([]);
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
      }>('/api/settings');
      setAirGapForced(res.settings.airGapForced);
      setOllamaUrl(res.settings.ollamaBaseUrl);
      setOllamaModel(res.settings.ollamaModel);
      setRetentionDays(res.settings.dataRetentionDays);
      setOperators(res.operators);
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

        <div className="mt-5 divide-y divide-slate-800">
          {operators.map((op) => (
            <div key={op.id} className="py-2.5 flex items-center justify-between text-xs">
              <span className="font-medium text-slate-100">{op.username}</span>
              <span className="font-mono capitalize text-slate-400">{op.role}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
