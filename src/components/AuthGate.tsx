import React, { useState } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';
import type { AuthSession } from '../types/fx1';
import { apiFetch, setAuthToken } from '../lib/api';

interface AuthGateProps {
  needsSetup: boolean;
  hasEnvPasscode: boolean;
  onAuthenticated: (session: AuthSession) => void;
}

export const AuthGate: React.FC<AuthGateProps> = ({
  needsSetup,
  hasEnvPasscode,
  onAuthenticated,
}) => {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [bootstrapToken, setBootstrapToken] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (needsSetup && password !== confirmPassword) {
      setError('Passphrases do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const endpoint = needsSetup ? '/api/auth/setup' : '/api/auth/login';
      const data = await apiFetch<AuthSession>(endpoint, {
        method: 'POST',
        body: JSON.stringify({ username, password, ...(needsSetup ? { bootstrapToken } : {}) }),
      });
      setBootstrapToken('');
      setAuthToken(data.token);
      onAuthenticated(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0b0f14] px-4 py-12 flex items-center justify-center">
      <div className="w-full max-w-md rounded-xl border border-slate-800 bg-[#121821] p-6 sm:p-8">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
            {needsSetup ? <ShieldCheck className="h-5 w-5" /> : <Lock className="h-5 w-5" />}
          </div>
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-slate-100">
              SHADOWCORE
            </h1>
            <p className="text-xs text-slate-400">
              {needsSetup
                ? 'First-Run Operator Setup'
                : 'Operator Authentication Required'}
            </p>
          </div>
        </div>

        <p className="mt-4 text-sm leading-relaxed text-slate-300">
          {needsSetup
            ? 'Initial setup requires the one-time bootstrap code configured by the server operator. An email address alone does not verify administrator identity.'
            : hasEnvPasscode
              ? 'Sign in with your configured operator credentials or server passcode.'
              : 'Sign in with your local SHADOWCORE operator credentials.'}
        </p>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <div>
            <label htmlFor="fx1-username" className="block text-xs font-medium text-slate-300">
              Operator Username
            </label>
            <input
              id="fx1-username"
              type="text"
              required
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="mt-1.5 w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {needsSetup && (
            <div>
              <label htmlFor="fx1-bootstrap-token" className="block text-xs font-medium text-slate-300">
                One-Time Bootstrap Authorization
              </label>
              <input
                id="fx1-bootstrap-token"
                type="password"
                required
                autoComplete="off"
                value={bootstrapToken}
                onChange={(e) => setBootstrapToken(e.target.value)}
                className="mt-1.5 w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
              />
            </div>
          )}

          <div>
            <label htmlFor="fx1-password" className="block text-xs font-medium text-slate-300">
              {needsSetup ? 'Create Passphrase (min. 8 characters)' : 'Passphrase'}
            </label>
            <input
              id="fx1-password"
              type="password"
              required
              minLength={needsSetup ? 8 : 1}
              autoComplete={needsSetup ? 'new-password' : 'current-password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="mt-1.5 w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {needsSetup && (
            <div>
              <label htmlFor="fx1-password-confirm" className="block text-xs font-medium text-slate-300">
                Confirm Passphrase
              </label>
              <input
                id="fx1-password-confirm"
                type="password"
                required
                minLength={8}
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="mt-1.5 w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3.5 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
              />
            </div>
          )}

          {error && (
            <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="min-h-[44px] w-full rounded-lg bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-emerald-500 disabled:opacity-50"
          >
            {submitting
              ? 'Verifying...'
              : needsSetup
                ? 'Initialize Operator Account'
                : 'Sign In to Command Centre'}
          </button>
        </form>

        <div className="mt-5 border-t border-slate-800 pt-4 text-xs text-slate-400">
          Sessions are verified server-side and held strictly in memory.
        </div>
      </div>
    </div>
  );
};
