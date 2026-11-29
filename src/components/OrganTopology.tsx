import React from 'react';
import { Activity, Brain, Cpu, Eye, HeartPulse, Mic, Wifi, WifiOff } from 'lucide-react';
import type { ModuleState, OrganId, SystemHealthSnapshot } from '../types/fx1';

interface OrganTopologyProps {
  health: SystemHealthSnapshot | null;
  eyesState: ModuleState;
  earsState: ModuleState;
  browserOnline: boolean;
  onSelectOrgan: (organ: OrganId) => void;
}

function stateLabelColor(state: ModuleState): { text: string; border: string; label: string } {
  switch (state) {
    case 'active':
    case 'ready':
    case 'observing':
    case 'listening':
      return { text: 'text-emerald-400', border: 'border-emerald-500/35', label: state.replace('_', ' ') };
    case 'processing':
      return { text: 'text-amber-400', border: 'border-amber-500/35', label: 'processing' };
    case 'degraded':
    case 'permission_required':
      return { text: 'text-amber-400', border: 'border-amber-500/35', label: state.replace('_', ' ') };
    case 'offline':
      return { text: 'text-slate-300', border: 'border-slate-700', label: 'offline' };
    case 'error':
    case 'disabled':
      return { text: 'text-red-400', border: 'border-red-500/40', label: state };
    default:
      return { text: 'text-slate-400', border: 'border-slate-800', label: state };
  }
}

export const OrganTopology: React.FC<OrganTopologyProps> = ({
  health,
  eyesState,
  earsState,
  browserOnline,
  onSelectOrgan,
}) => {
  const getMod = (id: string) => health?.modules.find((m) => m.id === id);
  const brainMod = getMod('fx1.brain');
  const heartMod = getMod('fx1.heart');
  const breathingMod = getMod('fx1.breathing');

  const activeProviders = health?.providers.filter((p) => p.reachable) || [];
  const primaryProvider = activeProviders[0]?.name || 'Unavailable';

  const organs: Array<{
    id: OrganId;
    title: string;
    role: string;
    state: ModuleState;
    metricLine: string;
    icon: React.ReactNode;
  }> = [
    {
      id: 'brain',
      title: 'The Brain',
      role: 'Intelligence & Decision Core',
      state: brainMod?.state || (browserOnline ? 'ready' : 'offline'),
      metricLine: `${activeProviders.length} active provider(s) · ${primaryProvider}`,
      icon: <Brain className="h-5 w-5" aria-hidden="true" />,
    },
    {
      id: 'eyes',
      title: 'The Eyes',
      role: 'Visual & Document Perception',
      state: eyesState,
      metricLine: `${String(getMod('fx1.eyes')?.metrics?.evidenceStored ?? 0)} evidence item(s) indexed`,
      icon: <Eye className="h-5 w-5" aria-hidden="true" />,
    },
    {
      id: 'ears',
      title: 'The Ears',
      role: 'Audio & Voice Command Gate',
      state: earsState,
      metricLine: 'Push-to-talk & explicit execution confirmation',
      icon: <Mic className="h-5 w-5" aria-hidden="true" />,
    },
    {
      id: 'heart',
      title: 'The Heart',
      role: 'Core Engine & Policy Gatekeeper',
      state: heartMod?.state || 'degraded',
      metricLine: `${health?.modules.length ?? 0} registered modules · ${health?.activeWorkerCount ?? 0} worker(s) online`,
      icon: <HeartPulse className="h-5 w-5" aria-hidden="true" />,
    },
    {
      id: 'breathing',
      title: 'Breathing',
      role: 'Supervisor, Queue & Recovery',
      state: breathingMod?.state || 'degraded',
      metricLine: `Beat #${health?.heartbeatCount ?? 0} · ${health?.pendingTaskCount ?? 0} queued task(s)`,
      icon: <Activity className="h-5 w-5" aria-hidden="true" />,
    },
  ];

  const effectiveOnline = Boolean(browserOnline && health?.internetConnected);

  return (
    <section aria-labelledby="living-architecture-heading" className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h2 id="living-architecture-heading" className="text-2xl font-semibold tracking-tight text-slate-100">
            Living Intelligence System
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Real-time operational state reported directly by Heart telemetry, Breathing supervisor, and browser device permissions.
          </p>
        </div>
        <div className="flex items-center gap-3 text-xs tabular-nums text-slate-300">
          <span className="inline-flex items-center gap-1.5">
            {effectiveOnline ? (
              <Wifi className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            ) : (
              <WifiOff className="h-4 w-4 text-amber-400" aria-hidden="true" />
            )}
            {effectiveOnline ? 'Cloud Connected' : health?.airGapForced ? 'Air-Gap Forced' : 'Offline Mode'}
          </span>
          <span aria-hidden="true" className="text-slate-600">·</span>
          <span className="font-mono">
            Uptime {health ? `${health.uptimeSeconds}s` : '—'}
          </span>
        </div>
      </div>

      {/* Central Interconnection Diagram + 5-Organ Grid */}
      <div className="rounded-xl border border-slate-800 bg-[#121821] p-5 sm:p-6">
        <div className="mb-5 flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
          <div className="flex items-center gap-2.5 text-sm font-medium text-slate-200">
            <Cpu className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            System Signal Flow: Ears / Eyes → Brain → Heart Policy → Scanners & Local Workers · Breathing Continuity
          </div>
          <div className="text-xs font-mono tabular-nums text-slate-400">
            Last heartbeat: {health ? new Date(health.lastHeartbeatAt).toLocaleTimeString() : 'Awaiting server'}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-5">
          {organs.map((organ) => {
            const style = stateLabelColor(organ.state);
            return (
              <button
                key={organ.id}
                type="button"
                onClick={() => onSelectOrgan(organ.id)}
                className={`group flex flex-col justify-between rounded-xl border ${style.border} bg-[#0b0f14] p-4 text-left transition-colors hover:border-emerald-500/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 min-h-[140px]`}
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-200 group-hover:text-emerald-300 transition-colors">
                      {organ.icon}
                    </span>
                    <span className={`text-xs font-medium capitalize tabular-nums ${style.text}`}>
                      {style.label}
                    </span>
                  </div>
                  <h3 className="mt-3 text-base font-semibold text-slate-100">{organ.title}</h3>
                  <p className="mt-0.5 text-xs text-slate-400">{organ.role}</p>
                </div>

                <div className="mt-4 border-t border-slate-800/80 pt-2.5 text-xs text-slate-300 tabular-nums">
                  {organ.metricLine}
                </div>
              </button>
            );
          })}
        </div>
      </div>
    </section>
  );
};
