import { appendAuditLog, updateState } from './store.ts';

export function enabled(id: string) {
  const flag = process.env['FX1_' + id.toUpperCase() + '_ENABLED'];
  if (id === 'ollama') return flag === undefined || flag === 'true';
  return ['openai', 'gemini', 'anthropic', 'cerebras', 'groq', 'openrouter'].includes(id) && flag === 'true';
}

// Reserve a conservative operator-defined cost before dispatch. Never refund uncertain calls.
export function reserveCloudCall(id: string) {
  const limit = Number(process.env.FX1_DAILY_LIMIT_MICROS);
  const cost = Number(process.env['FX1_' + id.toUpperCase() + '_REQUEST_MICROS']);
  if (!enabled(id) || !Number.isSafeInteger(limit) || !Number.isSafeInteger(cost) || cost <= 0 || limit < cost)
    throw new Error('Cloud dispatch disabled.');
  const day = new Date().toISOString().slice(0, 10);
  updateState(draft => {
    if (draft.settings.airGapForced || (draft.providerBudget && draft.providerBudget.day > day))
      throw new Error('Cloud dispatch disabled.');
    const used = draft.providerBudget?.day === day ? draft.providerBudget.reservedMicros : 0;
    if (used > limit - cost) throw new Error('Cloud budget exhausted.');
    draft.providerBudget = { day, reservedMicros: used + cost };
  });
  appendAuditLog({ actor: 'brain', actorType: 'system', role: 'system', action: 'provider:reserve',
    outcome: 'allowed', detail: id + ' reserved micros: ' + cost });
}
