import { looksSensitive } from '../../server/observe/redact';

// Saved log dashboards: browser-local filter presets only (name, search text, severities).
// They never contain log entries, and search text that looks sensitive is refused.
export interface View { name: string; q: string; severities: string[] }
export const VIEWS_KEY = 'fx1.observe.views';
export const SEVERITIES = ['debug', 'info', 'warn', 'error', 'security'];
const MAX_VIEWS = 20;

export function validateView(input: { name: unknown; q: unknown; severities: unknown }):
  { ok: true; view: View } | { ok: false; error: string } {
  const name = typeof input.name === 'string' ? input.name.trim().slice(0, 40) : '';
  const q = typeof input.q === 'string' ? input.q.slice(0, 100) : '';
  const severities = Array.isArray(input.severities) ? input.severities.filter((s): s is string => SEVERITIES.includes(s as string)) : [];
  if (!name) return { ok: false, error: 'Give the dashboard a name.' };
  if (looksSensitive(name) || looksSensitive(q)) return { ok: false, error: 'Not saved: the name or search text looks like a secret or personal data.' };
  return { ok: true, view: { name, q, severities: [...new Set(severities)] } };
}

type Store = Pick<Storage, 'getItem' | 'setItem'>;
export function loadViews(store: Store): View[] {
  try {
    const raw = JSON.parse(store.getItem(VIEWS_KEY) ?? '[]');
    if (!Array.isArray(raw)) return [];
    const out: View[] = [];
    for (const v of raw.slice(0, MAX_VIEWS)) {
      const r = validateView(v ?? {}); if (r.ok) out.push(r.view);
    }
    return out;
  } catch { return []; }
}
export function saveViews(store: Store, views: View[]): void {
  const clean: View[] = [];
  for (const v of views.slice(0, MAX_VIEWS)) { const r = validateView(v); if (r.ok) clean.push(r.view); }
  store.setItem(VIEWS_KEY, JSON.stringify(clean));
}
