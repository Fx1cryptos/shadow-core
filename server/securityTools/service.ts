import { REPORT_TTL_MS, reportExpiry, type parseSummary } from '../../src/lib/securitySummary';
import catalog from '../../shadow_core/tools/catalog.json';

export const sources = Object.entries(catalog).map(([id, name]) => ({
  id, name, execution: false, installation: 'unknown',
  alertParser: id === 'snort' || id === 'ossec',
}));

export function createHistory() {
  type Entry = NonNullable<ReturnType<typeof parseSummary>>;
  const entries: { operator: string; report: Entry }[] = [];
  // One instance per workstation router/account. Evict oldest on capacity.
  let timer: ReturnType<typeof setTimeout> | undefined;
  function prune() {
    clearTimeout(timer);
    timer = undefined;
    const now = Date.now();
    for (let i = entries.length - 1; i >= 0; i--) {
      const expiry = reportExpiry(entries[i].report);
      if (!Number.isFinite(expiry) || expiry <= now) entries.splice(i, 1);
    }
    if (entries.length > 256) entries.shift();
    const next = Math.min(...entries.map(entry => reportExpiry(entry.report)));
    if (Number.isFinite(next)) {
      timer = setTimeout(prune, Math.min(next - now, REPORT_TTL_MS));
      timer.unref();
    }
  }
  return {
    add(operator: string, report: Entry) {
      entries.push({ operator, report });
      prune();
    },
    list(operator: string) {
      prune();
      return entries.filter(entry => entry.operator === operator).slice(-20).reverse().map(entry => entry.report);
    },
    clear(operator: string) {
      for (let i = entries.length - 1; i >= 0; i--) {
        if (entries[i].operator === operator) entries.splice(i, 1);
      }
      prune();
    },
  };
}
