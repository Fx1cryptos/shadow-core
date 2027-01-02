import type { parseSummary } from '../../src/lib/securitySummary';
import catalog from '../../shadow_core/tools/catalog.json';

export const sources = Object.entries(catalog).map(([id, name]) => ({
  id, name, execution: false, installation: 'unknown',
  alertParser: id === 'snort' || id === 'ossec',
}));

export function createHistory() {
  type Entry = NonNullable<ReturnType<typeof parseSummary>>;
  const entries: { operator: string; report: Entry }[] = [];
  // One instance per workstation router/account. Evict oldest on capacity.
  function prune() {
    const cutoff = Date.now() - 3_600_000;
    while (entries.length && Date.parse(entries[0].report.importedAt) <= cutoff) entries.shift();
  }
  return {
    add(operator: string, report: Entry) {
      prune();
      entries.push({ operator, report });
      if (entries.length > 256) entries.shift();
    },
    list(operator: string) {
      prune();
      return entries.filter(entry => entry.operator === operator).slice(-20).reverse().map(entry => entry.report);
    },
    clear(operator: string) {
      for (let i = entries.length - 1; i >= 0; i--) {
        if (entries[i].operator === operator) entries.splice(i, 1);
      }
    },
  };
}
