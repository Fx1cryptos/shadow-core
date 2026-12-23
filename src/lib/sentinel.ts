import type { CaseEvent } from '../types/investigation';

export function summarize(events: CaseEvent[]) {
  const sources = new Map<string, Set<string>>();
  for (const event of events) {
    if (event.verdict !== 'suspicious') continue;
    const labels = sources.get(event.caseRef) ?? new Set<string>();
    labels.add(event.source);
    sources.set(event.caseRef, labels);
  }
  return [...sources].filter(([, labels]) => labels.size > 1)
    .map(([name, labels]) => name + ': suspicious observations attributed to ' + [...labels].join(', '));
}
