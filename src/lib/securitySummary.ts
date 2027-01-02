import catalog from '../../shadow_core/tools/catalog.json';

export const REPORT_TTL_MS = 3_600_000;

export function reportExpiry(report: { importedAt: string }): number {
  return Date.parse(report.importedAt) + REPORT_TTL_MS;
}

// Rebuild from fixed fields. Never retain filenames, alert text or arbitrary labels.
export function parseSummary(body: unknown) {
  if (!body || typeof body !== 'object' || Object.keys(body).length !== 2 ||
      !('source' in body) || typeof body.source !== 'string' || !Object.hasOwn(catalog, body.source) ||
      !('counts' in body) || !body.counts || typeof body.counts !== 'object' ||
      Object.keys(body.counts).length !== 4) return;
  const { high, medium, low, info } = body.counts as Record<string, number>;
  if (![high, medium, low, info].every(n => Number.isSafeInteger(n) && n >= 0)) return;
  const total = high + medium + low + info;
  if (total < 1 || total > 1_000_000) return;
  return { source: body.source, counts: { high, medium, low, info }, total, verified: false,
    importedAt: new Date().toISOString() };
}
