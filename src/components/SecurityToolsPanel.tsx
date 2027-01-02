import React, { useEffect, useRef, useState } from 'react';
import { apiFetch } from '../lib/api';
import { parseSummary, REPORT_TTL_MS, reportExpiry } from '../lib/securitySummary';
import type { sources } from '../../server/securityTools/service';

type Summary = NonNullable<ReturnType<typeof parseSummary>>;
type Dashboard = { sources: typeof sources; reports: Summary[] };
const endpoint = '/api/shadowtools/security-reports';

export function activeReports(reports: Summary[], now = Date.now()): Summary[] {
  return reports.filter(report => reportExpiry(report) > now);
}

export function SeverityReport({ report }: { report: Summary }) {
  const json = JSON.stringify(report, null, 2);
  return <article className="space-y-3 rounded-xl border border-slate-700 p-4">
    <header className="flex flex-wrap justify-between gap-2">
      <strong>{report.source} · {report.total} findings</strong>
      <span className="text-amber-300">Unverified import</span>
    </header>
    <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
      {Object.entries(report.counts).map(([label, count]) =>
        <div key={label} className="rounded bg-slate-900 p-3">
          <span className="text-xs uppercase text-slate-400">{label}</span>
          <p className={label === 'high' && count ? 'text-xl text-rose-300' : 'text-xl'}>{count}</p>
        </div>)}
    </div>
    <footer className="flex flex-wrap justify-between gap-2 text-sm">
      <time dateTime={report.importedAt}>{new Date(report.importedAt).toLocaleString()}</time>
      <a className="text-emerald-300 underline" download="severity-report.json"
        href={'data:application/json;charset=utf-8,' + encodeURIComponent(json)}>Export JSON</a>
    </footer>
  </article>;
}

export function SecurityToolsPanel() {
  const [data, setData] = useState<Dashboard>();
  const [input, setInput] = useState('');
  const [consent, setConsent] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);

  async function request(method: 'GET' | 'POST' | 'DELETE') {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError('');
    try {
      let body: string | undefined;
      if (method === 'POST') {
        let report;
        try { report = parseSummary(JSON.parse(input)); } catch { report = undefined; }
        if (!report || !consent) throw new Error('Use a source ID and four nonnegative counts with at least one finding.');
        body = JSON.stringify({ source: report.source, counts: report.counts });
      }
      const result = await apiFetch<Partial<Dashboard> & Pick<Dashboard, 'reports'>>(endpoint, {
        method, signal: controller.signal,
        ...(method === 'POST' ? { body, headers: { 'X-FX1-Report-Consent': consent ? 'yes' : 'no' } } : {}),
      });
      if (controller.signal.aborted) return;
      setData(previous => ({ sources: result.sources ?? previous?.sources ?? [], reports: activeReports(result.reports) }));
      if (method === 'POST') setInput('');
    } catch (err) {
      if (!controller.signal.aborted) setError(err instanceof Error ? err.message : 'Report request failed.');
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
        setConsent(false);
      }
    }
  }

  useEffect(() => {
    void request('GET');
    return () => { pending.current?.abort(); pending.current = null; };
  }, []);

  useEffect(() => {
    if (!data?.reports.length) return;
    const expiry = Math.min(...data.reports.map(reportExpiry));
    const timer = window.setTimeout(() => {
      setData(current => current && { ...current, reports: activeReports(current.reports) });
    }, Math.max(0, Math.min(expiry - Date.now(), REPORT_TTL_MS)));
    return () => window.clearTimeout(timer);
  }, [data]);

  return <section className="space-y-4 rounded-xl border border-slate-800 p-4">
    <h3 className="text-xl font-semibold">Security Tools Centre</h3>
    <p className="text-sm text-slate-400">Offline reporting only. Installation unknown · execution disabled.</p>
    {busy && <p role="status">Updating reports…</p>}
    {error && <p role="alert" className="text-rose-300">{error}</p>}
    {!data && !busy && <button onClick={() => request('GET')}>Retry</button>}
    {data && <>
      <details>
        <summary className="cursor-pointer text-emerald-300">{data.sources.length} supported report sources</summary>
        <ul className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {data.sources.map(source => <li key={source.id} className="rounded border border-slate-700 p-2">
            {source.name} <code className="text-emerald-300">{source.id}</code>
            <p className="text-xs text-slate-400">{source.alertParser ? 'Local CLI parser + summary' : 'Summary only'}</p>
          </li>)}
        </ul>
      </details>
      <form className="space-y-3" onSubmit={event => { event.preventDefault(); void request('POST'); }}>
        <label className="block">Paste severity summary JSON only. Never paste raw logs.
          <textarea className="mt-2 w-full rounded bg-slate-900 p-3 font-mono text-sm"
            placeholder='{"source":"snort","counts":{"high":2,"medium":0,"low":1,"info":0}}'
            rows={3} maxLength={1024} value={input} disabled={busy} required spellCheck={false}
            onChange={event => { setInput(event.target.value); setConsent(false); }} />
        </label>
        <label className="block"><input type="checkbox" required checked={consent} disabled={busy}
          onChange={event => setConsent(event.target.checked)} /> I authorize sharing these counts with this workstation.</label>
        <button className="rounded bg-emerald-300 px-4 py-2 text-slate-950 disabled:opacity-50"
          disabled={busy || !consent || !input.trim()}>Import summary</button>
      </form>
      <div className="flex flex-wrap justify-between gap-2">
        <h4>My recent imports · up to 20 from the last hour</h4>
        {!!data.reports.length && <button disabled={busy} onClick={() => request('DELETE')}
          className="text-rose-300">Clear my history</button>}
      </div>
      {!data.reports.length && <p>No summaries imported.</p>}
      {data.reports.map((report, i) => <SeverityReport key={i} report={report} />)}
    </>}
  </section>;
}
