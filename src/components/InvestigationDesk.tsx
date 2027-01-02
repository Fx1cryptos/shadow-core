import React, { useEffect, useState } from 'react';
import type { TargetScope } from '../types/fx1';
import type { CaseReport } from '../types/investigation';
import { apiFetch } from '../lib/api';

const field = 'w-full rounded border border-slate-600 bg-slate-950 p-2 text-sm text-white';

export function InvestigationDesk({ scopes }: { scopes: TargetScope[] }) {
  const [id, select] = useState('');
  const eligible = scopes.filter(s => s.approved && s.allowedModules.includes('ip_intel')
    && Date.parse(s.validUntil) > Date.now() && (/^[\d.]+$/.test(s.target) || s.target.includes(':')));
  const scope = eligible.find(s => s.id === id);
  return <section className="rounded-xl border border-slate-700 bg-[#121821] p-5 text-slate-200">
    <h2 className="text-lg font-semibold">Security investigations</h2>
    <p className="mb-3 text-sm text-slate-400">Private to your stored administrator identity. Imported observations are unverified. No external lookups.</p>
    <select className={field} aria-label="Approved IP asset" value={scope?.id ?? ''} onChange={e => select(e.target.value)}>
      <option value="">Select an approved IP asset</option>
      {eligible.map(s => <option key={s.id} value={s.id}>{s.name} · {s.target}</option>)}
    </select>
    {scope && <Timeline key={scope.id} id={scope.id} />}
  </section>;
}

function Timeline({ id }: { id: string }) {
  const path = '/api/investigations/' + encodeURIComponent(id);
  const [report, setReport] = useState<CaseReport>();
  const [signals, setSignals] = useState<string[]>([]);
  const [query, search] = useState('');
  const [json, edit] = useState('');
  const [error, fail] = useState('');
  const [busy, lock] = useState(false);
  const [revision, refresh] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    async function read() {
      try {
        const result = await apiFetch<CaseReport>(path, {signal: controller.signal});
        if (!controller.signal.aborted) setReport(result);
      } catch {
        if (!controller.signal.aborted) {
          setReport(undefined);
          fail('History unavailable. Check scope approval and session.');
        }
      }
    }
    void read();
    const timer = setInterval(() => void read(), 60000);
    return () => { clearInterval(timer); controller.abort(); };
  }, [path, revision]);

  useEffect(() => {
    setSignals([]);
    if (!report?.events.length) return;
    const unavailable = () => setSignals(['Background correlation unavailable.']);
    try {
      const worker = new Worker(new URL('../lib/sentinel.worker.ts', import.meta.url), {type: 'module'});
      worker.onerror = unavailable;
      worker.onmessage = e => setSignals(e.data);
      worker.postMessage(report.events);
      return () => worker.terminate();
    } catch { unavailable(); }
  }, [report]);

  async function run(download: boolean) {
    lock(true);
    fail('');
    try {
      if (download) {
        const result = await apiFetch<CaseReport>(path + '/report');
        const a = document.createElement('a');
        a.href = URL.createObjectURL(new Blob([JSON.stringify(result, null, 2)], {type:'application/json'}));
        a.download = 'investigation.json';
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      } else {
        await apiFetch(path, {method:'POST', body:JSON.stringify(JSON.parse(json))});
        edit('');
        refresh(n => n + 1);
      }
    } catch { fail('Request failed. Check JSON, duplicate references, access and rate limits.'); }
    finally { lock(false); }
  }

  const matches = report?.events.filter(e => [e.caseRef,e.source,e.reference,e.verdict,e.country,e.isp]
    .some(v => v?.toLowerCase().includes(query.trim().toLowerCase())));
  return <div className="mt-4 space-y-3 text-sm">
    <details>
      <summary className="cursor-pointer text-cyan-300">Import one attributed observation</summary>
      <p>Use a case reference and evidence ID. Never paste raw logs or credentials.</p>
      <textarea className={field} aria-label="Observation JSON" value={json} maxLength={1024} rows={4}
        placeholder='{"caseRef":"IR-1","source":"internal","reference":"evt-1","observedAt":"2026-01-01T00:00:00.000Z","verdict":"unknown","confidence":0}'
        onChange={e => edit(e.target.value)} />
      <button disabled={busy || !json} className="text-cyan-300 disabled:opacity-50" onClick={() => run(false)}>Save evidence</button>
    </details>
    {error && <p role="alert" className="text-amber-300">{error}</p>}
    {report && <>
      <input className={field} aria-label="Filter case timeline" placeholder="Filter by case, evidence, verdict or source" value={query} onChange={e => search(e.target.value)} />
      {signals.map(signal => <p className="text-amber-300" key={signal}>{signal}</p>)}
      <ol className="max-h-72 overflow-auto">
        {matches?.map(e => <li key={e.id} className="break-words border-b border-slate-700 py-2">
          <strong>{e.caseRef}</strong> · {e.verdict} · reported confidence {e.confidence}% · {e.source} / {e.reference}
          <div className="text-slate-400">{e.observedAt} · {e.address} {e.country} {e.asn && 'AS' + e.asn} {e.isp}</div>
        </li>)}
      </ol>
      {!matches?.length && <p>No matching observations.</p>}
      <button disabled={busy} className="text-cyan-300" onClick={() => run(true)}>Export all cases for this asset (JSON)</button>
    </>}
  </div>;
}
