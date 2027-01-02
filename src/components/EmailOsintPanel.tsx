import React from "react";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { checkPwnedPassword } from '../lib/pwnedPassword';
import { apiFetch } from '../lib/api';
import type { CheckStatus, EmailInvestigation, EmailInvestigationReport, EmailTarget, Signal } from '../types/emailOsint';

const path = '/api/emailosint';
const field = 'w-full rounded border border-slate-700 bg-slate-950 p-2 text-slate-100';
const button = 'rounded border border-slate-600 px-3 py-2 text-sm hover:border-emerald-400 disabled:opacity-50';
const card = 'min-w-0 space-y-3 rounded-xl border border-slate-800 bg-slate-900 p-4';
const statuses: Record<CheckStatus, string> = {
  observed: 'Observed', not_found: 'No matching record', invalid: 'Invalid record',
  unauthorized: 'Provider authorization denied. Check the key and plan.',
  rate_limited: 'Provider rate limit reached', failed: 'Provider check failed',
  no_breaches: 'No publicly disclosed breaches found', breaches_found: 'Breaches found',
  unavailable: 'Temporarily unavailable', not_requested: 'Not requested', not_configured: 'Provider not configured',
};

function SignalRow<T>({ title, signal, render }: { title: string; signal: Signal<T>; render: (value: T) => ReactNode }) {
  return <div className="rounded border border-slate-800 p-3">
    <dt className="font-semibold">{title}</dt>
    <dd className="break-words text-sm text-slate-300">{(signal.status === 'observed' || signal.status === 'breaches_found') && signal.value !== undefined
      ? render(signal.value) : statuses[signal.status]}</dd>
  </div>;
}

export async function importTarget(file: File) {
  if (file.size > 128000) throw new Error('Report exceeds 128 KB.');
  let imported;
  try { imported = JSON.parse(await file.text())?.target; }
  catch { throw new Error('Invalid report JSON.'); }
  if (typeof imported?.email !== 'string' || imported.email.length > 270 ||
      (imported.label !== undefined && (typeof imported.label !== 'string' || imported.label.length > 100))) {
    throw new Error('Invalid report target.');
  }
  const pos = imported.email.indexOf(':');
  return { kind: pos < 0 ? 'email' : imported.email.slice(0,pos),
    email: imported.email.slice(pos+1), label: imported.label };
}

export function clearChangedConsent(event: FormEvent<HTMLFormElement>) {
  const consent = event.currentTarget.elements.namedItem('authorized');
  if (consent && consent !== event.target && 'checked' in consent) consent.checked = false;
}

export function Consent({ password = false }: { password?: boolean }) {
  if (password) return <label className="block text-sm">
    <input required type="checkbox" name="authorized" /> I authorize sending only the first five SHA-1 characters to Pwned Passwords.
  </label>;
  return <label className="block text-sm"><input required type="checkbox" name="authorized" /> I authorize processing these inputs and selected checks: domain and selectors to DNS, handle to GitHub, explicit IP to AbuseIPDB and the selected HIBP lookup (direct sends the full email address; range sends six SHA-1 characters). Headers stay local.</label>;
}

export function Findings({ report }: { report: EmailInvestigationReport }) {
  const { evidence: e, createdAt } = report.investigation;
  return <section className={card}>
    <h4 className="break-words text-lg font-semibold">{report.target.email} · {e.domain}</h4>
    <p className="text-sm text-slate-400">{new Date(createdAt).toLocaleString()} · Unverified observations</p>
    <p role="status">{[e.mx,e.spf,e.dmarc,e.breaches,e.reputation,e.profile,...e.dkim.map(d => d.record)]
      .some(s => ['unavailable','not_configured','invalid','failed','rate_limited','unauthorized'].includes(s.status)) ? 'Partial results — review each check' : 'Collection complete'}</p>
    <dl className="grid gap-2 sm:grid-cols-2">
      <SignalRow title="MX" signal={e.mx} render={rows => rows.map(row => row.exchange === '.' ?
        'Null MX: domain does not accept mail' : row.exchange + ' (priority ' + row.priority + ')').join(', ')} />
      <SignalRow title="SPF" signal={e.spf} render={v => ['all policy: ' + v.allPolicy, v.usesRedirect ? 'redirect published' : ''].filter(Boolean).join('; ')} />
      <SignalRow title="DMARC" signal={e.dmarc} render={v => v.policy + (v.testing ? ' (testing)' : '') +
        (v.subdomainPolicy ? '; subdomains: ' + v.subdomainPolicy : '') +
        (v.legacyPercent !== undefined ? '; legacy pct tag: ' + v.legacyPercent + '%' : '')} />
      <div className="rounded border border-slate-800 p-3"><dt className="font-semibold">DKIM</dt><dd className="break-words text-sm text-slate-300">
        {e.dkim.length ? e.dkim.map(v => <div key={v.selector}>{v.selector}: {v.record.value?.keyState ?? statuses[v.record.status]}</div>) : 'No selectors supplied'}
      </dd></div>
      <SignalRow title={'Have I Been Pwned' + (e.breaches.mode ? ' · ' + e.breaches.mode : '')} signal={e.breaches} render={breaches => breaches.join(', ')} />
      <SignalRow title="GitHub profile" signal={e.profile} render={profile => '@' + profile.handle + ' · ' + profile.confidence + ' confidence. ' + profile.basis} />
      <SignalRow title="AbuseIPDB" signal={e.reputation} render={v => v.ip + ': ' + v.score + '/100 · ' + v.reports + ' reports in 90 days'} />
    </dl>
    {e.breaches.value?.map(name => {
      const info = e.details?.find(item => item.name === name);
      return <p key={name}>{name}: {info ? info.date + ' · ' + info.categories.join(', ') : 'Date and categories unavailable'}</p>;
    })}
    {e.headers && <div className="rounded border border-slate-800 p-3 text-sm">
      <h5 className="font-semibold">Header observations</h5>
      <p>{e.headers.receivedCount} Received headers · Possible public relays: {e.headers.publicRelayCandidates.join(', ') || 'none found'}</p>
      <ol>{e.headers.hops?.map((hop,i) => <li key={i} className="break-all">
        #{i+1} {hop.from || 'Unknown'} → {hop.by || 'Unknown'} · {hop.relay || 'No public relay'} · {hop.utc || 'Time unknown'} {hop.offset}
      </li>)}</ol>
      <p>Newest header first. Relays are unverified; a supplied reputation IP is separate from mail routing.</p>
      <p>Unverified authentication claims: {e.headers.authenticationClaims.map(c => c.mechanism + '=' + c.result).join(', ') || 'none found'}</p>
    </div>}
    {e.breaches.status !== 'not_requested' && <p className="text-sm text-slate-400">Breach data from <a
      href="https://haveibeenpwned.com/" target="_blank" rel="noreferrer" className="underline">Have I Been Pwned</a>.</p>}
    <ul className="list-disc space-y-1 pl-4 text-xs text-slate-400">{report.limitations.map(note => <li key={note}>{note}</li>)}</ul>
  </section>;
}

interface WorkspaceData {
  targets: EmailTarget[];
  sensitiveAllowed: boolean;
  airGap: boolean;
  providers: { breaches: boolean; reputation: boolean };
}
type Run = Omit<EmailInvestigation, 'evidence'>;

export function EmailOsintPanel() {
  const [workspace, setWorkspace] = useState<WorkspaceData>();
  const [query, setQuery] = useState('');
  const [comparison, setComparison] = useState<EmailInvestigationReport>();
  const [archived, setArchived] = useState(false);
  const [targetId, setTargetId] = useState('');
  const [history, setHistory] = useState<Run[]>([]);
  const [report, setReport] = useState<EmailInvestigationReport>();
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(true);
  const [passwordResult, setPasswordResult] = useState('');
  const [confirmDelete, setConfirmDelete] = useState(false);
  const controller = useRef<AbortController | null>(null);

  async function loadWorkspace(signal: AbortSignal) {
    const result = await apiFetch<WorkspaceData>(path + '/targets', { signal });
    signal.throwIfAborted();
    setWorkspace(result);
  }

  useEffect(() => {
    const current = new AbortController();
    controller.current = current;
    void loadWorkspace(current.signal).catch(err => {
      if (!current.signal.aborted) setNotice(err instanceof Error ? err.message : 'Unable to load EmailOSINT.');
    }).finally(() => { if (!current.signal.aborted) setBusy(false); });
    return () => current.abort();
  }, []);

  async function run(task: (signal: AbortSignal) => Promise<void>) {
    const signal = controller.current?.signal;
    if (!signal || signal.aborted || busy) return;
    setBusy(true);
    setNotice('');
    try {
      await task(signal);
    } catch (err) {
      if (!signal.aborted) setNotice(err instanceof Error ? err.message : 'Request failed.');
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  async function loadHistory(id: string, signal: AbortSignal) {
    const result = await apiFetch<{ history: Run[] }>(path + '/targets/' + id + '/history', { signal });
    signal.throwIfAborted();
    setHistory(result.history);
  }

  async function showReport(id: string, signal: AbortSignal, download = false) {
    const result = await apiFetch<EmailInvestigationReport>(path + '/investigations/' + id + '/report' +
      (download ? '?download=1' : ''), { signal });
    signal.throwIfAborted();
    if (!download) { setComparison(undefined); return setReport(result); }
    const url = URL.createObjectURL(new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'email-investigation-' + result.investigation.id + '.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function saveTarget(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    void run(async signal => {
      const { target } = await apiFetch<{ target: EmailTarget }>(path + '/targets', {
        method: 'POST', body: JSON.stringify({ kind: data.get('kind'), email: data.get('email'), label: data.get('label') }), signal,
      });
      signal.throwIfAborted();
      form.reset();
      setTargetId(target.id);
      setHistory([]);
      setReport(undefined); setComparison(undefined);
      setConfirmDelete(false);
      await loadWorkspace(signal);
    });
  }

  function investigate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    if (!data.has('authorized')) return;
    const raw = String(data.get('headers') ?? '');
    const headersField = form.elements.namedItem('headers');
    const mode = form.elements.namedItem('breachMode');
    if (mode instanceof HTMLSelectElement) mode.value = '';
    const consent = form.elements.namedItem('authorized');
    if (consent instanceof HTMLInputElement) consent.checked = false;
    if (headersField instanceof HTMLTextAreaElement) headersField.value = '';
    void run(async signal => {
      const { investigation } = await apiFetch<{ investigation: EmailInvestigation }>(
        path + '/targets/' + targetId + '/investigations', {
          method: 'POST', signal,
          body: JSON.stringify({
            selectors: String(data.get('selectors') ?? '').toLowerCase().split(/[ ,]+/).filter(Boolean),
            handle: String(data.get('handle') ?? '').trim() || undefined,
            ip: String(data.get('ip') ?? '').trim() || undefined,
            breach: Boolean(data.get('breachMode')), breachMode: data.get('breachMode') || undefined, authorized: data.has('authorized'), headers: raw.trim() ? raw : undefined,
          }),
        },
      );
      await loadHistory(targetId, signal);
      await showReport(investigation.id, signal);
    });
  }

  function checkPassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    if (!new FormData(form).has('authorized')) return;
    const password = String(new FormData(form).get('password') ?? '');
    form.reset();
    setPasswordResult('');
    void run(async signal => {
      const match = await checkPwnedPassword(password, signal);
      setPasswordResult(match ? 'This password appears in Pwned Passwords. Replace it wherever you use it.' :
        'No match in Pwned Passwords. This does not guarantee the password is safe.');
    });
  }

  const visible = history.filter(entry => Boolean(entry.archived) === archived && (entry.createdAt+' '+entry.id+' '+new Date(entry.createdAt).toLocaleString()).includes(query));
  const selected = workspace?.targets.find(t => t.id === targetId);
  const mailboxTarget = selected && !selected.email.includes(':');
  const dnsTarget = mailboxTarget || selected?.email.startsWith('domain:');
  return <section className="space-y-4">
    <header>
      <h3 className="text-2xl font-semibold">EmailOSINT</h3>
      <p className="text-sm text-slate-400">Investigate email domains, review evidence, and export reports from your private workspace.</p>
    </header>
    {workspace && <p className="text-sm">HIBP: {workspace.providers.breaches ? 'configured' : 'unconfigured'} · AbuseIPDB: {workspace.providers.reputation ? 'configured' : 'unconfigured'} · Sensitive checks: {workspace.sensitiveAllowed ? 'owner' : 'owner required'}</p>}
    {notice && <p role="alert" className="rounded border border-amber-800 p-3 text-sm text-amber-200">{notice}</p>}
    {!workspace && <button className={button} disabled={busy} onClick={() => void run(loadWorkspace)}>{busy ? 'Loading…' : 'Retry'}</button>}
    {workspace && <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
      <div className="space-y-4">
        <form className={card} onSubmit={saveTarget}>
          <h4 className="font-semibold">Save a target</h4>
          <label className="block text-sm">Identifier type<select name="kind" className={field}>
            {['email','domain','ip','username','organization','phone','wallet'].map(k => <option key={k}>{k}</option>)}
          </select></label>
          <p className="text-xs">Phone: international + prefix. Wallet: public 0x address. Non-mail identifiers are local references only.</p>
          <label className="block text-sm">Identifier<input name="email"  className={field} autoComplete="off" maxLength={254} required /></label>
          <label className="block text-sm">Label (optional)<input name="label" className={field} maxLength={100} /></label>
          <button className={button} disabled={busy}>Save target</button>
        </form>
        <div className={card}>
          <label className="block text-sm">Import target from a JSON report (no evidence)
            <input type="file" accept=".json" disabled={busy} className={field} onChange={event=>{
              const file=event.currentTarget.files?.[0];
              event.currentTarget.value='';
              if (!file) return;
              void run(async signal=>{
                const target = await importTarget(file);
                signal.throwIfAborted();
                await apiFetch(path+'/targets',{method:'POST',signal,body:JSON.stringify(target)});
                await loadWorkspace(signal);
                setNotice('Imported target. Select it below.');
              });
            }}/>
          </label>
          <label className="block text-sm">Saved targets<select value={targetId} disabled={busy} className={field} onChange={event => {
            const id = event.target.value;
            setTargetId(id); setHistory([]); setReport(undefined); setComparison(undefined); setConfirmDelete(false);
            if (id) void run(signal => loadHistory(id, signal));
          }}>
            <option value="">Choose a target</option>
            {workspace.targets.map(t => <option key={t.id} value={t.id}>{t.label ? t.label + ' · ' : ''}{t.email}</option>)}
          </select></label>
          {selected && <form key={selected.id} className="space-y-2" onSubmit={event => {
            event.preventDefault();
            const label = new FormData(event.currentTarget).get('newLabel');
            void run(async signal => {
              await apiFetch(path + '/targets/' + targetId, { method: 'PATCH', signal, body: JSON.stringify({ label }) });
              await loadWorkspace(signal);
            });
          }}>
            <label className="block text-sm">Target label<input className={field} name="newLabel" defaultValue={selected.label} maxLength={100} /></label>
            <div className="flex flex-wrap gap-2">
              <button className={button} disabled={busy}>Update label</button>
              <button className={button} disabled={busy} type="button" onClick={() => setConfirmDelete(!confirmDelete)}>{confirmDelete ? 'Cancel' : 'Delete target'}</button>
              {confirmDelete && <button className={button} disabled={busy} type="button" onClick={() => void run(async signal => {
                await apiFetch(path + '/targets/' + targetId, { method: 'DELETE', signal });
                signal.throwIfAborted();
                setTargetId(''); setHistory([]); setReport(undefined); setComparison(undefined); setConfirmDelete(false);
                await loadWorkspace(signal);
              })}>Delete target and history</button>}
            </div>
          </form>}
          {selected && <div>
            <h4 className="mb-2 font-semibold">History</h4>
            <label className="block">Search date or ID<input className={field} value={query} onChange={e => setQuery(e.target.value)} /></label>
            <label><input type="checkbox" checked={archived} onChange={e=>setArchived(e.target.checked)} /> Archived only</label>
            {visible.length ? <ul className="max-h-64 space-y-1 overflow-auto">{visible.map(entry => <li key={entry.id}>
              <button className={button} disabled={busy} aria-pressed={report?.investigation.id === entry.id} onClick={() => void run(signal => showReport(entry.id, signal))}>
                {new Date(entry.createdAt).toLocaleString()}
              </button>
              <div className="flex flex-wrap gap-1">
                {report && entry.id !== report.investigation.id && <button className={button} disabled={busy}
                  onClick={() => void run(async signal => {
                    const other = await apiFetch<EmailInvestigationReport>(path+'/investigations/'+entry.id+'/report',{signal});
                    signal.throwIfAborted();
                    setComparison(other);
                  })}>Compare</button>}
                {[entry.archived ? 'restore' : 'archive','erase'].map(action =>
                  <button className={button} key={action} disabled={busy} onClick={() => {
                    if (action === 'erase' && !window.confirm('Permanently delete this investigation?')) return;
                    void run(async signal => {
                      await apiFetch(path+'/investigations/'+entry.id+'/status',{method:'POST',signal,body:JSON.stringify({action})});
                      setReport(undefined); setComparison(undefined);
                      await loadHistory(targetId,signal);
                    });
                  }}>{action}</button>)}
              </div>
            </li>)}</ul> : <p className="text-sm text-slate-400">No investigations loaded.</p>}
          </div>}
        </div>
      </div>
      <div className="space-y-4">
        {selected && <form className={card} key={selected.id} onChange={clearChangedConsent} onSubmit={investigate}>
          <h4 className="font-semibold">New investigation</h4>
          <p className="text-sm text-slate-400">{workspace.airGap ? 'Air-gap mode: only authorized header analysis is available.' : 'Email and domain targets include DNS. For local references, enter a handle or public IP below.'}</p>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-sm">DKIM selectors (up to five)<input name="selectors" disabled={workspace.airGap || !dnsTarget} className={field} maxLength={319} placeholder="selector1, selector2" /></label>
            <label className="block text-sm">Known public GitHub handle<input name="handle" disabled={workspace.airGap} className={field} maxLength={39} /></label>
            <label className="block text-sm">Public IP for AbuseIPDB<input name="ip" className={field} maxLength={45} disabled={workspace.airGap || !workspace.providers.reputation} placeholder={workspace.providers.reputation ? 'IPv4 or IPv6' : 'Provider not configured'} /></label>
          </div>
          {workspace.sensitiveAllowed && mailboxTarget && <fieldset className="space-y-2 rounded border border-slate-700 p-3">
            <legend className="px-1 text-sm">Authorized evidence</legend>
            <label className="block text-sm">Have I Been Pwned
              <select className={field} name="breachMode" disabled={workspace.airGap || !workspace.providers.breaches}>
                <option value="">Do not check</option>
                <option value="direct">Direct — send the full email address to HIBP</option>
                <option value="range">Private range — send a six-character hash prefix (eligible plans)</option>
              </select></label>
            <label className="block text-sm">Email headers (no message body)<textarea name="headers" className={field} rows={4} maxLength={24576} autoComplete="off" /></label>
          </fieldset>}
          <Consent />
          <button className={button} disabled={busy || (workspace.airGap && !(mailboxTarget && workspace.sensitiveAllowed))}>{busy ? 'Working…' : 'Run investigation'}</button>
        </form>}
        {report && <>
          <button className={button} disabled={busy} onClick={() => void run(signal => showReport(report.investigation.id, signal, true))}>Export JSON report</button>
          <div className={comparison ? 'grid gap-2 xl:grid-cols-2' : ''}>
            <Findings report={report} />
            {comparison && <Findings report={comparison} />}
          </div>
        </>}
        <form className={card} onChange={clearChangedConsent} onSubmit={checkPassword}>
          <h4 className="font-semibold">Pwned Passwords</h4>
          <p className="text-sm text-slate-400">Matching happens in this browser. Only the first five characters of a hash are sent, and results are not saved.</p>
          <Consent password />
          <label className="block text-sm">Password to check<input required name="password" type="password" className={field} maxLength={1024} autoComplete="new-password" /></label>
          <button className={button} disabled={busy || workspace.airGap || !globalThis.isSecureContext}>Check password</button>
          {!globalThis.isSecureContext && <p>Use HTTPS or a secure loopback context to check a password.</p>}
          {passwordResult && <p role="status" className="text-sm">{passwordResult}</p>}
        </form>
      </div>
    </div>}
  </section>;
}
