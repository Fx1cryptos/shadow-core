import React, { useEffect, useState } from 'react';
import { ArrowDownToLine, BookOpen, FlaskConical, Layers3, Shield, Wallet } from 'lucide-react';
import { apiFetch, ApiError } from '../lib/api';
import { displayUnits, readPublicWallet, type PublicProvider } from '../lib/publicWallet';
import type { ToolInventory, WalletNetwork, WalletObservation, WatchedWallet, TransactionObservation } from '../types/wallet';

type Network = WalletNetwork & { providers: { status: string; provider: string; checkedAt: string | null }[] };
const endpoint = '/api/wallets';
const field = 'w-full min-w-0 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100';
const action = 'inline-flex min-h-10 items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-sm text-slate-100 hover:border-emerald-400 disabled:opacity-50';
const card = 'min-w-0 rounded-xl border border-slate-800 bg-slate-900/60 p-4 sm:p-5';
const errorText = (err: unknown) => err instanceof ApiError && err.status === 401 ? 'Session expired. Sign in and try again.'
  : err instanceof ApiError && err.status === 403 ? 'This operation requires an administrator or analyst.'
  : err instanceof ApiError && /^[^<>]{1,220}$/.test(err.message) ? err.message : 'Wallet service unavailable. Try again later.';
const post = <T,>(route: string, body: object, method = 'POST') =>
  apiFetch<T>(endpoint + route, { method, body: JSON.stringify(body) });
function saveObservation(result: WalletObservation) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url; link.download = 'fx1-wallet-observation.json';
  link.click(); window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function WalletWorkspace() {
  const [view, setView] = useState<'inspect' | 'portfolio' | 'crypto' | 'tools' | 'recovery' | 'transactions'>('inspect');
  const [networks, setNetworks] = useState<Network[] | null>(null);
  const [network, setNetwork] = useState('ethereum');
  const [txId, setTxId] = useState('');
  const [transaction, setTransaction] = useState<TransactionObservation | null>(null);
  const [address, setAddress] = useState('');
  const [token, setToken] = useState('');
  const [spender, setSpender] = useState('');
  const [result, setResult] = useState<WalletObservation | null>(null);
  const [watchlist, setWatchlist] = useState<WatchedWallet[] | null>(null);
  const [portfolio, setPortfolio] = useState<Record<string, WalletObservation>>({});
  const [tools, setTools] = useState<ToolInventory[] | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');

  async function loadNetworkStatus() {
    const data = await apiFetch<{ networks: Network[] }>(endpoint + '/networks');
    if (!Array.isArray(data.networks)) throw new Error();
    setNetworks(data.networks);
  }
  async function reloadWatchlist() {
    const data = await apiFetch<{ wallets: WatchedWallet[] }>(endpoint + '/watchlist');
    if (!Array.isArray(data.wallets)) throw new Error();
    setWatchlist(data.wallets);
  }

  useEffect(() => { void loadNetworkStatus().catch(err => setError(errorText(err))); }, []);
  useEffect(() => {
    if (view === 'portfolio') void reloadWatchlist().catch(err => setError(errorText(err)));
    if (view === 'tools') void apiFetch<{ tools: ToolInventory[] }>(endpoint + '/tools').then(data => {
      if (!Array.isArray(data.tools)) throw new Error();
      setTools(data.tools);
    }).catch(err => setError(errorText(err)));
  }, [view]);

  async function perform(work: () => Promise<void>) {
    setBusy(true); setError(''); setNotice('');
    try { await work(); }
    catch (err) { setError(errorText(err)); }
    finally { setBusy(false); }
  }
  async function inspect(selection: Pick<WatchedWallet, 'network' | 'address'> & { token?: string; spender?: string }) {
    const snapshot = await post<WalletObservation>('/inspect', selection);
    if (!snapshot.source?.retrievedAt || !snapshot.native) throw new Error();
    setPortfolio(current => ({ ...current, [snapshot.network + ':' + snapshot.address]: snapshot }));
    return snapshot;
  }
  async function connect() {
    const provider = (window as Window & { ethereum?: PublicProvider }).ethereum;
    if (!provider || !networks) { setError('No injected wallet provider is available in this browser. Enter a public address instead.'); return; }
    await perform(async () => {
      let selection;
      try { selection = await readPublicWallet(provider, networks); }
      catch (err) {
        setError(err instanceof Error && /^(Wallet did not|The wallet is|No public account)/.test(err.message) ?
          err.message : 'Wallet connection was rejected or unavailable.');
        return;
      }
      setNetwork(selection.network); setAddress(selection.address); setResult(null); setTransaction(null); setToken(''); setSpender('');
      setNotice('Public address copied for inspection. Changing accounts or networks in your wallet does not change this selection.');
    });
  }
  const selected = networks?.find(n => n.id === network);
  const sections = [
    ['inspect', 'Multi-chain explorer', Wallet], ['portfolio', 'Portfolio watchlist', Layers3], ['transactions', 'Blockchain forensics', Shield],
    ['crypto', 'Cryptographic Research Lab', FlaskConical], ['tools', 'Security Tool Registry', Shield],
    ['recovery', 'Personal Wallet Recovery', BookOpen],
  ] as const;

  const networkField = (onChange: (id: string) => void) => <label className="space-y-1 text-sm">Network
    <select className={field} value={network} disabled={busy || !networks} onChange={e => onChange(e.target.value)}>
      {(networks ?? []).map(n => <option key={n.id} value={n.id}>{n.name}</option>)}
    </select>
  </label>;

  return <section className="space-y-4">
    <header className={card}>
      <p className="text-xs font-semibold uppercase tracking-widest text-emerald-400">FX1 ShadowCore / Blockchain</p>
      <h1 className="mt-1 text-2xl font-semibold text-white">Wallet Intelligence</h1>
      <p className="mt-2 text-sm text-slate-400">Inspect public records across networks without signing or sending a transaction.</p>
    </header>
    <nav aria-label="Wallet Intelligence" className="flex flex-wrap gap-2">{sections.map(([id, label, Icon]) =>
      <button key={id} type="button" aria-pressed={view === id} onClick={() => { setError(''); setNotice(''); setView(id); }}
        className={action + (view === id ? ' border-emerald-400 bg-emerald-950/50' : '')}><Icon size={16}/>{label}</button>)}</nav>
    {error && <p role="alert" className="rounded-lg border border-rose-900 bg-rose-950/40 p-3 text-sm text-rose-200">{error}</p>}
    {notice && <p role="status" className="text-sm text-emerald-300">{notice}</p>}
    {view === 'inspect' && <>
      <form className={card + ' space-y-4'} onSubmit={e => { e.preventDefault(); void perform(async () => {
        setResult(null);
        try { setResult(await inspect({ network, address, ...(selected?.family === 'evm' && token && { token, ...(spender && { spender }) }) })); }
        finally { void loadNetworkStatus().catch(() => {}); }
      }); }}>
        <div className="grid gap-3 sm:grid-cols-[14rem_minmax(0,1fr)]">
          {networkField(id => { setNetwork(id); setResult(null); setTransaction(null); setToken(''); setSpender(''); })}
          <label className="space-y-1 text-sm">Public wallet address<input className={field + ' font-mono'} value={address}
            maxLength={128} required autoComplete="off" spellCheck={false} disabled={busy}
            onChange={e => { setAddress(e.target.value); setResult(null); }} /></label>
        </div>
        {selected?.family === 'evm' && <details>
          <summary className="text-sm text-slate-300">Optional ERC-20 balance and allowance</summary>
          <div className="mt-2 grid gap-2 sm:grid-cols-2">
            <label className="text-sm">Public token contract<input className={field} value={token} maxLength={42}
              autoComplete="off" spellCheck={false} disabled={busy} onChange={e => { setToken(e.target.value); setResult(null); }} /></label>
            <label className="text-sm">Public spender address<input className={field} value={spender} maxLength={42}
              autoComplete="off" spellCheck={false} disabled={busy || !token} onChange={e => { setSpender(e.target.value); setResult(null); }} /></label>
          </div>
        </details>}
        <p className="text-sm text-slate-400">Choose the chain explicitly. An EVM address alone does not identify which networks hold its funds.</p>
        <div className="flex flex-wrap gap-2">
          <button className={action} disabled={busy || !networks}>{busy ? 'Working…' : 'Inspect address'}</button>
          <button className={action} type="button" disabled={busy || !networks} onClick={connect}>Read browser wallet address</button>
          <button className={action} type="button" disabled={busy || !address || !networks}
            onClick={() => void perform(async () => { await post('/watchlist', { network, address }); setNotice('Address saved to your watchlist.'); })}>
            Save to watchlist
          </button>
        </div>
        {selected && <dl className="grid gap-2 text-sm sm:grid-cols-2">{selected.providers.map(p => <div key={p.provider}>
          <dt className="text-slate-400">{p.provider}</dt><dd>{p.status.replaceAll('_', ' ')}{p.checkedAt && ' · ' + new Date(p.checkedAt).toLocaleString()}</dd>
        </div>)}</dl>}
        <p className="text-xs text-slate-400">Inspection shares the public address with a configured provider. Never enter a seed phrase or private key.</p>
      </form>
      {result && <div className={card + ' space-y-3'}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div><p className="text-sm text-slate-400">Native balance</p>
            <p className="break-all text-2xl font-semibold">{displayUnits(result.native.amount, result.native.decimals)} {result.native.symbol}</p></div>
          <button className={action} onClick={() => saveObservation(result)}><ArrowDownToLine size={16}/>Export observation</button>
        </div>
        <p className="break-all font-mono text-sm">{result.address}</p>
        <p className="text-sm text-slate-300">{result.native.finality} · {result.source.provider} · {result.source.networkVerification} · {new Date(result.source.retrievedAt).toLocaleString()}</p>
        {result.coverage.map(line => <p className="text-sm text-slate-400" key={line}>{line}</p>)}
        {result.transactions && <details><summary>Recent transactions ({result.transactions.length})</summary><ul className="space-y-2 py-2">
          {result.transactions.map(tx => <li key={tx.id} className="break-all text-sm"><code>{tx.id}</code> · {tx.confirmed ? 'Confirmed' : 'Unconfirmed'}</li>)}</ul></details>}
        {result.utxos && <details><summary>Unspent outputs ({result.utxos.length})</summary><ul className="space-y-2 py-2">
          {result.utxos.map(out => <li key={out.id + ':' + out.index} className="break-all text-sm"><code>{out.id}:{out.index}</code> · {out.sats} sat · {out.confirmed ? 'Confirmed' : 'Unconfirmed'}</li>)}</ul></details>}
        {result.tokens && <details><summary>Token observations ({result.tokens.length})</summary><ul className="space-y-2 py-2">
          {result.tokens.map((token, i) => <li key={i} className="break-all text-sm">{displayUnits(token.amount, token.decimals)} · <code>{token.mint}</code>{token.allowance && <p>Allowance: {displayUnits(token.allowance.amount, token.decimals)} to <code>{token.allowance.spender}</code></p>}</li>)}</ul></details>}
      </div>}
    </>}
    {view === 'portfolio' && <div className={card + ' space-y-3'}>
      <h2 className="font-semibold">Your public addresses</h2>
      <p className="text-sm text-slate-400">Refresh addresses individually. Amounts reflect each provider observation; prices, alerts, and scheduled refresh are unavailable.</p>
      {watchlist === null ? <p>{error ? 'Watchlist unavailable.' : 'Loading watchlist…'}</p> : !watchlist.length ? <p>No addresses saved yet.</p> : watchlist.map(w => {
        const key = w.network + ':' + w.address;
        const snapshot = portfolio[key];
        return <article key={key} className="space-y-2 border-t border-slate-800 py-3">
          <div className="break-all">{networks?.find(n => n.id === w.network)?.name ?? w.network} · <code>{w.address}</code></div>
          <p className="text-sm text-slate-400">{snapshot ? displayUnits(snapshot.native.amount, snapshot.native.decimals) + ' ' +
            snapshot.native.symbol + ' · ' + new Date(snapshot.source.retrievedAt).toLocaleString() : 'No observation in this session.'}</p>
          <div className="flex flex-wrap gap-2">
            <button className={action} disabled={busy} onClick={() => void perform(async () => { await inspect({ network: w.network, address: w.address }); })}>Refresh balance</button>
            <button className={action} disabled={busy} onClick={() => void perform(async () => {
              await post('/watchlist', { network: w.network, address: w.address }, 'DELETE'); await reloadWatchlist();
            })}>Remove</button>
          </div>
        </article>;
      })}
    </div>}
    {view === 'transactions' && <form className={card + ' space-y-4'} onSubmit={e => {
      e.preventDefault(); void perform(async () => {
        setTransaction(null);
        const next = await post<TransactionObservation>('/transaction', { network, id: txId });
        if (!next.source || !next.status) throw new Error();
        setTransaction(next);
      });
    }}>
      <h2 className="font-semibold">Public transaction lookup</h2>
      <div className="grid gap-3 sm:grid-cols-[14rem_minmax(0,1fr)]">
        {networkField(id => { setNetwork(id); setResult(null); setTransaction(null); setToken(''); setSpender(''); })}
        <label className="space-y-1 text-sm">Transaction ID<input className={field + ' font-mono'} value={txId}
          maxLength={88} required autoComplete="off" spellCheck={false} disabled={busy}
          onChange={e => { setTxId(e.target.value); setTransaction(null); }} /></label>
      </div>
      <button className={action} disabled={busy || !networks}>{busy ? 'Looking up…' : 'Look up transaction'}</button>
      {transaction && <div role="status" className="space-y-1 rounded-lg border border-slate-800 p-3 text-sm">
        <strong>{transaction.status === 'not_found' ? 'Not found by this provider' :
          transaction.status === 'pending' ? 'Pending' : 'Confirmed by provider; finality varies by chain'}</strong>
        <p className="break-all font-mono">{transaction.id}</p>
        {transaction.height && <p>Block or slot: {transaction.height}</p>}
        {transaction.success !== undefined && <p>Execution status: {transaction.success ? 'Success' : 'Failure'}</p>}
        <p>{transaction.source.provider} · {transaction.source.networkVerification} · {new Date(transaction.source.retrievedAt).toLocaleString()}</p>
      </div>}
    </form>}
    {view === 'crypto' && <CryptoResearch />}
    {view === 'tools' && <div className={card + ' space-y-3'}>
      <h2 className="font-semibold">Security tool inventory</h2>
      <p className="text-sm text-slate-400">A launcher detected on the server PATH has an unverified version and does not enable execution from this workspace.</p>
      {tools === null ? <p>{error ? 'Tool inventory unavailable.' : 'Checking tool inventory…'}</p> :
        <ul className="grid gap-2 sm:grid-cols-2">{tools.map(tool => <li key={tool.id} className="rounded-lg border border-slate-800 p-3">
          <strong>{tool.name}</strong><p className="text-sm text-slate-400">{tool.installed === null ? 'External service'
            : tool.installed ? 'Launcher detected on PATH' : 'Launcher not detected on PATH'} · execution not enabled</p>
          <p className="text-xs text-slate-500">Checked {new Date(tool.checkedAt).toLocaleString()}</p>
        </li>)}</ul>}
    </div>}
    {view === 'recovery' && <div className={card + ' space-y-3'}>
      <h2 className="font-semibold">Offline recovery checklist</h2>
      <p className="text-sm text-slate-300">Use this for a wallet you own. ShadowCore does not accept a backup file, seed phrase, PIN, or private key.</p>
      <ol className="list-decimal space-y-2 pl-5 text-sm text-slate-300">
        <li>Identify the original wallet software and network using nonsecret records such as your public receive address or an old transaction ID.</li>
        <li>Verify the publisher and use its official recovery instructions on a trusted device. Keep your existing backup intact.</li>
        <li>Compare the restored wallet's public receive address and network with your known records before trusting its balance.</li>
      </ol>
    </div>}
  </section>;
}

function CryptoResearch() {
  const [kind, setKind] = useState('key');
  const [publicKey, setPublicKey] = useState('');
  const [other, setOther] = useState('');
  const [signature, setSignature] = useState('');
  const [output, setOutput] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function run(testCase = false) {
    setOutput(null); setError(''); setBusy(true);
    try {
      const next = kind === 'key' || testCase
        ? await post<Record<string, unknown>>('/crypto/public-key', testCase ? { testCase: true } : { publicKey, ...(other && { address: other }) })
        : await post<Record<string, unknown>>('/crypto/verify', { algorithm: kind, publicKey, message: other, signature });
      if (!('valid' in next)) throw new Error();
      setOutput(next);
    } catch (err) { setError(errorText(err)); }
    finally { setBusy(false); }
  }
  return <form className={card + ' space-y-3'} onSubmit={e => { e.preventDefault(); void run(); }}>
    <h2 className="font-semibold">Verify public cryptographic material</h2>
    <p className="text-sm text-slate-400">The elliptic curve discrete logarithm problem makes it computationally infeasible to recover an ordinary secp256k1 private key from its public point.</p>
    <label className="block text-sm">Experiment<select className={field} value={kind} disabled={busy} onChange={e => {
      setKind(e.target.value); setPublicKey(''); setOther(''); setSignature(''); setOutput(null); setError('');
    }}>
      <option value="key">SEC1 public key and Bitcoin address formats</option>
      <option value="ecdsa">ECDSA · compact signature, 32-byte digest</option>
      <option value="bip340">BIP340 · x-only key and Schnorr signature</option>
    </select></label>
    <label className="block text-sm">Public key (hex)<input className={field} value={publicKey} maxLength={130} spellCheck={false} autoComplete="off" disabled={busy} onChange={e => setPublicKey(e.target.value)} /></label>
    <label className="block text-sm">{kind === 'key' ? 'Bitcoin mainnet address (optional)' : 'Message or digest (hex)'}
      <input className={field} value={other} maxLength={512} spellCheck={false} autoComplete="off" disabled={busy} onChange={e => setOther(e.target.value)} /></label>
    {kind !== 'key' && <label className="block text-sm">Signature (hex)<input className={field} value={signature} maxLength={128} spellCheck={false} autoComplete="off" disabled={busy} onChange={e => setSignature(e.target.value)} /></label>}
    <div className="flex flex-wrap gap-2"><button className={action} disabled={busy || !publicKey}>{busy ? 'Verifying…' : 'Verify'}</button>
      <button className={action} type="button" disabled={busy} onClick={() => void run(true)}>Run supplied public research case</button></div>
    {error && <p role="alert" className="text-rose-300">{error}</p>}
    {output && <div role="status" className="rounded-lg border border-slate-700 p-3">
      <strong>{output.valid ? 'Verification passed' : 'Signature verification failed'}</strong>
      {output.candidates !== undefined && <pre className="mt-2 whitespace-pre-wrap break-all text-xs text-slate-300">{JSON.stringify(output, null, 2)}</pre>}
    </div>}
  </form>;
}
