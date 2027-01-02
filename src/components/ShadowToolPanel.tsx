import { useEffect, useRef, useState, type FormEvent } from 'react';
import { apiFetch } from '../lib/api';

const prefix = '/api/shadowtools';

export function ShadowToolPanel({ tool }: { tool: 'wifi' | 'screen' }) {
  const wifi = tool === 'wifi';
  const [file, setFile] = useState<File>();
  const [report, setReport] = useState<unknown>();
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file || request.current) return;
    const form = event.currentTarget;
    if (!wifi && !new FormData(form).has('consent')) return;
    const controller = new AbortController();
    request.current = controller;
    setBusy(true);
    setNotice('');
    setReport(undefined);
    try {
      if (file.size > (wifi ? 160 * 1024 : 4 * 1024 * 1024)) throw new Error('File exceeds the limit.');
      const data = await apiFetch(wifi ? prefix + '/wifitool/inventory' : prefix + '/screentool/image', {
        method: 'POST', signal: controller.signal,
        headers: wifi ? { 'Content-Type': 'application/json' } :
          { 'Content-Type': 'application/octet-stream', 'X-FX1-OCR-Consent': 'yes' },
        body: wifi ? await file.text() : file,
      });
      if (!controller.signal.aborted) setReport(data);
    } catch (error) {
      if (!controller.signal.aborted) setNotice(error instanceof Error ? error.message : 'Request failed.');
    } finally {
      if (!controller.signal.aborted) {
        setBusy(false);
        setFile(undefined);
        form.reset();
      }
      request.current = null;
    }
  }

  function download() {
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a');
    link.download = wifi ? 'wifi-inventory.json' : 'redacted-screen.json';
    link.href = url;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return <section className="space-y-4 rounded-xl border border-slate-800 bg-[#121821] p-5">
    <h3 className="text-xl font-semibold">{wifi ? 'WiFi Tools' : 'Screen Reader'}</h3>
    <p className="text-sm text-slate-400">{wifi
      ? 'Run the local Wi-Fi CLI and import its JSON inventory. Imported observations are unverified.'
      : 'Select a PNG, JPEG or WebP screenshot from your device. The workstation redacts numeric text and returns no raw OCR.'}</p>
    <form onSubmit={submit} className="space-y-3">
      <label className="block">File<input className="block w-full" required type="file" disabled={busy}
        accept={wifi ? '.json' : 'image/png,image/jpeg,image/webp'}
        onChange={event => {
          const consent = event.currentTarget.form?.elements.namedItem('consent');
          if (consent instanceof HTMLInputElement) consent.checked = false;
          setFile(event.target.files?.[0]); setReport(undefined); setNotice(''); }} /></label>
      {!wifi && <label className="block"><input required name="consent" type="checkbox" disabled={busy} /> I authorize local OCR of this image.</label>}
      <button className="rounded border border-slate-700 px-3 py-2" disabled={busy || !file}>
        {busy ? 'Processing…' : wifi ? 'Import inventory' : 'Read screenshot'}
      </button>
    </form>
    {notice && <p role="alert">{notice}</p>}
    {report !== undefined && <>
      <pre className="overflow-auto whitespace-pre-wrap break-all text-sm">{JSON.stringify(report, null, 2)}</pre>
      <button type="button" onClick={download} className="rounded border border-slate-700 px-3 py-2">Export JSON</button>
    </>}
  </section>;
}
