// Redaction applied to every log line BEFORE it is stored and again before it is
// returned. Deliberately aggressive: a false positive hides text, a false negative
// leaks. Pure module (no Node-only APIs except in secretForms) so the browser can reuse looksSensitive.

const ESC_NL = ' \u23ce '; // visible marker for line breaks, so a message cannot forge a log line
// C0/C1 controls, soft hyphen, zero-width, bidi overrides/isolates, line/paragraph separators, BOM, specials.
const INVISIBLE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]/g;

const RULES: Array<[RegExp, string]> = [
  [/-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|KEY BLOCK)-----[\s\S]*?(?:-----END [A-Z0-9 ]*(?:PRIVATE KEY|KEY BLOCK)-----|$)/g, '[REDACTED:private-key]'],
  [/\b(proxy-)?authorization\s*[:=]\s*[^\r\n]*/gi, '$1authorization=[REDACTED]'],
  [/\b(set-cookie|cookie)\s*[:=]\s*[^\r\n]*/gi, '$1=[REDACTED:cookie]'],
  [/\b__Host-fx1=[^\s;,]+/gi, '__Host-fx1=[REDACTED:cookie]'],
  [/\b([a-z][a-z0-9+.-]{1,20}:\/\/)[^\s\/]*@/gi, '$1[REDACTED]@'],
  [/\b(bearer|basic|token)\s+[A-Za-z0-9._~+\/=-]{8,}/gi, '$1 [REDACTED:token]'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(\.[A-Za-z0-9_-]*)?/g, '[REDACTED:jwt]'],
  [/(--?[\w-]*(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|private[_-]?key)[\w-]*)[ =]+(?!\[REDACTED)("[^"]*"|'[^']*'|[^\s]+)/gi, '$1=[REDACTED]'],
  [/("?[\w.-]*(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|private[_-]?key|authorization|credential|session|cookie|seed|mnemonic|signature)[\w.-]*"?\s*[:=]\s*)(?!\[REDACTED)("[^"]*"|'[^']*'|[^\s,;&}]+)/gi, '$1[REDACTED]'],
  [/\b(sk|pk|rk|ghp|gho|ghs|ghu|github_pat|xox[abp]|AIza|AKIA|glpat|npm)[-_A-Za-z0-9]{12,}/g, '[REDACTED:key]'],
  [/\b0x[a-fA-F0-9]{64}\b/g, '[REDACTED:hex-key]'],
  [/\b[a-fA-F0-9]{32,}\b/g, '[REDACTED:hex]'],
  [/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[REDACTED:email]'],
  [/\b(?:\d[ -]?){13,19}\b/g, '[REDACTED:number]'],
  [/\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b/g, '$1.x'],
];

function printable(s: string): boolean {
  if (!s || s.includes('\ufffd')) return false;
  let ok = 0; for (const ch of s) { const c = ch.codePointAt(0)!; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) ok++; }
  return ok / [...s].length > 0.9;
}
function utf8(bytes: Uint8Array): string | null {
  try { const d = new TextDecoder('utf-8', { fatal: true }).decode(bytes); return printable(d) ? d : null; } catch { return null; }
}
function tryBase64(run: string): string | null {
  try {
    let b = run.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, ''); while (b.length % 4) b += '=';
    const bin = atob(b); return utf8(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  } catch { return null; }
}
function tryHex(run: string): string | null {
  if (run.length % 2 || !/^[0-9a-fA-F]+$/.test(run)) return null;
  const out = new Uint8Array(run.length / 2); for (let i = 0; i < out.length; i++) out[i] = parseInt(run.slice(i * 2, i * 2 + 2), 16);
  return utf8(out);
}

function applyRules(s: string, depth: number): string {
  for (const [re, rep] of RULES) s = s.replace(re, rep);
  if (depth < 3) {
    // Base64 / hex wrapped secrets: redact the run when its decoded text would itself be redacted.
    s = s.replace(/[A-Za-z0-9+\/_-]{16,}={0,2}/g, (run) => {
      const d = tryBase64(run) ?? tryHex(run);
      return d && applyRules(d, depth + 1) !== d ? '[REDACTED:encoded]' : run;
    });
  }
  // Long opaque tokens are treated as credentials.
  return s.replace(/\b(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{40,}\b/g, '[REDACTED:token]');
}

function decodeLayers(s: string): string {
  s = s.normalize('NFKC');
  s = s.replace(/\\u([0-9a-fA-F]{4})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)))
       .replace(/\\x([0-9a-fA-F]{2})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)));
  for (let i = 0; i < 3; i++) {
    let d: string;
    try { d = decodeURIComponent(s); } catch { d = s.replace(/%([0-9a-fA-F]{2})/g, (_m, h) => String.fromCharCode(parseInt(h, 16))); }
    if (d === s) break; s = d;
  }
  return s.replace(INVISIBLE, '');
}

function secretForms(secrets: readonly string[]): string[] {
  const out = new Set<string>();
  for (const v of secrets) {
    if (!v || v.length < 8) continue;
    out.add(v); out.add(encodeURIComponent(v));
    out.add(Buffer.from(v).toString('base64')); out.add(Buffer.from(v).toString('base64url')); out.add(Buffer.from(v).toString('hex'));
  }
  return [...out];
}

/** `secrets`: literal runtime secret values (and their encoded forms) to scrub wherever they appear. */
export function redact(input: unknown, max = 600, secrets: readonly string[] = []): string {
  let s: string;
  if (typeof input === 'string') s = input;
  else if (input instanceof Error) s = `${input.name}: ${input.message}`;
  else { try { s = JSON.stringify(input) ?? String(input); } catch { s = String(input); } }
  s = decodeLayers(s.slice(0, max * 4));
  for (const f of secretForms(secrets)) s = s.split(f).join('[REDACTED:secret]');
  s = applyRules(s, 0);
  s = s.replace(/\r\n|\n|\r/g, ESC_NL).replace(/\t/g, ' ');
  return s.length > max ? s.slice(0, max) + '…' : s;
}

/** True when text would be changed by redaction, i.e. it looks sensitive. */
export function looksSensitive(text: string): boolean {
  const r = redact(text, text.length + 50);
  return r !== text.replace(/\r\n|\n|\r/g, ESC_NL).replace(/\t/g, ' ').normalize('NFKC').replace(INVISIBLE, '');
}

// Request paths: drop query strings entirely (they may carry tokens) and collapse ids.
export function safePath(url: string, secrets: readonly string[] = []): string {
  const p = url.split('?')[0].slice(0, 160);
  return redact(p.replace(/\/[0-9a-f]{8}-[0-9a-f-]{27}/gi, '/:id').replace(/\/[A-Za-z0-9_-]{24,}/g, '/:token'), 160, secrets);
}
