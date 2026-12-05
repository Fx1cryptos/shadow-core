// Redaction applied to every log line BEFORE it is stored. Pattern-based and
// deliberately aggressive: a false positive hides text, a false negative leaks.
const RULES: Array<[RegExp, string]> = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g, '[REDACTED:private-key]'],
  [/\b(bearer|basic)\s+[A-Za-z0-9._~+\/=-]{8,}/gi, '$1 [REDACTED:token]'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(\.[A-Za-z0-9_-]*)?/g, '[REDACTED:jwt]'],
  [/(__Host-fx1|set-cookie|cookie)\s*[:=]\s*[^\r\n;]+/gi, '$1=[REDACTED:cookie]'],
  [/("?[\w.-]*(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|private[_-]?key|authorization|credential|session|seed|mnemonic)[\w.-]*"?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}]+)/gi, '$1[REDACTED]'],
  [/\b(sk|pk|rk|ghp|gho|ghs|xox[abp]|AIza|AKIA|glpat)[-_A-Za-z0-9]{12,}/g, '[REDACTED:key]'],
  [/\b0x[a-fA-F0-9]{64}\b/g, '[REDACTED:hex-key]'],
  [/\b[a-fA-F0-9]{64,}\b/g, '[REDACTED:hex]'],
  [/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[REDACTED:email]'],
  [/\b(?:\d[ -]?){13,19}\b/g, '[REDACTED:number]'],
  [/\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b/g, '$1.x'],
];

export function redact(input: unknown, max = 600): string {
  let s: string;
  if (typeof input === 'string') s = input;
  else if (input instanceof Error) s = `${input.name}: ${input.message}`;
  else { try { s = JSON.stringify(input) ?? String(input); } catch { s = String(input); } }
  s = s.slice(0, max * 4);
  for (const [re, rep] of RULES) s = s.replace(re, rep);
  s = s.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, ' ');
  return s.length > max ? s.slice(0, max) + '…' : s;
}

// Request paths: drop query strings entirely (they may carry tokens) and collapse ids.
export function safePath(url: string): string {
  const p = url.split('?')[0].slice(0, 160);
  return redact(p.replace(/\/[0-9a-f]{8}-[0-9a-f-]{27}/gi, '/:id').replace(/\/[A-Za-z0-9_-]{24,}/g, '/:token'), 160);
}
