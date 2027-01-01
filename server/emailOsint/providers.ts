import { createHash } from 'node:crypto';
import type { EmailInvestigation, Signal } from '../../src/types/emailOsint.ts';
import { githubHandlePattern, isPublicIp, mailbox } from './validation.ts';

type Evidence = EmailInvestigation['evidence'];
const userAgent = 'SHADOWCORE-EmailOSINT';

async function boundedText(response: Response, maxBytes: number): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error('Missing provider response.');
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let bytes = 0;
  let text = '';
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      bytes += chunk.value.length;
      if (bytes > maxBytes) throw new Error('Provider response too large.');
      text += decoder.decode(chunk.value, { stream: true });
    }
    return text + decoder.decode();
  } finally {
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

const object = (input: unknown): Record<string, unknown> =>
  input && typeof input === 'object' && !Array.isArray(input) ? input as Record<string, unknown> : {};

function ipIdentity(ip: string): string {
  return ip.includes(':') ? new URL('https://[' + ip + ']/').hostname : ip;
}

export function createProviders(config: { hibpKey?: string; abuseIpDbKey?: string } = {
  hibpKey: process.env.FX1_EMAIL_OSINT_HIBP_KEY?.trim(),
  abuseIpDbKey: process.env.FX1_EMAIL_OSINT_ABUSEIPDB_KEY?.trim(),
}, transport: typeof fetch = fetch) {
  // All origins are literals; no redirect, callback URL or DNS answer becomes a connection target.
  async function read(url: URL, headers: Record<string, string>, limit: number, allow404 = false) {
    const response = await transport(url, {
      redirect: 'error',
      signal: AbortSignal.timeout(4500),
      headers: { 'User-Agent': userAgent, ...headers },
    });
    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      if (allow404 && response.status === 404) return null;
      throw new Error('Provider rejected request.');
    }
    return boundedText(response, limit);
  }

  return {
    config: { breaches: Boolean(config.hibpKey), reputation: Boolean(config.abuseIpDbKey) },
    async breaches(email: string): Promise<Evidence['breaches']> {
      if (!config.hibpKey) return { status: 'not_configured' };
      if (!mailbox(email)) return { status: 'invalid' };
      // HIBP's range protocol uses SHA-1 as a corpus index.
      const hash = createHash('sha1').update(email.toLowerCase()).digest('hex').toUpperCase();
      try {
        const body = await read(new URL('https://haveibeenpwned.com/api/v3/breachedaccount/range/' + hash.slice(0, 6)), {
          'hibp-api-key': config.hibpKey, Accept: 'application/json',
        }, 1_048_576, true);
        if (body === null) return { status: 'not_found' };
        const rows: unknown = JSON.parse(body);
        if (!Array.isArray(rows)) throw new Error('Invalid breach response.');
        let matching: string[] | undefined;
        for (const row of rows) {
          const { hashSuffix, websites } = object(row);
          if (typeof hashSuffix !== 'string' || !/^[0-9A-F]{34}$/i.test(hashSuffix)) throw new Error('Invalid breach range.');
          if (hashSuffix.toUpperCase() !== hash.slice(6)) continue;
          if (matching || !Array.isArray(websites) || !websites.length ||
            websites.some(name => typeof name !== 'string' || !/^[a-z\d][a-z\d _.+&'-]{0,99}$/i.test(name))) {
            throw new Error('Invalid matching breach entry.');
          }
          matching = [...new Set<string>(websites)].slice(0, 50);
        }
        return matching ? { status: 'observed', value: matching } : { status: 'not_found' };
      } catch {
        return { status: 'unavailable' };
      }
    },
    async profile(handle: string, email: string): Promise<Evidence['profile']> {
      if (!githubHandlePattern.test(handle)) return { status: 'invalid' };
      try {
        const body = await read(new URL('https://api.github.com/users/' + handle), { Accept: 'application/vnd.github+json' }, 24_576, true);
        if (body === null) return { status: 'not_found' };
        const profile = object(JSON.parse(body));
        if (typeof profile.login !== 'string' || profile.login.toLowerCase() !== handle.toLowerCase() ||
          !['User', 'Organization'].includes(String(profile.type))) throw new Error('Invalid GitHub response.');
        const match = typeof profile.email === 'string' && profile.email.toLowerCase() === email.toLowerCase();
        return { status: 'observed', value: {
          handle: profile.login,
          confidence: match ? 'medium' : 'low',
          basis: match ? 'The public profile lists the target address. It is self-reported.' :
            'The supplied handle has a public profile. No public link to the target address was established.',
        } };
      } catch {
        return { status: 'unavailable' };
      }
    },
    async reputation(ip: string): Promise<Evidence['reputation']> {
      if (!isPublicIp(ip)) return { status: 'invalid' };
      if (!config.abuseIpDbKey) return { status: 'not_configured' };
      try {
        const url = new URL('https://api.abuseipdb.com/api/v2/check');
        url.search = new URLSearchParams({ ipAddress: ip, maxAgeInDays: '90' }).toString();
        const body = await read(url, { Key: config.abuseIpDbKey, Accept: 'application/json' }, 32_768);
        const data = object(object(JSON.parse(body!)).data);
        const { ipAddress, abuseConfidenceScore: score, totalReports: reports } = data;
        if (typeof ipAddress !== 'string' || !isPublicIp(ipAddress) || ipIdentity(ipAddress) !== ipIdentity(ip) ||
          typeof score !== 'number' || !Number.isInteger(score) || score < 0 || score > 100 ||
          typeof reports !== 'number' || !Number.isSafeInteger(reports) || reports < 0) throw new Error('Invalid reputation response.');
        return { status: 'observed', value: { ip, score, reports } };
      } catch {
        return { status: 'unavailable' };
      }
    },
    async passwordRange(prefix: string): Promise<Signal<string>> {
      if (!/^[A-F0-9]{5}$/.test(prefix)) return { status: 'invalid' };
      try {
        const body = await read(new URL('https://api.pwnedpasswords.com/range/' + prefix),
          { 'Add-Padding': 'true', Accept: 'text/plain' }, 65_536);
        const lines = body?.trim().split(/\r?\n/) ?? [];
        const suffixes = new Set<string>();
        for (const line of lines) {
          const match = /^([0-9A-F]{35}):([0-9]{1,15})$/.exec(line);
          if (!match || suffixes.has(match[1])) throw new Error('Invalid password range.');
          suffixes.add(match[1]);
        }
        if (!lines.length) throw new Error('Empty password range.');
        return { status: 'observed', value: lines.join('\n') };
      } catch {
        return { status: 'unavailable' };
      }
    },
  };
}
