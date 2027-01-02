import { Resolver } from 'node:dns/promises';
import type { EmailInvestigation, Signal } from '../../src/types/emailOsint.ts';
import { dnsName } from './validation.ts';

type DnsEvidence = Pick<EmailInvestigation['evidence'], 'domain' | 'mx' | 'spf' | 'dmarc' | 'dkim'>;
type Lookup = Pick<Resolver, 'resolveMx' | 'resolveTxt'>;

async function lookup<T, R>(query: () => Promise<T>, interpret: (value: T) => Signal<R>): Promise<Signal<R>> {
  try {
    return interpret(await query());
  } catch (e) {
    const code = (e as NodeJS.ErrnoException)?.code;
    return { status: code === 'ENOTFOUND' || code === 'ENODATA' ? 'not_found' : 'unavailable' };
  }
}

function record<R>(records: string[][], marker: RegExp, parse: (line: string) => R | undefined): Signal<R> {
  const candidates = records.map(parts => parts.join('')).filter(line => marker.test(line.trim()));
  if (!candidates.length) return { status: 'not_found' };
  const value = candidates.length === 1 && candidates[0].length <= 4096 ? parse(candidates[0].trim()) : undefined;
  return value === undefined ? { status: 'invalid' } : { status: 'observed', value };
}

function tags(line: string): Map<string, string> | undefined {
  const values = new Map<string, string>();
  const parts = line.replace(/;\s*$/, '').split(';');
  for (const part of parts) {
    const match = /^\s*([a-z][a-z0-9_]*)\s*=\s*(.*?)\s*$/i.exec(part);
    if (!match || values.has(match[1].toLowerCase())) return;
    values.set(match[1].toLowerCase(), match[2]);
  }
  return values;
}

export async function inspectDns(domain: string, selectors: string[],
  resolver: Lookup = new Resolver({ timeout: 1250, tries: 1 })): Promise<DnsEvidence> {
  const q = <T, R>(query: () => Promise<T>, parse: (value: T) => Signal<R>) =>
    lookup(query, parse);
  const [mx, spf, dmarc, dkim] = await Promise.all([
    q(() => resolver.resolveMx(domain + '.'), rows => {
      if (!rows.length) return { status: 'not_found' };
      const entries = rows.map(row => ({
        exchange: row.exchange === '' || row.exchange === '.' ? '.' : dnsName(row.exchange),
        priority: row.priority,
      }));
      if (entries.some(row => !row.exchange || !Number.isInteger(row.priority) || row.priority < 0 || row.priority > 65535 ||
        (row.exchange === '.' && (row.priority !== 0 || rows.length !== 1)))) return { status: 'invalid' };
      return { status: 'observed', value: entries.sort((a, b) => a.priority - b.priority).slice(0, 20).map(row => ({ exchange: row.exchange!, priority: row.priority })) };
    }),
    q(() => resolver.resolveTxt(domain + '.'), rows => record(rows, /^v=spf1(?:\s|$)/i, line => {
      const mechanisms = line.split(/ +/).slice(1);
      const all = mechanisms.filter(part => /^[+?~-]?all$/i.test(part));
      const redirects = mechanisms.filter(part => /^redirect=.+/i.test(part));
      if (all.length > 1 || redirects.length > 1 || /[\x00-\x1f\x7f]/.test(line)) return;
      const marker = all[0]?.[0];
      const allPolicy = !marker ? 'unspecified' : marker === '-' ? 'fail' : marker === '~' ? 'softfail' :
        marker === '?' ? 'neutral' : 'pass';
      return { allPolicy, usesRedirect: redirects.length === 1 } as const;
    })),
    q(() => resolver.resolveTxt('_dmarc.' + domain + '.'), rows => record(rows, /^v\s*=\s*DMARC1(?:\s*;|$)/i, line => {
      const values = tags(line);
      const policy = values?.get('p');
      const subdomainPolicy = values?.get('sp');
      const testing = values?.get('t') ?? 'n';
      const pct = values?.get('pct');
      const legacyPercent = pct && /^\d{1,3}$/.test(pct) && Number(pct) <= 100 ? Number(pct) : undefined;
      const policies = ['none', 'quarantine', 'reject'];
      if (!policy || !policies.includes(policy) || (subdomainPolicy !== undefined && !policies.includes(subdomainPolicy)) ||
        !['y', 'n'].includes(testing)) return;
      return { policy, subdomainPolicy, testing: testing === 'y', ...(legacyPercent === undefined ? {} : { legacyPercent }) };
    })),
    Promise.all(selectors.map(async selector => ({
      selector,
      record: await q(() => resolver.resolveTxt(selector + '._domainkey.' + domain + '.'),
        rows => record(rows, /^(?:v\s*=\s*DKIM1(?:\s*;|$)|(?:[^;]*;)*\s*p\s*=)/i, line => {
          const values = tags(line);
          const key = values?.get('p')?.replace(/[ \t]/g, '');
          if (key === undefined || (values?.has('v') && values.get('v') !== 'DKIM1') ||
            (key && !/^[a-z\d+/]+={0,2}$/i.test(key))) return;
          return { keyState: key ? 'published' : 'revoked' } as const;
        })),
    }))),
  ]);
  return { domain, mx, spf, dmarc, dkim };
}
