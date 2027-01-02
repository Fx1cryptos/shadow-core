import type { EmailInvestigation } from '../../src/types/emailOsint.ts';
import { dnsName, isPublicIp } from './validation.ts';

// Date.parse can normalize impossible dates (e.g. 31 February) into another month.
function receivedUtc(text: string, zone: string) {
  if (zone === '-0000') return;
  const local = text.replace(/^[a-z]{3},\s+/i, '').trim().split(/\s+/);
  const [day, month, year, time] = local;
  const index = ['jan','feb','mar','apr','may','jun','jul','aug','sep','oct','nov','dec'].indexOf(month.toLowerCase());
  if (index < 0 || Number(year) < 1900) return;
  const [hour, minute, second = 0] = time.split(':').map(Number);
  if (hour > 23 || minute > 59 || second > 59) return;
  const wall = new Date(Date.UTC(Number(year), index, Number(day), hour, minute, second));
  if (wall.getUTCMonth() !== index) return;
  const offset = (Number(zone.slice(1,3)) * 60 + Number(zone.slice(3))) * (zone[0] === '-' ? -1 : 1);
  return new Date(wall.getTime() - offset * 60000).toISOString();
}

export function inspectHeaders(input: string): NonNullable<EmailInvestigation['evidence']['headers']> | undefined {
  if (!input || Buffer.byteLength(input) > 24_576 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(input)) return;
  const text = input.replace(/\r\n/g, '\n').trimEnd();
  if (text.includes('\r') || text.includes('\n\n')) return;
  const lines = text.replace(/\n[ \t]+/g, ' ').split('\n');
  if (lines.length > 200 || lines.some(line => !/^[!-9;-~]+:/.test(line))) return;
  const relays = new Set<string>();
  const authenticationClaims: NonNullable<EmailInvestigation['evidence']['headers']>['authenticationClaims'] = [];
  const hops: NonNullable<NonNullable<EmailInvestigation['evidence']['headers']>['hops']> = [];
  let receivedCount = 0;
  for (const line of lines) {
    const colon = line.indexOf(':');
    const kind = line.slice(0, colon).toLowerCase();
    const content = line.slice(colon + 1);
    if (kind === 'received') {
      receivedCount++;
      if (receivedCount > 50) return;
      const source = content.match(/^\s*from\s+([a-z0-9.-]+)(?=\s|$)/i)?.[1];
      const destination = content.match(/\sby\s+([a-z0-9.-]+)(?=\s|$)/i)?.[1];
      const date = content.match(/;\s*((?:[a-z]{3},\s+)?\d{1,2}\s+[a-z]{3}\s+\d{4}\s+\d\d:\d\d(?::\d\d)?\s+([+-](?:0\d|1\d|2[0-3])[0-5]\d))(?:\s+\([a-z]+\))?\s*$/i);
      const candidate = content.split(/\sby\s/i,1)[0].match(/\[(?:IPv6:)?([a-f\d.:]+)\]/i)?.[1];
      hops.push({
        from: source ? dnsName(source) : undefined,
        by: destination ? dnsName(destination) : undefined,
        utc: date ? receivedUtc(date[1], date[2]) : undefined,
        offset: date?.[2],
        relay: candidate && isPublicIp(candidate) ? candidate : undefined,
      });
      for (const match of content.matchAll(/\[(?:IPv6:)?([a-f\d.:]+)\]/gi)) {
        if (relays.size < 12 && isPublicIp(match[1])) relays.add(match[1].toLowerCase());
      }
    } else if (kind === 'authentication-results') {
      for (const match of content.matchAll(/;\s*(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy)(?=[\s;(]|$)/gi)) {
        if (authenticationClaims.length < 20) authenticationClaims.push({
          mechanism: match[1].toLowerCase(), result: match[2].toLowerCase(),
        });
      }
    }
  }
  return { hops, receivedCount, publicRelayCandidates: [...relays], authenticationClaims };
}
