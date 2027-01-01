import type { EmailInvestigation } from '../../src/types/emailOsint.ts';
import { isPublicIp } from './validation.ts';

export function inspectHeaders(input: string): NonNullable<EmailInvestigation['evidence']['headers']> | undefined {
  if (!input || Buffer.byteLength(input) > 24_576 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(input)) return;
  const text = input.replace(/\r\n/g, '\n').trimEnd();
  if (text.includes('\r') || text.includes('\n\n')) return;
  const lines = text.replace(/\n[ \t]+/g, ' ').split('\n');
  if (lines.length > 200 || lines.some(line => !/^[!-9;-~]+:/.test(line))) return;
  const relays = new Set<string>();
  const authenticationClaims: NonNullable<EmailInvestigation['evidence']['headers']>['authenticationClaims'] = [];
  let receivedCount = 0;
  for (const line of lines) {
    const colon = line.indexOf(':');
    const kind = line.slice(0, colon).toLowerCase();
    const content = line.slice(colon + 1);
    if (kind === 'received') {
      receivedCount++;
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
  return { receivedCount, publicRelayCandidates: [...relays], authenticationClaims };
}
