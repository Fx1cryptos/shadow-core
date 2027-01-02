import { BlockList, isIP } from 'node:net';
import { domainToASCII } from 'node:url';

const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const reserved = new Set(['localhost', 'local', 'internal', 'onion', 'test', 'invalid', 'example', 'alt', 'arpa']);

export function dnsName(input: string): string | undefined {
  if (!input || input.length > 253 || /[\s\p{C}:/\\@%?#\[\]]/u.test(input)) return;
  const domain = domainToASCII(input).toLowerCase().replace(/\.$/, '');
  const labels = domain.split('.');
  if (domain.length <= 253 && labels.length > 1 && !isIP(domain) && labels.every(label => labelPattern.test(label))) return domain;
}

export function mailbox(input: unknown): { address: string; domain: string } | undefined {
  if (typeof input !== 'string' || input.length > 254) return;
  const [local, host, ...extra] = input.trim().split('@');
  const domain = host && dnsName(host);
  if (extra.length || !domain || reserved.has(domain.split('.').at(-1)!) || local.length > 64 ||
    !/^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/i.test(local)) return;
  const address = local + '@' + domain;
  if (address.length <= 254) return { address, domain };
}

export const selectorPattern = /^[a-z0-9][a-z0-9_-]{0,62}$/;
export const githubHandlePattern = /^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,38}$/i;

const excludedIPv4 = new BlockList();
for (const [network, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3],
] as const) excludedIPv4.addSubnet(network, prefix);

const globalIPv6 = new BlockList();
globalIPv6.addSubnet('2000::', 3, 'ipv6');
const excludedIPv6 = new BlockList();
for (const [network, prefix] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]] as const) {
  excludedIPv6.addSubnet(network, prefix, 'ipv6');
}

export function isPublicIp(ip: string): boolean {
  if (ip.includes('%')) return false;
  const family = isIP(ip);
  return family === 4 ? !excludedIPv4.check(ip) :
    family === 6 && globalIPv6.check(ip, 'ipv6') && !excludedIPv6.check(ip, 'ipv6');
}

// ':' cannot occur in a supported mailbox. Typed local references share the existing unique key.
export function targetKey(kind: unknown, input: unknown): string | undefined {
  if (typeof input !== 'string' || input.length > 254 || /\p{C}/u.test(input)) return;
  const value = input.trim();
  switch (kind) {
    case 'email': return mailbox(value)?.address;
    case 'domain': {
      const domain = dnsName(value);
      if (domain && !reserved.has(domain.split('.').at(-1)!)) return 'domain:' + domain;
      return;
    }
    case 'ip': if (isPublicIp(value)) return 'ip:' + value.toLowerCase(); return;
    case 'phone': if (/^\+[1-9]\d{6,14}$/.test(value)) return 'phone:' + value; return;
    case 'organization': if (/^[\p{L}\d][\p{L}\d .&'-]{0,99}$/u.test(value)) return 'organization:' + value; return;
    case 'username': if (/^[\w.-]{1,39}$/.test(value)) return 'username:' + value; return;
    case 'wallet': if (/^0x[a-f\d]{40}$/i.test(value)) return 'wallet:' + value; return;
  }
}
