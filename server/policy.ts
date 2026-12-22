import dns from 'node:dns/promises';
import net from 'node:net';
import type { AssessmentModuleId, TargetScope } from '../src/types/fx1.ts';
import { appendAuditLog, loadState } from './store.ts';

const scopeRateWindows = new Map<string, number[]>();

const restricted = new net.BlockList();
for (const [network, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.31.196.0', 24], ['192.52.193.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['192.175.48.0', 24], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0', 3],
] as const) restricted.addSubnet(network, bits, 'ipv4');

const globalV6 = new net.BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');
for (const [network, bits] of [
  ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20], ['2620:4f:8000::', 48],
] as const) restricted.addSubnet(network, bits, 'ipv6');

export function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) return restricted.check(ip, 'ipv4');
  return !net.isIPv6(ip) || ip.includes('%') || !globalV6.check(ip, 'ipv6') || restricted.check(ip, 'ipv6');
}

export function normalizeTargetHost(rawInput: string): { host: string; url?: URL } {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Target host or URL cannot be empty.');
  }
  if (/[\s;|$`&<>]/.test(trimmed)) {
    throw new Error('Target contains invalid characters.');
  }
  let candidate = trimmed;
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Target is not a valid hostname or HTTP(S) URL.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http: and https: protocols are permitted.');
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal'
  ) {
    throw new Error('Loopback, local, and internal metadata hostnames are blocked by policy.');
  }
  const literal = host.replace(/^\[|\]$/g, '');
  if (parsed.username || parsed.password) throw new Error('URL credentials are prohibited.');
  if (net.isIP(literal) && isPrivateOrReservedIp(literal)) {
    throw new Error('Private, loopback, and link-local IP ranges are blocked by policy.');
  }
  return { host, url: /^https?:\/\//i.test(trimmed) ? parsed : undefined };
}

export async function verifySafePublicResolution(hostname: string): Promise<string[]> {
  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new Error(`Blocked non-public IP address: ${hostname}`);
    }
    return [hostname];
  }
  const records = await dns.lookup(hostname, { all: true });
  if (!records || records.length === 0) {
    throw new Error(`DNS lookup returned no addresses for ${hostname}`);
  }
  const ips: string[] = [];
  for (const r of records) {
    if (net.isIP(r.address) !== r.family || isPrivateOrReservedIp(r.address)) {
      throw new Error(`Blocked DNS resolution to restricted IP (${r.address}) for ${hostname}`);
    }
    ips.push(r.address);
  }
  return ips;
}

export function authorizeAssessmentRequest(params: {
  scopeId: string;
  target: string;
  moduleId: AssessmentModuleId;
  actor: string;
  role: string;
  consumeRateLimit?: boolean;
}): { allowed: boolean; scope?: TargetScope; normalizedHost?: string; reason?: string } {
  const state = loadState();
  const scope = state.scopes.find((s) => s.id === params.scopeId);
  if (!scope) {
    appendAuditLog({
      actor: params.actor,
      role: params.role,
      action: `policy:assessment:${params.moduleId}`,
      target: params.target,
      outcome: 'denied',
      detail: 'No matching authorized target scope found.',
    });
    return { allowed: false, reason: 'Authorized Target Scope not found.' };
  }

  if (!scope.approved) {
    appendAuditLog({
      actor: params.actor,
      role: params.role,
      action: `policy:assessment:${params.moduleId}`,
      target: params.target,
      outcome: 'denied',
      detail: `Scope "${scope.name}" is not approved.`,
    });
    return { allowed: false, reason: 'Target Scope is marked unapproved.' };
  }

  if (!(Date.parse(scope.validUntil) > Date.now())) {
    appendAuditLog({
      actor: params.actor,
      role: params.role,
      action: `policy:assessment:${params.moduleId}`,
      target: params.target,
      outcome: 'denied',
      detail: `Scope "${scope.name}" authorization expired on ${scope.validUntil}.`,
    });
    return { allowed: false, reason: 'Target Scope authorization window has expired.' };
  }

  if (!scope.allowedModules.includes(params.moduleId)) {
    appendAuditLog({
      actor: params.actor,
      role: params.role,
      action: `policy:assessment:${params.moduleId}`,
      target: params.target,
      outcome: 'denied',
      detail: `Module ${params.moduleId} is not permitted under scope "${scope.name}".`,
    });
    return { allowed: false, reason: `Module "${params.moduleId}" is outside scope allowlist.` };
  }

  // For passive Nmap import, validate target string lightly if scope is valid
  let normalizedHost = scope.target.toLowerCase();
  if (params.moduleId !== 'nmap_import') {
    try {
      const norm = normalizeTargetHost(params.target);
      normalizedHost = norm.host;
      const scopeNorm = normalizeTargetHost(scope.target).host;
      if (normalizedHost !== scopeNorm && !normalizedHost.endsWith(`.${scopeNorm}`)) {
        appendAuditLog({
          actor: params.actor,
          role: params.role,
          action: `policy:assessment:${params.moduleId}`,
          target: params.target,
          outcome: 'denied',
          detail: `Target host ${normalizedHost} does not match authorized scope target ${scopeNorm}.`,
        });
        return {
          allowed: false,
          reason: `Target "${normalizedHost}" does not match authorized scope "${scopeNorm}".`,
        };
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid target';
      appendAuditLog({
        actor: params.actor,
        role: params.role,
        action: `policy:assessment:${params.moduleId}`,
        target: params.target,
        outcome: 'denied',
        detail: msg,
      });
      return { allowed: false, reason: msg };
    }
  }

  if (params.consumeRateLimit === false) return { allowed: true, scope, normalizedHost };

  // Sliding window rate limit enforcement
  const now = Date.now();
  const windowMs = 60_000;
  const maxPerMin = Math.max(1, scope.rateLimitPerMinute || 10);
  const recent = (scopeRateWindows.get(scope.id) || []).filter((ts) => now - ts < windowMs);
  if (recent.length >= maxPerMin) {
    appendAuditLog({
      actor: params.actor,
      role: params.role,
      action: `policy:assessment:${params.moduleId}`,
      target: normalizedHost,
      outcome: 'denied',
      detail: `Rate limit exceeded (${maxPerMin}/min) for scope "${scope.name}".`,
    });
    return { allowed: false, reason: `Rate limit exceeded (${maxPerMin} runs/minute) for this scope.` };
  }
  recent.push(now);
  scopeRateWindows.set(scope.id, recent);

  appendAuditLog({
    actor: params.actor,
    role: params.role,
    action: `policy:assessment:${params.moduleId}`,
    target: normalizedHost,
    outcome: 'allowed',
    detail: `Authorized under scope "${scope.name}" (Ref: ${scope.authorizationRef}).`,
  });

  return { allowed: true, scope, normalizedHost };
}
