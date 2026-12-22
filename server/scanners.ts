import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import type {
  AssessmentFinding,
  AssessmentModuleId,
  AssessmentRecord,
} from '../src/types/fx1.ts';
import { normalizeTargetHost, verifySafePublicResolution } from './policy.ts';

function makeProvenanceHash(data: unknown): string {
  return crypto.createHash('sha256').update(JSON.stringify(data)).digest('hex');
}

export async function runDnsIntel(host: string, resolver: Pick<typeof dns, 'resolve4' | 'resolve6' | 'resolveMx' | 'resolveTxt' | 'resolveNs' | 'resolveCname' | 'resolveSoa'> = dns, assertAuthority?: () => void): Promise<{
  summary: string;
  rawOutput: Record<string, unknown>;
  findings: AssessmentFinding[];
}> {
  const safeSet = async <T>(fn: () => Promise<T>, fallback: T): Promise<T> => {
    assertAuthority?.();
    try {
      return await fn();
    } catch {
      return fallback;
    }
  };

  const [a, aaaa, mx, txt, ns, cname, soa] = await Promise.all([
    safeSet(() => resolver.resolve4(host), [] as string[]),
    safeSet(() => resolver.resolve6(host), [] as string[]),
    safeSet(() => resolver.resolveMx(host), [] as Array<{ exchange: string; priority: number }>),
    safeSet(() => resolver.resolveTxt(host), [] as string[][]),
    safeSet(() => resolver.resolveNs(host), [] as string[]),
    safeSet(() => resolver.resolveCname(host), [] as string[]),
    safeSet(() => resolver.resolveSoa(host), null),
  ]);

  const findings: AssessmentFinding[] = [];
  if (a.length === 0 && aaaa.length === 0 && cname.length === 0) {
    findings.push({
      id: crypto.randomUUID(),
      title: 'No A, AAAA, or CNAME DNS records resolved',
      severity: 'info',
      category: 'DNS Intelligence',
      description: `Host "${host}" returned no standard address records during passive DNS lookup.`,
      remediation: 'Verify the authorized hostname is active and correctly delegated.',
      validationStatus: 'verified',
    });
  } else {
    findings.push({
      id: crypto.randomUUID(),
      title: `Resolved ${a.length} IPv4 and ${aaaa.length} IPv6 address records`,
      severity: 'info',
      category: 'DNS Intelligence',
      description: `A: [${a.join(', ') || 'none'}] · AAAA: [${aaaa.join(', ') || 'none'}] · NS: [${ns.join(', ') || 'none'}]`,
      remediation: 'Confirm all resolved public IP addresses match expected infrastructure inventory.',
      validationStatus: 'verified',
    });
  }

  if (ns.length === 1) {
    findings.push({
      id: crypto.randomUUID(),
      title: 'Single authoritative nameserver detected',
      severity: 'low',
      category: 'DNS Resilience',
      description: `Only one NS record (${ns[0]}) was observed, reducing DNS redundancy.`,
      remediation: 'Configure at least two geographically diverse authoritative nameservers.',
      validationStatus: 'verified',
    });
  }

  return {
    summary: `DNS intelligence collected for ${host}: ${a.length} A, ${aaaa.length} AAAA, ${mx.length} MX, ${ns.length} NS, ${txt.length} TXT records.`,
    rawOutput: { host, a, aaaa, mx, txt: txt.map((t) => t.join('')), ns, cname, soa },
    findings,
  };
}

export async function runIpIntel(target: string, resolver: Pick<typeof dns, 'reverse'> = dns, signal?: AbortSignal, assertAuthority?: () => void): Promise<{
  summary: string;
  rawOutput: Record<string, unknown>;
  findings: AssessmentFinding[];
}> {
  const { host } = normalizeTargetHost(target);
  assertAuthority?.();
  const resolvedIps = await verifySafePublicResolution(host);
  signal?.throwIfAborted();
  const reverseLookups: Record<string, string[]> = {};
  for (const ip of resolvedIps.slice(0, 5)) {
    signal?.throwIfAborted();
    assertAuthority?.();
    try {
      reverseLookups[ip] = await resolver.reverse(ip);
    } catch {
      reverseLookups[ip] = [];
    }
  }

  const findings: AssessmentFinding[] = resolvedIps.map((ip) => ({
    id: crypto.randomUUID(),
    title: `Public IP endpoint ${ip} (${net.isIP(ip) === 6 ? 'IPv6' : 'IPv4'})`,
    severity: 'info',
    category: 'IP Intelligence',
    description: `PTR hostnames: ${reverseLookups[ip]?.join(', ') || 'No PTR record returned'}`,
    remediation: 'Ensure reverse DNS (PTR) and egress/ingress firewall rules align with authorized inventory.',
    validationStatus: 'verified',
  }));

  return {
    summary: `IP intelligence resolved ${resolvedIps.length} public address(es) for ${host}.`,
    rawOutput: { host, resolvedIps, reverseLookups },
    findings,
  };
}

export async function runEmailSecurity(host: string, resolver: Pick<typeof dns, 'resolveTxt'> = dns, signal?: AbortSignal, assertAuthority?: () => void): Promise<{
  summary: string;
  rawOutput: Record<string, unknown>;
  findings: AssessmentFinding[];
}> {
  const safeTxt = async (name: string): Promise<string[]> => {
    signal?.throwIfAborted();
    assertAuthority?.();
    try {
      const rows = await resolver.resolveTxt(name);
      return rows.map((parts) => parts.join(''));
    } catch {
      return [];
    }
  };

  const rootTxt = await safeTxt(host);
  const spfRecords = rootTxt.filter((r) => r.toLowerCase().startsWith('v=spf1'));
  const dmarcRecords = (await safeTxt(`_dmarc.${host}`)).filter((r) =>
    r.toLowerCase().startsWith('v=dmarc1')
  );

  const dkimSelectors = ['default', 'google', 'selector1', 'selector2', 'k1', 'mail', 'dkim'];
  const dkimFound: Record<string, string[]> = {};
  await Promise.all(
    dkimSelectors.map(async (sel) => {
      const recs = await safeTxt(`${sel}._domainkey.${host}`);
      if (recs.length > 0) {
        dkimFound[sel] = recs;
      }
    })
  );

  const findings: AssessmentFinding[] = [];

  if (spfRecords.length === 0) {
    findings.push({
      id: crypto.randomUUID(),
      title: 'Missing SPF (Sender Policy Framework) record',
      severity: 'medium',
      category: 'Email Security',
      description: `No v=spf1 TXT record found on ${host}. Unauthorized senders may spoof mail from this domain.`,
      remediation: 'Publish an explicit SPF TXT record ending with -all (hard fail) or ~all.',
      validationStatus: 'verified',
    });
  } else if (spfRecords.length > 1) {
    findings.push({
      id: crypto.randomUUID(),
      title: 'Multiple SPF records detected (RFC 7208 violation)',
      severity: 'medium',
      category: 'Email Security',
      description: `${spfRecords.length} SPF records exist on ${host}, which causes PermError in receiving MTAs.`,
      remediation: 'Consolidate all authorized sending mechanisms into a single v=spf1 TXT record.',
      validationStatus: 'verified',
    });
  } else {
    const spf = spfRecords[0];
    if (spf.includes('+all')) {
      findings.push({
        id: crypto.randomUUID(),
        title: 'Permissive SPF "+all" policy detected',
        severity: 'high',
        category: 'Email Security',
        description: `SPF record "${spf}" uses +all, permitting any IP on the internet to send email for ${host}.`,
        remediation: 'Replace +all with -all (or ~all during transition).',
        validationStatus: 'verified',
      });
    } else if (!spf.includes('-all')) {
      findings.push({
        id: crypto.randomUUID(),
        title: 'SPF policy does not enforce hard-fail (-all)',
        severity: 'low',
        category: 'Email Security',
        description: `Observed SPF policy: ${spf}`,
        remediation: 'Move from ~all or ?all to -all once legitimate mail sources are verified.',
        validationStatus: 'verified',
      });
    }
  }

  if (dmarcRecords.length === 0) {
    findings.push({
      id: crypto.randomUUID(),
      title: 'Missing DMARC policy (_dmarc)',
      severity: 'medium',
      category: 'Email Security',
      description: `No DMARC TXT record found at _dmarc.${host}.`,
      remediation: 'Publish a DMARC record starting with p=none; rua=... and progress to p=quarantine or p=reject.',
      validationStatus: 'verified',
    });
  } else {
    const dmarc = dmarcRecords[0];
    if (/p\s*=\s*none/i.test(dmarc)) {
      findings.push({
        id: crypto.randomUUID(),
        title: 'DMARC is in monitor-only mode (p=none)',
        severity: 'low',
        category: 'Email Security',
        description: `Observed DMARC record: ${dmarc}`,
        remediation: 'Review aggregate RUA reports and transition DMARC policy to p=quarantine or p=reject.',
        validationStatus: 'verified',
      });
    } else {
      findings.push({
        id: crypto.randomUUID(),
        title: 'Enforcing DMARC policy present',
        severity: 'info',
        category: 'Email Security',
        description: `Observed DMARC record: ${dmarc}`,
        remediation: 'Continue monitoring DMARC aggregate/forensic reports for alignment drift.',
        validationStatus: 'verified',
      });
    }
  }

  const foundSelectorNames = Object.keys(dkimFound);
  if (foundSelectorNames.length === 0) {
    findings.push({
      id: crypto.randomUUID(),
      title: 'No common DKIM selector records discovered',
      severity: 'info',
      category: 'Email Security',
      description: `Checked common selectors (${dkimSelectors.join(', ')}) under _domainkey.${host}; custom selectors may still exist.`,
      remediation: 'Confirm active DKIM signing selectors in your mail provider configuration.',
      validationStatus: 'unverified',
    });
  } else {
    findings.push({
      id: crypto.randomUUID(),
      title: `DKIM selector(s) active: ${foundSelectorNames.join(', ')}`,
      severity: 'info',
      category: 'Email Security',
      description: `Verified DKIM public key TXT records for selector(s): ${foundSelectorNames.join(', ')}.`,
      remediation: 'Rotate DKIM keys periodically (e.g. every 6-12 months) and ensure >= 2048-bit RSA or Ed25519 keys.',
      validationStatus: 'verified',
    });
  }

  return {
    summary: `Email security audit for ${host}: ${spfRecords.length} SPF, ${dmarcRecords.length} DMARC, ${foundSelectorNames.length} common DKIM selector(s).`,
    rawOutput: { host, spfRecords, dmarcRecords, dkimFound },
    findings,
  };
}

export async function runHttpHeaderAudit(targetInput: string, signal?: AbortSignal, assertAuthority?: () => void): Promise<{
  summary: string;
  rawOutput: Record<string, unknown>;
  findings: AssessmentFinding[];
}> {
  const { host, url } = normalizeTargetHost(targetInput);
  const deadline = AbortSignal.timeout(8000);
  const abort = signal ? AbortSignal.any([signal, deadline]) : deadline;
  abort.throwIfAborted();
  assertAuthority?.();
  const destination = url ?? new URL(`https://${host}/`);
  const probeUrl = destination.toString();
  const hostname = host.replace(/^\[|\]$/g, '');
  const response = await new Promise<{ status: number; headers: http.IncomingHttpHeaders }>((resolve, reject) => {
    const cancelled = () => reject(abort.reason);
    abort.addEventListener('abort', cancelled, { once: true });
    // OS lookup may settle after cancellation. Never dial from a late callback.
    void verifySafePublicResolution(hostname).then(([address]) => {
      abort.removeEventListener('abort', cancelled);
      abort.throwIfAborted();
      assertAuthority?.();
      abort.throwIfAborted();
      const secure = destination.protocol === 'https:';
      const transport = secure ? https : http;
      // No redirect traversal, connection pooling, proxy agent or second DNS lookup.
      const request = transport.request({
        hostname: address,
        family: net.isIP(address),
        port: destination.port || (secure ? 443 : 80),
        path: destination.pathname + destination.search,
        agent: false,
        signal: abort,
        ...(secure ? { servername: net.isIP(hostname) ? '' : hostname, rejectUnauthorized: true } : {}),
        headers: { Host: destination.host, 'User-Agent': 'FX1-WhiteHacker-HeaderAudit/1.0' },
      }, (incoming) => {
        incoming.destroy();
        resolve({ status: incoming.statusCode ?? 0, headers: incoming.headers });
      });
      request.once('error', reject);
      request.end();
    }).catch(reject).finally(() => abort.removeEventListener('abort', cancelled));
  });
  abort.throwIfAborted();
  assertAuthority?.();
  const headersObj: Record<string, string> = {};
  for (const [key, value] of Object.entries(response.headers)) {
    if (value !== undefined) headersObj[key] = String(value);
  }

  const findings: AssessmentFinding[] = [];
  const checkHeader = (
    header: string,
    title: string,
    severity: AssessmentFinding['severity'],
    remediation: string
  ) => {
    if (!headersObj[header]) {
      findings.push({
        id: crypto.randomUUID(),
        title,
        severity,
        category: 'HTTP Security Headers',
        description: `Response from ${probeUrl} (HTTP ${response.status}) omitted the "${header}" header.`,
        remediation,
        validationStatus: 'verified',
      });
    }
  };

  if (probeUrl.startsWith('https://')) {
    checkHeader(
      'strict-transport-security',
      'Missing Strict-Transport-Security (HSTS) header',
      'medium',
      'Add "Strict-Transport-Security: max-age=31536000; includeSubDomains" on HTTPS responses.'
    );
  }
  checkHeader(
    'content-security-policy',
    'Missing Content-Security-Policy (CSP) header',
    'medium',
    'Define a restrictive Content-Security-Policy to mitigate XSS and unauthorized script execution.'
  );
  checkHeader(
    'x-content-type-options',
    'Missing X-Content-Type-Options: nosniff header',
    'low',
    'Set "X-Content-Type-Options: nosniff" to prevent MIME-type sniffing.'
  );
  checkHeader(
    'x-frame-options',
    'Missing X-Frame-Options header',
    'low',
    'Set "X-Frame-Options: DENY" or "SAMEORIGIN" (or CSP frame-ancestors) to prevent clickjacking.'
  );
  checkHeader(
    'referrer-policy',
    'Missing Referrer-Policy header',
    'info',
    'Set "Referrer-Policy: strict-origin-when-cross-origin" or "no-referrer".'
  );

  if (headersObj['server'] || headersObj['x-powered-by']) {
    findings.push({
      id: crypto.randomUUID(),
      title: 'Server technology banner disclosed in HTTP headers',
      severity: 'info',
      category: 'Information Exposure',
      description: `Disclosed headers — Server: "${headersObj['server'] || 'none'}", X-Powered-By: "${headersObj['x-powered-by'] || 'none'}".`,
      remediation: 'Suppress or minimize detailed version strings in Server and X-Powered-By headers.',
      validationStatus: 'verified',
    });
  }

  return {
    summary: `HTTP header audit on ${probeUrl} returned status ${response.status} with ${findings.length} observation(s).`,
    rawOutput: {
      url: probeUrl,
      status: response.status,
      headers: headersObj,
    },
    findings,
  };
}

export function parseNmapImport(rawContent: string, targetLabel: string): {
  summary: string;
  rawOutput: Record<string, unknown>;
  findings: AssessmentFinding[];
} {
  const trimmed = rawContent.trim();
  if (!trimmed) {
    throw new Error('Nmap output content is empty.');
  }

  const parsedPorts: Array<{ port: string; protocol: string; state: string; service: string; detail: string }> = [];

  // 1. Try Nmap XML (-oX) parsing
  if (trimmed.includes('<nmaprun') || trimmed.includes('<port ')) {
    const portTagRegex = /<port\s+protocol="([^"]+)"\s+portid="(\d+)"[^>]*>([\s\S]*?)<\/port>/gi;
    let m: RegExpExecArray | null;
    while ((m = portTagRegex.exec(trimmed)) !== null) {
      const protocol = m[1];
      const port = m[2];
      const inner = m[3];
      const stateMatch = /<state\s+state="([^"]+)"/i.exec(inner);
      const serviceMatch = /<service\s+name="([^"]+)"(?:\s+product="([^"]*)")?(?:\s+version="([^"]*)")?/i.exec(inner);
      const state = stateMatch?.[1] || 'unknown';
      const service = serviceMatch?.[1] || 'unknown';
      const detail = [serviceMatch?.[2], serviceMatch?.[3]].filter(Boolean).join(' ').trim();
      parsedPorts.push({ port, protocol, state, service, detail });
    }
  } else {
    // 2. Try standard Nmap text output (e.g., "443/tcp  open  https   nginx 1.24")
    const lineRegex = /^(\d+)\/(tcp|udp)\s+(open|filtered|closed|open\|filtered)\s+(\S+)(?:\s+(.*))?$/gim;
    let m: RegExpExecArray | null;
    while ((m = lineRegex.exec(trimmed)) !== null) {
      parsedPorts.push({
        port: m[1],
        protocol: m[2],
        state: m[3],
        service: m[4],
        detail: (m[5] || '').trim(),
      });
    }
  }

  const openPorts = parsedPorts.filter((p) => p.state.includes('open'));
  const highRiskServices = new Set(['telnet', 'ftp', 'smb', 'microsoft-ds', 'rdp', 'ms-wbt-server', 'vnc', 'redis', 'mongodb']);

  const findings: AssessmentFinding[] = openPorts.map((p) => {
    const isSensitive = highRiskServices.has(p.service.toLowerCase()) || ['21', '23', '445', '3389', '6379', '27017'].includes(p.port);
    return {
      id: crypto.randomUUID(),
      title: `Imported open port ${p.port}/${p.protocol} (${p.service})`,
      severity: isSensitive ? 'high' : 'info',
      category: 'Imported Nmap Evidence',
      description: `Unverified imported scan evidence for ${targetLabel}: port ${p.port}/${p.protocol} reported as "${p.state}" running "${p.service}" ${p.detail ? `(${p.detail})` : ''}.`,
      remediation: isSensitive
        ? 'Validate whether this administrative or unencrypted service should be restricted to VPN/allowlisted IPs.'
        : 'Verify service ownership and patch level against authorized asset baseline.',
      validationStatus: 'unverified', // Explicitly unverified until operator validates
    };
  });

  if (findings.length === 0) {
    findings.push({
      id: crypto.randomUUID(),
      title: 'No open ports extracted from imported Nmap file',
      severity: 'info',
      category: 'Imported Nmap Evidence',
      description: `Parsed ${parsedPorts.length} total port entries for ${targetLabel}, none marked open.`,
      remediation: 'Confirm the imported file uses Nmap XML (-oX) or standard Nmap port-table text format.',
      validationStatus: 'unverified',
    });
  }

  return {
    summary: `Imported Nmap evidence for ${targetLabel}: parsed ${parsedPorts.length} port entries (${openPorts.length} open). Marked unverified pending analyst review.`,
    rawOutput: {
      targetLabel,
      totalParsed: parsedPorts.length,
      openCount: openPorts.length,
      ports: parsedPorts.slice(0, 200),
    },
    findings,
  };
}

export async function executeAssessmentAdapter(params: {
  scopeId: string;
  target: string;
  moduleId: AssessmentModuleId;
  executedBy: string;
  nmapContent?: string;
  signal?: AbortSignal;
  assertAuthority?: () => void;
}): Promise<AssessmentRecord> {
  const startedAt = new Date().toISOString();
  const startMs = Date.now();
  let result: { summary: string; rawOutput: Record<string, unknown>; findings: AssessmentFinding[] };

  const { signal, assertAuthority } = params;
  signal?.throwIfAborted();
  // Cancel this task's DNS queries without interrupting other requests.
  const resolver = signal ? new dns.Resolver() : undefined;
  resolver?.setServers(dns.getServers());
  const cancelDns = () => resolver?.cancel();
  signal?.addEventListener('abort', cancelDns, { once: true });
  try {
    if (params.moduleId === 'dns_intel') {
      const { host } = normalizeTargetHost(params.target);
      result = await runDnsIntel(host, resolver, assertAuthority);
    } else if (params.moduleId === 'ip_intel') {
      result = await runIpIntel(params.target, resolver, signal, assertAuthority);
    } else if (params.moduleId === 'email_sec') {
      const { host } = normalizeTargetHost(params.target);
      result = await runEmailSecurity(host, resolver, signal, assertAuthority);
    } else if (params.moduleId === 'http_headers') {
      result = await runHttpHeaderAudit(params.target, signal, assertAuthority);
    } else if (params.moduleId === 'nmap_import') {
      result = parseNmapImport(params.nmapContent || '', params.target);
    } else {
      throw new Error(`Unsupported assessment module: ${params.moduleId}`);
    }
    signal?.throwIfAborted();
  } finally {
    signal?.removeEventListener('abort', cancelDns);
  }

  const completedAt = new Date().toISOString();
  const record: AssessmentRecord = {
    id: crypto.randomUUID(),
    scopeId: params.scopeId,
    target: params.target,
    moduleId: params.moduleId,
    status: 'completed',
    executedBy: params.executedBy,
    source: params.moduleId === 'nmap_import' ? 'imported' : 'local_engine',
    startedAt,
    completedAt,
    durationMs: Date.now() - startMs,
    summary: result.summary,
    rawOutput: result.rawOutput,
    findings: result.findings,
    provenanceHash: makeProvenanceHash({
      scopeId: params.scopeId,
      target: params.target,
      moduleId: params.moduleId,
      startedAt,
      rawOutput: result.rawOutput,
    }),
  };
  return record;
}
