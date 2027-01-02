import { isIP, type LookupFunction } from 'node:net';
import { lookup, type LookupAddress } from 'node:dns';
import { get } from 'node:https';
import { isPublicIp } from './validation.ts';

const hosts = new Set(['api.github.com', 'api.abuseipdb.com', 'haveibeenpwned.com', 'api.pwnedpasswords.com']);

export function checkedAddress(rows: { address: string; family: number }[]) {
  if (!Array.isArray(rows) || !rows.length) return;
  for (const row of rows) {
    if (typeof row?.address !== 'string' || isIP(row.address) !== row.family || !isPublicIp(row.address)) return;
  }
  return rows[0];
}

type Resolver = (host: string, options: { all: true },
  done: (error: NodeJS.ErrnoException | null, rows: LookupAddress[]) => void) => void;

export function providerLookup(resolve: Resolver = lookup): LookupFunction {
  return (host, options, done) => {
    const fail = () => done(new Error('Provider address unavailable.'), options.all ? [] : '');
    if (!hosts.has(host)) return fail();
    // The resolver always returns all answers. The socket chooses the outer callback shape.
    resolve(host, { all: true }, (error, rows) => {
      if (error || !checkedAddress(rows)) return fail();
      const family = options.family === 'IPv4' ? 4 : options.family === 'IPv6' ? 6 : options.family;
      const allowed = family ? rows.filter(row => row.family === family) : rows;
      if (!allowed.length) return fail();
      if (options.all) return done(null, allowed);
      done(null, allowed[0].address, allowed[0].family);
    });
  };
}

// Validate every DNS answer at connection time. Preserve the provider hostname for TLS.
export const providerGet: typeof fetch = async (input, init) => {
  if (!(input instanceof URL) || input.protocol !== 'https:' || !hosts.has(input.host) ||
      input.username || input.password || !init?.signal) throw new Error('Invalid provider destination.');
  return new Promise<Response>((resolve, reject) => {
    const req = get(input, {
      agent: false, servername: input.hostname, rejectUnauthorized: true,
      signal: init.signal!, headers: Object.fromEntries(new Headers(init.headers)),
      lookup: providerLookup(),
    }, response => {
      const status = response.statusCode;
      if (status !== 200) {
        response.destroy();
        if (status && status >= 400 && status <= 599) resolve(new Response(null, { status }));
        else reject(new Error('Provider unavailable.'));
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      response.on('error', reject);
      response.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > 1048576) response.destroy(new Error('Response too large.'));
        else chunks.push(chunk);
      });
      response.on('end', () => {
        if (!response.complete) reject(new Error('Incomplete response.'));
        else resolve(new Response(Buffer.concat(chunks)));
      });
    });
    req.on('error', reject);
  });
};
