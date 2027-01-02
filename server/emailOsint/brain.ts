import type { EmailInvestigation } from '../../src/types/emailOsint.ts';
import { inspectDns } from './dns.ts';
import type { createProviders } from './providers.ts';

export async function coordinateEmailInvestigation(input: {
  email: string;
  domain: string;
  selectors: string[];
  breach: boolean;
  breachMode: 'direct' | 'range';
  online: boolean;
  handle?: string;
  ip?: string;
  headers?: EmailInvestigation['evidence']['headers'];
}, providers: ReturnType<typeof createProviders>, dns = inspectDns): Promise<EmailInvestigation['evidence']> {
  const skipped = { status: 'not_requested' } as const;
  const [domain, breaches, profile, reputation] = await Promise.all([
    input.online && input.domain ? dns(input.domain, input.selectors) : {
      domain: input.domain, mx: skipped, spf: skipped, dmarc: skipped, dkim: [],
    },
    input.online && input.breach ? providers.breaches(input.email, input.breachMode) : skipped,
    input.online && input.handle ? providers.profile(input.handle, input.email) : skipped,
    input.online && input.ip ? providers.reputation(input.ip) : skipped,
  ]);
  const { details: directDetails, ...result } = breaches as EmailInvestigation['evidence']['breaches'];
  const details = input.breachMode === 'range' && result.value?.length
    ? await providers.details(result.value) : directDetails;
  return { ...domain, details, breaches: input.breach ? { ...result, mode: input.breachMode } : result, profile, reputation, ...(input.headers ? { headers: input.headers } : {}) };
}
