import type { EmailInvestigation, EmailInvestigationReport, EmailTarget } from '../../src/types/emailOsint.ts';

export function emailInvestigationReport(target: EmailTarget, investigation: EmailInvestigation): EmailInvestigationReport {
  return {
    version: 1,
    target,
    investigation,
    limitations: [
      'DNS policy checks are point-in-time observations. They do not confirm mailbox existence, message authentication, or delivery. DMARC checks the exact domain only.',
      'Have I Been Pwned results cover the provider’s searchable corpus. No result does not rule out a breach.',
      'A public GitHub profile or email field does not verify who controls the mailbox.',
      'Header claims may be forged. Observed public IPs are possible relays, not evidence of a sender’s private device IP.',
      'AbuseIPDB scores reflect provider reports from the last 90 days. They do not prove identity or abuse.',
    ],
  };
}
