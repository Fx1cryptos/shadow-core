export type CheckStatus = 'observed' | 'not_found' | 'invalid' | 'unavailable' | 'not_requested' | 'not_configured';

export interface Signal<T> {
  status: CheckStatus;
  value?: T;
}

export interface EmailTarget {
  id: string;
  email: string;
  label: string;
  createdAt: string;
}

export interface EmailInvestigation {
  id: string;
  targetId: string;
  createdAt: string;
  evidence: {
    domain: string;
    mx: Signal<{ exchange: string; priority: number }[]>;
    spf: Signal<{ allPolicy: 'fail' | 'softfail' | 'neutral' | 'pass' | 'unspecified'; usesRedirect: boolean }>;
    dmarc: Signal<{ policy: string; subdomainPolicy?: string; testing: boolean; legacyPercent?: number }>;
    dkim: { selector: string; record: Signal<{ keyState: 'published' | 'revoked' }> }[];
    breaches: Signal<string[]>;
    profile: Signal<{ handle: string; confidence: 'low' | 'medium'; basis: string }>;
    reputation: Signal<{ ip: string; score: number; reports: number }>;
    headers?: {
      receivedCount: number;
      publicRelayCandidates: string[];
      authenticationClaims: { mechanism: string; result: string }[];
    };
  };
}

export interface EmailInvestigationReport {
  version: 1;
  target: EmailTarget;
  investigation: EmailInvestigation;
  limitations: string[];
}
