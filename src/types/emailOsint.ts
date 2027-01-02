export type CheckStatus = 'observed' | 'not_found' | 'invalid' | 'unavailable' | 'not_requested' | 'not_configured'
  | 'unauthorized' | 'no_breaches' | 'breaches_found' | 'rate_limited' | 'failed';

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
  archived?: boolean;
  targetId: string;
  createdAt: string;
  evidence: {
    domain: string;
    mx: Signal<{ exchange: string; priority: number }[]>;
    spf: Signal<{ allPolicy: 'fail' | 'softfail' | 'neutral' | 'pass' | 'unspecified'; usesRedirect: boolean }>;
    dmarc: Signal<{ policy: string; subdomainPolicy?: string; testing: boolean; legacyPercent?: number }>;
    dkim: { selector: string; record: Signal<{ keyState: 'published' | 'revoked' }> }[];
    details?: { name: string; date: string; categories: string[] }[];
    breaches: Signal<string[]> & {
      mode?: 'range' | 'direct';
      details?: { name: string; date: string; categories: string[] }[];
    };
    profile: Signal<{ handle: string; confidence: 'low' | 'medium'; basis: string }>;
    reputation: Signal<{ ip: string; score: number; reports: number }>;
    headers?: {
      hops?: { from?: string; by?: string; utc?: string; offset?: string; relay?: string }[];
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
