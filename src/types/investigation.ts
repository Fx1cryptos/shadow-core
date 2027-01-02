export interface Observation {
  caseRef: string;
  source: 'internal' | 'GreyNoise' | 'Shodan';
  reference: string;
  observedAt: string;
  confidence: number;
  verdict: 'unknown' | 'benign' | 'suspicious';
  country?: string;
  asn?: number;
  isp?: string;
}

export interface CaseEvent extends Observation {
  id: string;
  scopeId: string;
  address: string;
  createdAt: string;
}

export interface CaseReport {
  events: CaseEvent[];
}
