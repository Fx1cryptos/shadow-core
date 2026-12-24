// Future external control-plane contract only. No local value can release a hold.
export const domains = [
  'sessions', 'devices', 'serviceKeys', 'revocations', 'permissions', 'nonces', 'queueGrants',
] as const;

export interface RecoveryAuthority {
  confirmFence(): Promise<boolean>;
  // Authority verifies freshness, signature, deployment and restore identity externally.
  reconcile(): Promise<{
    epoch: string;
    current: boolean;
    matches: Record<typeof domains[number], boolean>;
  }>;
  record(decision: 'blocked' | 'matched-pending-approval'): Promise<void>;
}

// No ingress-opening capability. Even a complete comparison needs independent release.
export async function assessRecovery(authority?: RecoveryAuthority) {
  if (!authority) return 'blocked';
  let decision: 'blocked' | 'matched-pending-approval' = 'blocked';
  try {
    if (await authority.confirmFence() === true) {
      const result = await authority.reconcile();
      if (typeof result.epoch === 'string' && result.epoch.trim() && result.current === true &&
          domains.every(domain => result.matches[domain] === true)) {
        decision = 'matched-pending-approval';
      }
    }
  } catch {
    decision = 'blocked';
  }
  try {
    await authority.record(decision);
    return decision;
  } catch {
    return 'blocked';
  }
}
