import type { BrainMessage, EvidenceItem } from '../src/types/fx1.ts';
import { filterAccessibleEvidence } from './cameraAuthorization.ts';
import type { FX1PersistedState } from './store.ts';

export function workstationBrainEvidence(
  state: Pick<FX1PersistedState, 'scopes' | 'evidence'>,
  operatorId: string,
  accountId: string | undefined,
): EvidenceItem[] {
  return filterAccessibleEvidence(operatorId, state.evidence).filter((evidence) => {
    if (!evidence.scopeId) return accountId === undefined;
    const scopes = state.scopes.filter((scope) => scope.id === evidence.scopeId);
    return scopes.length === 1 && scopes[0].accountId === accountId;
  });
}

export function visibleBrainHistory(
  messages: BrainMessage[],
  operatorId: string,
  accountId: string | undefined,
  allowedEvidence: ReadonlySet<string>,
): BrainMessage[] {
  return messages.filter((message) =>
    message.ownerOperatorId === operatorId &&
    message.ownerAccountId === accountId &&
    Array.isArray(message.contextEvidenceIds) &&
    message.contextEvidenceIds.every((id) => allowedEvidence.has(id))
  );
}
