import type { AuthSession, BrainMessage } from '../types/fx1';

export function createBrainSessionBoundary() {
  let active: AuthSession | null = null;

  return {
    change(session: AuthSession | null, clear: () => void): void {
      active = session;
      clear();
    },
    isCurrent(session: AuthSession | null): session is AuthSession {
      return session !== null && active === session;
    },
    ownMessages(session: AuthSession | null, messages: BrainMessage[]): BrainMessage[] | null {
      if (!session || active !== session) return null;
      return messages.filter((message) => message.ownerOperatorId === session.user.id);
    },
  };
}
