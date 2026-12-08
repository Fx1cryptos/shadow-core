import type { AuthSession } from '../types/fx1.ts';
import { ApiError, apiFetch } from './api.ts';

type BrowserSession = Pick<AuthSession, 'user'>;

function sessionIdentity(data: BrowserSession): BrowserSession {
  if (!data?.user?.id || typeof data.user.id !== 'string' || typeof data.user.username !== 'string' ||
      !['admin', 'analyst', 'viewer'].includes(data.user.role)) {
    throw new ApiError(502, 'The authentication service returned an invalid operator.');
  }
  return { user: data.user };
}

export async function currentBrowserSession(): Promise<BrowserSession | null> {
  try { return sessionIdentity(await apiFetch<BrowserSession>('/api/auth/me')); }
  catch (error) {
    if (error instanceof ApiError && error.status === 401 && error.message === 'Session invalid or expired') return null;
    throw error;
  }
}

export async function loginBrowserSession(username: string, password: string, setup = false): Promise<BrowserSession> {
  const claimed = sessionIdentity(await apiFetch<BrowserSession>(setup ? '/api/auth/setup' : '/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  }));
  const active = await currentBrowserSession();
  if (!active || active.user.id !== claimed.user.id || active.user.role !== claimed.user.role) {
    throw new ApiError(502, 'The browser could not confirm the sign-in session.');
  }
  return active;
}

export async function logoutBrowserSession(): Promise<void> {
  try {
    const result = await apiFetch<unknown>('/api/auth/logout', { method: 'POST' });
    if (result !== undefined) throw new ApiError(502, 'The authentication service did not confirm logout.');
  } catch (error) {
    if (!(error instanceof ApiError && error.status === 401 && error.message === 'Session invalid or expired')) throw error;
  }
  if (await currentBrowserSession()) throw new ApiError(502, 'The authentication service did not end the session.');
}
