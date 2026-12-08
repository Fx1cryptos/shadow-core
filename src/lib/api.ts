const expiryListeners = new Set<() => void>();

export function onSessionExpired(listener: () => void): () => void {
  expiryListeners.add(listener);
  return () => { expiryListeners.delete(listener); };
}

export function signOut(onSignedOut: () => void, sendRequest: typeof fetch = fetch): void {
  const token = getAuthToken();
  setAuthToken(null);
  onSignedOut();

  if (!token) return;

  void sendRequest('/api/auth/logout', {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
  }).catch(() => {
    // Local sign-out is final even if revocation cannot reach the server.
  });
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  if (!path.startsWith('/api/') || path.includes('\\')) throw new ApiError(0, 'Invalid API path.');
  const headers = new Headers(options.headers);
  headers.set('X-FX1-Client', 'studio');
  headers.set('Accept', 'application/json');
  if (!headers.has('Content-Type') && options.body) headers.set('Content-Type', 'application/json');

  const res = await fetch(path, {
    ...options, headers, mode: 'same-origin', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
  });
  if (res.status === 204) return undefined as T;

  const contentType = res.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase();
  if (contentType !== 'application/json') {
    // Proxy/hosting error pages are not auth responses, even when their status is 401.
    if (!res.ok && res.status !== 401) throw new ApiError(res.status, `Request failed (HTTP ${res.status}).`);
    throw new ApiError(502, 'The API did not return JSON. Check application routing.');
  }
  let data: unknown;
  try { data = await res.json(); }
  catch { throw new ApiError(502, 'The API returned invalid JSON.'); }

  if (!res.ok) {
    const error = typeof data === 'object' && data !== null && 'error' in data && typeof data.error === 'string'
      ? data.error : undefined;
    if (res.status === 401 && error === 'Session invalid or expired' && !path.startsWith('/api/auth/')) {
      for (const listener of expiryListeners) listener();
    }
    throw new ApiError(res.status, error ?? `Request failed (HTTP ${res.status}).`);
  }
  return data as T;
}
