import { apiFetch } from './api';

export async function checkPwnedPassword(password: string, signal: AbortSignal, request = apiFetch): Promise<boolean> {
  const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password));
  signal.throwIfAborted();
  const hash = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
  const { range } = await request<{ range: string }>('/api/emailosint/password-range', {
    method: 'POST', signal, body: JSON.stringify({ prefix: hash.slice(0, 5), authorized: true }),
  });
  signal.throwIfAborted();
  return range.split('\n').some(line => {
    const [suffix, count] = line.split(':');
    return suffix === hash.slice(5) && Number(count) > 0;
  });
}
