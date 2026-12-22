import crypto, { type KeyObject } from 'node:crypto';
import type { AuthenticatedServiceRequest } from '../serviceAuth.ts';

export function signedRequest(params: {
  privateKey: KeyObject;
  keyId?: string;
  serviceId?: string;
  timestamp?: string;
  nonce?: string;
  method?: string;
  originalUrl?: string;
  rawBody?: Buffer;
}) {
  const serviceId = params.serviceId || 'white-hacker';
  const keyId = params.keyId || 'key-current';
  const timestamp = params.timestamp || Math.floor(Date.now() / 1000).toString();
  const nonce = params.nonce || crypto.randomBytes(32).toString('base64url');
  const method = params.method || 'GET';
  const originalUrl = params.originalUrl || '/api/integrations/white-hacker/v1/auth/verify';
  const rawBody = params.rawBody || Buffer.alloc(0);
  const bodyHash = crypto.createHash('sha256').update(rawBody).digest('hex');
  const payload = Buffer.from(JSON.stringify([
    'FX1-SERVICE-REQUEST-V1', serviceId, keyId, method, originalUrl, timestamp, nonce, bodyHash,
  ]));
  const signature = crypto.sign(null, payload, params.privateKey).toString('base64url');
  const headers: Record<string, string> = {
    'x-fx1-service-id': serviceId,
    'x-fx1-key-id': keyId,
    'x-fx1-timestamp': timestamp,
    'x-fx1-nonce': nonce,
    'x-fx1-signature': signature,
  };
  const request = {
    method,
    originalUrl,
    rawBody,
    headers,
    header(name: string) {
      return headers[name.toLowerCase()];
    },
  } as unknown as AuthenticatedServiceRequest;
  return { request, signature, headers };
}
