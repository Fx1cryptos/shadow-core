import crypto from 'node:crypto';

export type EarsConsentPurpose = 'cloud_transcription' | 'brain_dispatch';

export class InvalidAudioPayloadError extends Error {}
export class AudioConsentError extends Error {}

interface EarsConsentRecord {
  userId: string;
  purpose: EarsConsentPurpose;
  contentSha256: string;
  mimeType?: string;
  expiresAt: number;
}

export class EarsConsentManager {
  private readonly consents = new Map<string, EarsConsentRecord>();

  constructor(private readonly ttlMs = 2 * 60 * 1000, private readonly now = () => Date.now()) {}

  issue(params: {
    userId: string;
    purpose: EarsConsentPurpose;
    contentSha256: string;
    mimeType?: string;
  }): string {
    this.removeExpired();
    if (!params.userId || !/^[a-f0-9]{64}$/i.test(params.contentSha256)) {
      throw new Error('Invalid Ears consent request.');
    }
    const token = crypto.randomBytes(32).toString('base64url');
    this.consents.set(token, {
      userId: params.userId,
      purpose: params.purpose,
      contentSha256: params.contentSha256.toLowerCase(),
      mimeType: params.mimeType?.toLowerCase(),
      expiresAt: this.now() + this.ttlMs,
    });
    return token;
  }

  consume(params: {
    token: string;
    userId: string;
    purpose: EarsConsentPurpose;
    contentSha256: string;
    mimeType?: string;
  }): boolean {
    this.removeExpired();
    const record = this.consents.get(params.token);
    if (!record) return false;
    this.consents.delete(params.token); // Burn even a mismatched attempt; tokens are strictly single-use.
    return record.expiresAt >= this.now() && record.userId === params.userId && record.purpose === params.purpose &&
      record.contentSha256 === params.contentSha256.toLowerCase() && record.mimeType === params.mimeType?.toLowerCase();
  }

  private removeExpired(): void {
    const now = this.now();
    for (const [token, record] of this.consents) if (record.expiresAt < now) this.consents.delete(token);
  }
}

export const earsConsentManager = new EarsConsentManager();

export function decodeAudioPayload(payload: string): Buffer | null {
  const encoded = payload.replace(/^data:[^,]*;base64,/i, '');
  if (!encoded || encoded.length > 10_000_000 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) return null;
  const decoded = Buffer.from(encoded, 'base64');
  if (!decoded.length || decoded.length > 7_000_000) return null;
  return decoded;
}

export function verifyAudioConsent(params: {
  manager: EarsConsentManager;
  token: string;
  userId: string;
  contentSha256: string;
  mimeType: string;
  base64Audio: string;
}): Buffer {
  const audio = decodeAudioPayload(params.base64Audio);
  if (!audio) throw new InvalidAudioPayloadError('Audio payload is invalid or too large.');
  const actualHash = crypto.createHash('sha256').update(audio).digest('hex');
  if (!params.manager.consume({
    token: params.token,
    userId: params.userId,
    purpose: 'cloud_transcription',
    contentSha256: actualHash,
    mimeType: params.mimeType,
  }) || actualHash !== params.contentSha256.toLowerCase()) {
    throw new AudioConsentError('Explicit cloud transcription consent is missing, expired, or does not match this recording.');
  }
  return audio;
}

export async function forwardAudioWithConsent<T>(params: {
  manager: EarsConsentManager;
  token: string;
  userId: string;
  contentSha256: string;
  mimeType: string;
  base64Audio: string;
  forward: (base64Audio: string, mimeType: string) => Promise<T>;
}): Promise<T> {
  verifyAudioConsent(params);
  return params.forward(params.base64Audio, params.mimeType);
}
