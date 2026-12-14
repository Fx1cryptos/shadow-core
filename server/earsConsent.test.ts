import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { test } from 'node:test';
import {
  AudioConsentError,
  EarsConsentManager,
  forwardAudioWithConsent,
} from './earsConsent.ts';

test('cloud transcription requires short-lived single-use consent bound to this user, purpose, audio and MIME type', async () => {
  let now = 10_000;
  const manager = new EarsConsentManager(1_000, () => now);
  const audio = Buffer.from('SYNTHETIC_AUDIO_ONLY');
  const base64Audio = `data:audio/webm;codecs=opus;base64,${audio.toString('base64')}`;
  const contentSha256 = crypto.createHash('sha256').update(audio).digest('hex');
  const mimeType = 'audio/webm;codecs=opus';
  let providerCalls = 0;

  await assert.rejects(() => forwardAudioWithConsent({
    manager, token: '', userId: 'operator-1', contentSha256, mimeType, base64Audio,
    forward: async () => { providerCalls += 1; return 'never'; },
  }), AudioConsentError);
  assert.equal(providerCalls, 0);

  const token = manager.issue({ userId: 'operator-1', purpose: 'cloud_transcription', contentSha256, mimeType });
  const transcript = await forwardAudioWithConsent({
    manager, token, userId: 'operator-1', contentSha256, mimeType, base64Audio,
    forward: async (payload, sentMimeType) => {
      providerCalls += 1;
      assert.equal(payload, base64Audio);
      assert.equal(sentMimeType, mimeType);
      return 'synthetic transcript';
    },
  });
  assert.equal(transcript, 'synthetic transcript');
  assert.equal(providerCalls, 1);
  await assert.rejects(() => forwardAudioWithConsent({
    manager, token, userId: 'operator-1', contentSha256, mimeType, base64Audio,
    forward: async () => { providerCalls += 1; return 'replayed'; },
  }), AudioConsentError);
  assert.equal(providerCalls, 1);

  const wrongUserToken = manager.issue({ userId: 'operator-1', purpose: 'cloud_transcription', contentSha256, mimeType });
  await assert.rejects(() => forwardAudioWithConsent({
    manager, token: wrongUserToken, userId: 'operator-2', contentSha256, mimeType, base64Audio,
    forward: async () => { providerCalls += 1; return 'wrong user'; },
  }), AudioConsentError);
  const wrongContentToken = manager.issue({ userId: 'operator-1', purpose: 'cloud_transcription', contentSha256, mimeType });
  await assert.rejects(() => forwardAudioWithConsent({
    manager, token: wrongContentToken, userId: 'operator-1', contentSha256: '0'.repeat(64), mimeType, base64Audio,
    forward: async () => { providerCalls += 1; return 'wrong content'; },
  }), AudioConsentError);
  assert.equal(providerCalls, 1);

  const expired = manager.issue({ userId: 'operator-1', purpose: 'cloud_transcription', contentSha256, mimeType });
  now += 1_001;
  await assert.rejects(() => forwardAudioWithConsent({
    manager, token: expired, userId: 'operator-1', contentSha256, mimeType, base64Audio,
    forward: async () => { providerCalls += 1; return 'expired'; },
  }), AudioConsentError);
  assert.equal(providerCalls, 1);
});

test('Brain dispatch confirmation is separate, transcript-bound, single-use, and cannot authorize cloud transcription', () => {
  const manager = new EarsConsentManager();
  const transcriptSha256 = crypto.createHash('sha256').update('synthetic transcript').digest('hex');
  const token = manager.issue({ userId: 'operator-1', purpose: 'brain_dispatch', contentSha256: transcriptSha256 });
  assert.equal(manager.consume({ token, userId: 'operator-1', purpose: 'cloud_transcription', contentSha256: transcriptSha256, mimeType: 'audio/webm' }), false);
  assert.equal(manager.consume({ token, userId: 'operator-1', purpose: 'brain_dispatch', contentSha256: transcriptSha256 }), false);

  const validToken = manager.issue({ userId: 'operator-1', purpose: 'brain_dispatch', contentSha256: transcriptSha256 });
  assert.equal(manager.consume({ token: validToken, userId: 'operator-1', purpose: 'brain_dispatch', contentSha256: transcriptSha256 }), true);
  assert.equal(manager.consume({ token: validToken, userId: 'operator-1', purpose: 'brain_dispatch', contentSha256: transcriptSha256 }), false);
  assert.equal(manager.consume({ token: manager.issue({ userId: 'operator-1', purpose: 'brain_dispatch', contentSha256: transcriptSha256 }), userId: 'operator-1', purpose: 'brain_dispatch', contentSha256: 'f'.repeat(64) }), false);
});
