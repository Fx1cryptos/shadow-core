import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';

const source = fs.readFileSync(path.join(process.cwd(), 'src/components/EarsPanel.tsx'), 'utf8');
const serverSource = fs.readFileSync(path.join(process.cwd(), 'server.ts'), 'utf8');

test('audio capture is push-to-talk, and unsupported browser speech does not trigger recording or cloud fallback', () => {
  const startListening = source.slice(source.indexOf('const startListening'), source.indexOf('const startCloudRecording'));
  assert.match(startListening, /if \(!isWebSpeechSupported\(\)\)[\s\S]*?return;/);
  assert.ok(startListening.indexOf('if (!isWebSpeechSupported())') < startListening.indexOf('getUserMedia'));
  assert.doesNotMatch(startListening, /MediaRecorder|\/api\/ears\/transcribe|transcribeWithGemini/);
  assert.match(source, /onClick=\{\(\) => void startListening\(\)\}/);
  assert.match(source, /onClick=\{\(\) => void startCloudRecording\(\)\}/);
  assert.doesNotMatch(source, /continuousMode|wake.?word/i);
});

test('recordings remain in memory until the separate Gemini action; transcript dispatch has its own confirmation action', () => {
  const recorderStop = source.slice(source.indexOf('recorder.onstop'), source.indexOf('const sha256Hex'));
  assert.match(recorderStop, /setRecordedAudio\(clip\)/);
  assert.doesNotMatch(recorderStop, /apiFetch|transcribeAudioClip|onDispatchToBrain/);
  assert.match(source, /onClick=\{\(\) => void transcribeWithGemini\(\)\}/);
  const brainConfirmation = source.slice(source.indexOf('const handleConfirmAndSend'), source.indexOf('const isListening'));
  assert.match(brainConfirmation, /\/api\/ears\/brain-consents/);
  assert.match(brainConfirmation, /onDispatchToBrain\(clean, confirmation\.consentToken, transcriptSha256\)/);
  const recognitionResult = source.slice(source.indexOf('rec.onresult'), source.indexOf('rec.onerror'));
  assert.doesNotMatch(recognitionResult, /onDispatchToBrain|\/api\/brain\/query/);
});

test('audio route and Brain security events do not log raw audio or transcript content', () => {
  const earsRoutes = serverSource.slice(serverSource.indexOf('// 6. Ears'), serverSource.indexOf('// 7. Brain'));
  assert.doesNotMatch(earsRoutes, /appendAuditLog|console\.(log|info|warn|error)/);
  const brainRoutes = serverSource.slice(serverSource.indexOf('// 7. Brain'), serverSource.indexOf('// 8.'));
  assert.doesNotMatch(brainRoutes, /detail:\s*`[^`]*\$\{prompt\}/);
  assert.match(brainRoutes, /Provider=\$\{brainMsg\.providerUsed\}/);
});

test('MOUTH refuses remote speech and selects a local voice explicitly', async () => {
  const { speakLocalText } = await import('../lib/earsEngine.ts');
  const voices = [{ localService: false, lang: 'en-US' }];
  const spoken: unknown[] = [];
  const globals = Object.getOwnPropertyDescriptors(globalThis);
  try {
    Object.defineProperty(globalThis, 'window', { configurable: true, value: { speechSynthesis: {
      getVoices: () => voices, cancel() {}, speak: (utterance: SpeechSynthesisUtterance) => spoken.push(utterance.voice),
    } } });
    Object.defineProperty(globalThis, 'SpeechSynthesisUtterance', { configurable: true, value: class {} });
    assert.equal(speakLocalText('private response'), false);
    assert.equal(spoken.length, 0);
    voices.push({ localService: true, lang: 'en-GB' });
    assert.equal(speakLocalText('private response'), true);
    assert.deepEqual(spoken, [voices[1]]);
  } finally {
    for (const name of ['window', 'SpeechSynthesisUtterance']) {
      if (globals[name]) Object.defineProperty(globalThis, name, globals[name]);
      else Reflect.deleteProperty(globalThis, name);
    }
  }
});
