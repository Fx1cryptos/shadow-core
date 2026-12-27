import React, { useEffect, useRef, useState } from 'react';
import { Mic, MicOff, Send, Volume2, VolumeX } from 'lucide-react';
import type { ModuleState } from '../types/fx1';
import { apiFetch } from '../lib/api';
import {
  createSpeechRecognition,
  isWebSpeechSupported,
  speakLocalText,
  stopSpeaking,
} from '../lib/earsEngine';

interface EarsPanelProps {
  earsState: ModuleState;
  internetConnected: boolean;
  onStateChange: (state: ModuleState) => void;
  onDispatchToBrain: (transcript: string, confirmationToken: string, transcriptSha256: string) => Promise<string | null>;
}

export const EarsPanel: React.FC<EarsPanelProps> = ({
  earsState,
  internetConnected,
  onStateChange,
  onDispatchToBrain,
}) => {
  const [transcript, setTranscript] = useState('');
  const [interimText, setInterimText] = useState('');
  const [micLevel, setMicLevel] = useState(0); // Real RMS meter 0..100
  const [ttsEnabled, setTtsEnabled] = useState(false);
  const [recordedAudio, setRecordedAudio] = useState<Blob | null>(null);
  const [transcriptionSource, setTranscriptionSource] = useState<'browser' | 'gemini' | 'typed' | null>(null);
  const [lastSpokenReply, setLastSpokenReply] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [sending, setSending] = useState(false);

  const streamRef = useRef<MediaStream | null>(null);
  const audioCtxRef = useRef<AudioContext | null>(null);
  const rafRef = useRef<number | null>(null);
  const recognitionRef = useRef<ReturnType<typeof createSpeechRecognition>>(null);
  const recorderRef = useRef<MediaRecorder | null>(null);
  const chunksRef = useRef<Blob[]>([]);

  const stopAudioMeter = () => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (audioCtxRef.current) {
      void audioCtxRef.current.close();
      audioCtxRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    setMicLevel(0);
  };

  const stopListening = () => {
    if (recognitionRef.current) {
      try {
        recognitionRef.current.stop();
      } catch {
        // ignore
      }
      recognitionRef.current = null;
    }
    if (recorderRef.current && recorderRef.current.state !== 'inactive') {
      recorderRef.current.stop();
      return; // The recorder's onstop handler finalizes the clip and then releases the microphone.
    }
    stopAudioMeter();
    onStateChange('ready');
  };

  useEffect(() => {
    return () => {
      stopListening();
      stopSpeaking();
    };
  }, []);

  const startListening = async () => {
    setError(null);
    if (!isWebSpeechSupported()) {
      onStateChange('error');
      setError('Browser speech recognition is unavailable. No audio was recorded or uploaded. Use the separate recording and Gemini consent controls only if you choose cloud transcription.');
      return;
    }
    if (!navigator.mediaDevices?.getUserMedia) {
      onStateChange('error');
      setError('Microphone API is unavailable in this browser.');
      return;
    }
    const rec = createSpeechRecognition();
    if (!rec) {
      onStateChange('error');
      setError('Browser speech recognition is unavailable. No audio was recorded or uploaded.');
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      streamRef.current = stream;

      // Real Web Audio API AnalyserNode meter
      const ctx = new AudioContext();
      audioCtxRef.current = ctx;
      const source = ctx.createMediaStreamSource(stream);
      const analyser = ctx.createAnalyser();
      analyser.fftSize = 256;
      source.connect(analyser);
      const dataArray = new Uint8Array(analyser.frequencyBinCount);

      const updateMeter = () => {
        analyser.getByteTimeDomainData(dataArray);
        let sumSq = 0;
        for (let i = 0; i < dataArray.length; i++) {
          const norm = (dataArray[i] - 128) / 128;
          sumSq += norm * norm;
        }
        const rms = Math.sqrt(sumSq / dataArray.length);
        setMicLevel(Math.min(100, Math.round(rms * 240)));
        rafRef.current = requestAnimationFrame(updateMeter);
      };
      rafRef.current = requestAnimationFrame(updateMeter);

      onStateChange('listening');

      {
          rec.continuous = false;
          rec.onresult = (ev) => {
            let finalPart = '';
            let interimPart = '';
            for (let i = ev.resultIndex; i < ev.results.length; i++) {
              const res = ev.results[i];
              if (res.isFinal) {
                finalPart += res[0].transcript + ' ';
              } else {
                interimPart += res[0].transcript;
              }
            }
            if (finalPart) {
              setTranscript((prev) => (prev + ' ' + finalPart).trim());
              setTranscriptionSource('browser');
            }
            setInterimText(interimPart);
          };
          rec.onerror = (ev) => {
            setError(`Speech recognition error: ${ev.error}`);
            stopListening();
          };
          rec.onend = () => {
            setInterimText('');
            stopAudioMeter();
            onStateChange('ready');
          };
          recognitionRef.current = rec;
          rec.start();
      }
    } catch {
      stopAudioMeter();
      onStateChange('permission_required');
      setError('Microphone permission denied. Grant access only when actively issuing voice instructions.');
    }
  };

  const startCloudRecording = async () => {
    setError(null);
    setRecordedAudio(null);
    chunksRef.current = [];
    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
      setError('This browser cannot record audio. No fallback upload was attempted.');
      onStateChange('error');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      streamRef.current = stream;
      const recorder = new MediaRecorder(stream);
      recorderRef.current = recorder;
      recorder.ondataavailable = (event) => { if (event.data.size) chunksRef.current.push(event.data); };
      recorder.onstop = () => {
        const clip = new Blob(chunksRef.current, { type: recorder.mimeType || 'audio/webm' });
        chunksRef.current = [];
        if (clip.size) setRecordedAudio(clip);
        stopAudioMeter();
        onStateChange('ready');
      };
      recorder.start();
      onStateChange('listening');
    } catch {
      setError('Microphone permission denied or unavailable. No audio was uploaded.');
      onStateChange('permission_required');
    }
  };

  const sha256Hex = async (bytes: ArrayBuffer): Promise<string> => {
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
  };

  const blobAsDataUrl = (blob: Blob): Promise<string> => new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(new Error('Unable to read the in-memory recording.'));
    reader.readAsDataURL(blob);
  });

  const transcribeWithGemini = async () => {
    if (!recordedAudio || !internetConnected || sending) return;
    setSending(true);
    setError(null);
    onStateChange('processing');
    try {
      const mimeType = (recordedAudio.type || 'audio/webm').toLowerCase();
      const contentSha256 = await sha256Hex(await recordedAudio.arrayBuffer());
      const consent = await apiFetch<{ consentToken: string }>('/api/ears/transcription-consents', {
        method: 'POST', body: JSON.stringify({ contentSha256, mimeType }),
      });
      const base64Audio = await blobAsDataUrl(recordedAudio);
      const result = await apiFetch<{ transcript: string }>('/api/ears/transcribe', {
        method: 'POST',
        body: JSON.stringify({ consentToken: consent.consentToken, contentSha256, mimeType, base64Audio }),
      });
      setTranscript((previous) => [previous.trim(), result.transcript].filter(Boolean).join(' '));
      setTranscriptionSource('gemini');
      setRecordedAudio(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cloud transcription failed.');
    } finally {
      setSending(false);
      onStateChange('ready');
    }
  };

  const hashTranscript = async (value: string): Promise<string> => {
    const bytes = new TextEncoder().encode(value);
    return sha256Hex(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength));
  };

  const handleConfirmAndSend = async () => {
    const clean = transcript.trim();
    if (!clean || sending) return;
    setSending(true);
    onStateChange('processing');
    setError(null);
    try {
      const transcriptSha256 = await hashTranscript(clean);
      const confirmation = await apiFetch<{ consentToken: string }>('/api/ears/brain-consents', {
        method: 'POST', body: JSON.stringify({ contentSha256: transcriptSha256 }),
      });
      const reply = await onDispatchToBrain(clean, confirmation.consentToken, transcriptSha256);
      setLastSpokenReply(reply);
      if (reply && ttsEnabled) {
        if (!speakLocalText(reply)) setError('Local speech unavailable. Read the response below.');
      }
      setTranscript('');
      setTranscriptionSource(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to dispatch instruction to Brain.');
    } finally {
      setSending(false);
      onStateChange('ready');
    }
  };

  const isListening = earsState === 'listening';

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      <div className="rounded-xl border border-slate-800 bg-[#121821] p-5 sm:p-6">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Mic className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <div>
              <h2 className="text-lg font-semibold text-slate-100">FX1 Ears — Voice Command Gate</h2>
              <p className="text-xs text-slate-400">
                Explicit push-to-talk · Live microphone meter · Transcript confirmation before action
              </p>
            </div>
          </div>
          <span
            className={`text-xs font-mono capitalize ${
              isListening ? 'text-red-400 font-semibold' : 'text-slate-300'
            }`}
          >
            {earsState.replace('_', ' ')}
          </span>
        </div>

        {/* Real Audio Level Meter */}
        <div className="mt-5 rounded-xl border border-slate-800 bg-[#0b0f14] p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{isListening ? 'Microphone Active — Recording Voice Input' : 'Microphone Standby (Off)'}</span>
            <span className="font-mono tabular-nums">{micLevel}% input level</span>
          </div>
          <div className="mt-2.5 h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className={`h-full transition-all duration-75 ${
                isListening ? 'bg-emerald-500' : 'bg-slate-700'
              }`}
              style={{ width: `${micLevel}%` }}
            />
          </div>
        </div>

        <div className="mt-5 flex flex-wrap items-center gap-3">
          {!isListening ? (
            <button
              type="button"
              onClick={() => void startListening()}
              className="inline-flex min-h-[48px] items-center gap-2 rounded-lg bg-emerald-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-emerald-500"
            >
              <Mic className="h-4 w-4" aria-hidden="true" />
              Start Browser Speech Recognition
            </button>
          ) : (
            <button
              type="button"
              onClick={stopListening}
              className="inline-flex min-h-[48px] items-center gap-2 rounded-lg border border-red-500/50 bg-red-600/20 px-5 py-2.5 text-sm font-semibold text-red-200 hover:bg-red-600/30"
            >
              <MicOff className="h-4 w-4" aria-hidden="true" />
              Stop Microphone
            </button>
          )}

          {!isListening && (
            <button type="button" onClick={() => void startCloudRecording()} className="inline-flex min-h-[48px] items-center gap-2 rounded-lg border border-amber-500/50 px-4 py-2 text-sm text-amber-200">
              <Mic className="h-4 w-4" aria-hidden="true" />
              Record Clip (stays local)
            </button>
          )}

          <button
            type="button"
            onClick={() => {
              const next = !ttsEnabled;
              setTtsEnabled(next);
              if (!next) stopSpeaking();
            }}
            className="inline-flex min-h-[44px] items-center gap-2 rounded-lg border border-slate-700 bg-[#0b0f14] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-slate-500"
          >
            {ttsEnabled ? (
              <Volume2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            ) : (
              <VolumeX className="h-4 w-4 text-slate-400" aria-hidden="true" />
            )}
            Spoken TTS: {ttsEnabled ? 'Enabled' : 'Muted'}
          </button>
        </div>

        <div className="mt-4 space-y-2 text-xs text-slate-400">
          <p>Browser option: {isWebSpeechSupported() ? 'Web Speech API; recognition processing is controlled by your browser and may use its service.' : 'Unavailable; it will not start recording or upload audio automatically.'}</p>
          <p>Gemini cloud transcription is a separate choice. Only the button below for a finished clip sends that specific audio to Gemini after a one-use server consent grant.</p>
          {recordedAudio && <div className="flex flex-wrap items-center gap-3 rounded border border-amber-700/50 p-2">
            <span>Audio clip captured in memory ({Math.max(1, Math.round(recordedAudio.size / 1024))} KB).</span>
            <button type="button" disabled={!internetConnected || sending} onClick={() => void transcribeWithGemini()} className="rounded bg-amber-700 px-3 py-2 text-white disabled:opacity-50">Send this clip to Gemini for transcription</button>
            <button type="button" onClick={() => setRecordedAudio(null)} className="rounded border border-slate-600 px-3 py-2">Discard clip</button>
          </div>}
          {transcriptionSource && <p>Current transcript source: {transcriptionSource === 'browser' ? 'browser speech recognition (browser-controlled processing)' : transcriptionSource === 'gemini' ? 'Gemini cloud transcription' : 'typed or edited by you'}.</p>}
        </div>

        {error && (
          <div role="alert" className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-300">
            {error}
          </div>
        )}
      </div>

      {/* Confirmation Gate: What FX1 Heard */}
      <div className="rounded-xl border border-slate-800 bg-[#121821] p-5 sm:p-6 flex flex-col justify-between">
        <div>
          <h3 className="text-base font-semibold text-slate-100">What FX1 Heard (Confirmation Gate)</h3>
          <p className="mt-1 text-xs text-slate-400">
              Review or edit the transcript first. It is not sent to Brain automatically. After you confirm, Brain may process it with a configured external provider. This separate, one-use authorization is tied to this exact transcript and is distinct from Gemini transcription consent.
          </p>

          <textarea
            rows={5}
            value={transcript + (interimText ? ` ${interimText}` : '')}
            onChange={(e) => { setTranscript(e.target.value); setTranscriptionSource('typed'); }}
            placeholder="Recognized speech appears here, or type a voice command simulation..."
            className="mt-4 w-full rounded-lg border border-slate-700 bg-[#0b0f14] p-3.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
          />

          <div className="mt-3 flex flex-wrap gap-2">
            <button
              type="button"
              disabled={!transcript.trim() || sending}
              onClick={() => void handleConfirmAndSend()}
              className="inline-flex min-h-[44px] items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              <Send className="h-3.5 w-3.5" aria-hidden="true" />
              {sending ? 'Dispatching...' : 'Confirm & Send to Brain'}
            </button>
            <button
              type="button"
              onClick={() => {
                setTranscript('');
                setInterimText('');
                setTranscriptionSource(null);
                setRecordedAudio(null);
              }}
              className="min-h-[44px] rounded-lg border border-slate-700 px-3.5 py-2 text-xs text-slate-300 hover:bg-slate-800"
            >
              Clear
            </button>
          </div>
        </div>

        {lastSpokenReply && (
          <div className="mt-5 rounded-lg border border-slate-800 bg-[#0b0f14] p-3.5">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Latest Brain Voice Response</span>
              <button
                type="button"
                onClick={() => {
                  if (!speakLocalText(lastSpokenReply)) setError('Local speech unavailable. Read the response below.');
                }}
                className="text-emerald-400 hover:underline"
              >
                Replay Speech
              </button>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-200 line-clamp-4">
              {lastSpokenReply}
            </p>
          </div>
        )}
      </div>
    </div>
  );
};
