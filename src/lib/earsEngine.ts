export type EarsState =
  | 'ready'
  | 'listening'
  | 'processing'
  | 'offline'
  | 'permission_required'
  | 'error';

interface SpeechRecognitionInstance {
  continuous: boolean;
  interimResults: boolean;
  lang: string;
  onresult: ((event: SpeechRecognitionResultEvent) => void) | null;
  onerror: ((event: { error: string }) => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
}

interface SpeechRecognitionResultEvent {
  resultIndex: number;
  results: {
    length: number;
    [index: number]: {
      isFinal: boolean;
      0: { transcript: string };
    };
  };
}

export function isWebSpeechSupported(): boolean {
  const w = window as unknown as Record<string, unknown>;
  return Boolean(w.SpeechRecognition || w.webkitSpeechRecognition);
}

export function createSpeechRecognition(): SpeechRecognitionInstance | null {
  const w = window as unknown as Record<string, new () => SpeechRecognitionInstance>;
  const Ctor = w.SpeechRecognition || w.webkitSpeechRecognition;
  if (!Ctor) return null;
  const instance = new Ctor();
  instance.continuous = true;
  instance.interimResults = true;
  instance.lang = 'en-US';
  return instance;
}

export function speakLocalText(text: string): boolean {
  if (typeof window === 'undefined' || !('speechSynthesis' in window)) {
    return false;
  }
  try {
    const local = window.speechSynthesis.getVoices().find(voice => voice.localService && /^en(-|$)/i.test(voice.lang));
    if (!local || !text.trim()) return false;
    const utterance = new SpeechSynthesisUtterance(text);
    utterance.voice = local;
    utterance.lang = local.lang;
    utterance.rate = 1.02;
    window.speechSynthesis.cancel();
    window.speechSynthesis.speak(utterance);
    return true;
  } catch {
    return false;
  }
}

export function stopSpeaking(): void {
  if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
    window.speechSynthesis.cancel();
  }
}
