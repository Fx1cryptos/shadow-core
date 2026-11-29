import React, { useEffect, useRef, useState } from 'react';
import { Camera, CheckCircle2, Eye, FileText, GitCompare, ShieldAlert, Upload, VideoOff } from 'lucide-react';
import type { EvidenceItem, ModuleState, TargetScope, ValidationStatus } from '../types/fx1';
import { apiFetch } from '../lib/api';

interface EyesPanelProps {
  evidence: EvidenceItem[];
  scopes: TargetScope[];
  internetConnected: boolean;
  eyesState: ModuleState;
  onStateChange: (state: ModuleState) => void;
  onEvidenceAdded: (item: EvidenceItem) => void;
  onEvidenceUpdated: (item: EvidenceItem) => void;
}

export const EyesPanel: React.FC<EyesPanelProps> = ({
  evidence,
  scopes,
  internetConnected,
  eyesState,
  onStateChange,
  onEvidenceAdded,
  onEvidenceUpdated,
}) => {
  const [title, setTitle] = useState('');
  const [prompt, setPrompt] = useState('');
  const [scopeId, setScopeId] = useState('');
  const [useCloudVision, setUseCloudVision] = useState(false);
  const [selectedFile, setSelectedFile] = useState<{
    mimeType: string;
    base64Data?: string;
    textContent?: string;
    name: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Explicit-permission Camera state
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const [cameraActive, setCameraActive] = useState(false);

  // Side-by-side comparison state
  const [compareFirstId, setCompareFirstId] = useState('');
  const [compareSecondId, setCompareSecondId] = useState('');
  const [compareResult, setCompareResult] = useState<string | null>(null);
  const [comparing, setComparing] = useState(false);

  const stopCamera = () => {
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setCameraActive(false);
    onStateChange(internetConnected ? 'ready' : 'offline');
  };

  useEffect(() => {
    return () => {
      if (streamRef.current) {
        streamRef.current.getTracks().forEach((t) => t.stop());
      }
    };
  }, []);

  const startCamera = async () => {
    setError(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      onStateChange('error');
      setError('Camera API is unavailable in this browser context.');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
      streamRef.current = stream;
      setCameraActive(true);
      onStateChange('observing');
      setTimeout(() => {
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          void videoRef.current.play();
        }
      }, 40);
    } catch {
      onStateChange('permission_required');
      setError('Camera permission denied or unavailable. Grant camera access only when you intend to capture visual evidence.');
    }
  };

  const captureCameraFrame = () => {
    if (!videoRef.current) return;
    const video = videoRef.current;
    const canvas = document.createElement('canvas');
    canvas.width = video.videoWidth || 1280;
    canvas.height = video.videoHeight || 720;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
    const dataUrl = canvas.toDataURL('image/png');
    setSelectedFile({
      name: `camera-capture-${new Date().toISOString().slice(11, 19)}.png`,
      mimeType: 'image/png',
      base64Data: dataUrl,
    });
    if (!title) {
      setTitle(`Camera Capture ${new Date().toLocaleTimeString()}`);
    }
    stopCamera();
  };

  const handleFilePick = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    if (!title) setTitle(file.name);

    const isTextLike =
      file.type.startsWith('text/') ||
      /\.(xml|json|txt|log|md|csv|conf|cfg)$/i.test(file.name);

    const reader = new FileReader();
    reader.onload = () => {
      if (isTextLike) {
        setSelectedFile({
          name: file.name,
          mimeType: file.type || 'text/plain',
          textContent: String(reader.result || ''),
        });
      } else {
        setSelectedFile({
          name: file.name,
          mimeType: file.type || 'image/png',
          base64Data: String(reader.result || ''),
        });
      }
    };
    if (isTextLike) {
      reader.readAsText(file);
    } else {
      reader.readAsDataURL(file);
    }
  };

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      setError('Select an image, screenshot, document, or capture a camera frame first.');
      return;
    }
    setError(null);
    onStateChange('processing');
    try {
      const kind: EvidenceItem['kind'] = selectedFile.textContent
        ? 'document'
        : selectedFile.name.startsWith('camera-capture')
          ? 'camera_capture'
          : 'screenshot';

      const res = await apiFetch<{ evidence: EvidenceItem }>('/api/eyes/analyze', {
        method: 'POST',
        body: JSON.stringify({
          title: title.trim() || selectedFile.name,
          kind,
          mimeType: selectedFile.mimeType,
          base64Data: selectedFile.base64Data,
          textContent: selectedFile.textContent,
          prompt: prompt.trim() || undefined,
          useCloudVision,
          scopeId: scopeId || undefined,
        }),
      });
      onEvidenceAdded(res.evidence);
      setTitle('');
      setPrompt('');
      setSelectedFile(null);
      onStateChange(internetConnected ? 'ready' : 'offline');
    } catch (err) {
      onStateChange('error');
      setError(err instanceof Error ? err.message : 'Visual analysis failed.');
    }
  };

  const handleValidateEvidence = async (id: string, status: ValidationStatus) => {
    try {
      const res = await apiFetch<{ evidence: EvidenceItem }>(`/api/evidence/${id}/validate`, {
        method: 'PATCH',
        body: JSON.stringify({ validationStatus: status }),
      });
      onEvidenceUpdated(res.evidence);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update validation status.');
    }
  };

  const handleCompare = async () => {
    if (!compareFirstId || !compareSecondId) return;
    setComparing(true);
    setCompareResult(null);
    try {
      const res = await apiFetch<{ summary: string }>('/api/eyes/compare', {
        method: 'POST',
        body: JSON.stringify({
          firstId: compareFirstId,
          secondId: compareSecondId,
          useCloudVision,
        }),
      });
      setCompareResult(res.summary);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Comparison failed.');
    } finally {
      setComparing(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Input & Camera Control */}
        <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Eye className="h-5 w-5 text-emerald-400" aria-hidden="true" />
              <h2 className="text-lg font-semibold text-slate-100">FX1 Eyes — Visual Intake</h2>
            </div>
            <span className="text-xs font-mono capitalize text-slate-300">
              {eyesState.replace('_', ' ')}
            </span>
          </div>

          <p className="mt-1.5 text-xs text-slate-400">
            Accepts screenshots, security reports, and optional camera snapshots. Local hashing and indicator extraction work completely offline.
          </p>

          {cameraActive && (
            <div className="mt-4 rounded-xl border border-red-500/40 bg-[#0b0f14] p-3">
              <div className="mb-2 flex items-center justify-between text-xs font-semibold text-red-300">
                <span>Camera Observing — Explicit Operator Session</span>
                <button
                  type="button"
                  onClick={stopCamera}
                  className="inline-flex items-center gap-1 rounded-md border border-red-500/40 px-2.5 py-1 text-xs text-red-200 hover:bg-red-500/20"
                >
                  <VideoOff className="h-3.5 w-3.5" aria-hidden="true" />
                  Stop Camera
                </button>
              </div>
              <video ref={videoRef} playsInline muted className="w-full rounded-lg bg-black aspect-video object-cover" />
              <button
                type="button"
                onClick={captureCameraFrame}
                className="mt-2.5 min-h-[44px] w-full rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                Capture Frame as Evidence
              </button>
            </div>
          )}

          <form onSubmit={handleAnalyze} className="mt-4 space-y-4">
            <div className="flex flex-wrap gap-2">
              <label className="inline-flex min-h-[44px] flex-1 cursor-pointer items-center justify-center gap-2 rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs font-medium text-slate-200 hover:border-slate-500">
                <Upload className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                Upload File / Screenshot
                <input
                  type="file"
                  accept="image/*,.txt,.xml,.json,.log,.md,.csv"
                  onChange={handleFilePick}
                  className="hidden"
                />
              </label>

              {!cameraActive && (
                <button
                  type="button"
                  onClick={() => void startCamera()}
                  className="inline-flex min-h-[44px] items-center justify-center gap-2 rounded-lg border border-slate-700 bg-[#0b0f14] px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-slate-500"
                >
                  <Camera className="h-4 w-4 text-slate-300" aria-hidden="true" />
                  Enable Camera
                </button>
              )}
            </div>

            {selectedFile && (
              <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
                Loaded: <span className="font-mono">{selectedFile.name}</span> ({selectedFile.mimeType})
              </div>
            )}

            <div>
              <label htmlFor="eyes-title" className="block text-xs font-medium text-slate-300">
                Evidence Title
              </label>
              <input
                id="eyes-title"
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g., Login Portal CSP Header Screenshot"
                className="mt-1 w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="eyes-scope" className="block text-xs font-medium text-slate-300">
                Link to Target Scope (Optional)
              </label>
              <select
                id="eyes-scope"
                value={scopeId}
                onChange={(e) => setScopeId(e.target.value)}
                className="mt-1 w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
              >
                <option value="">Unassigned evidence</option>
                {scopes.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.target})
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="eyes-prompt" className="block text-xs font-medium text-slate-300">
                Inspection Question
              </label>
              <input
                id="eyes-prompt"
                type="text"
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                placeholder="Identify exposed banners, errors, or header gaps..."
                className="mt-1 w-full min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <label className="flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={useCloudVision}
                onChange={(e) => setUseCloudVision(e.target.checked)}
                disabled={!internetConnected}
                className="h-4 w-4 accent-emerald-500"
              />
              <span>
                Use optional Cloud Multimodal Analysis {!internetConnected && '(Unavailable offline)'}
              </span>
            </label>

            {error && (
              <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={eyesState === 'processing' || !selectedFile}
              className="min-h-[44px] w-full rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {eyesState === 'processing' ? 'Inspecting Evidence...' : 'Inspect & Store Evidence'}
            </button>
          </form>
        </div>

        {/* Visual Evidence Gallery & Comparison */}
        <div className="lg:col-span-2 space-y-6">
          <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
            <div className="flex items-center gap-2">
              <GitCompare className="h-4 w-4 text-emerald-400" aria-hidden="true" />
              <h3 className="text-base font-semibold text-slate-100">Compare Two Visual Evidence Items</h3>
            </div>
            <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
              <select
                aria-label="First evidence item"
                value={compareFirstId}
                onChange={(e) => setCompareFirstId(e.target.value)}
                className="min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
              >
                <option value="">Select first item...</option>
                {evidence.map((ev) => (
                  <option key={ev.id} value={ev.id}>
                    {ev.title}
                  </option>
                ))}
              </select>
              <select
                aria-label="Second evidence item"
                value={compareSecondId}
                onChange={(e) => setCompareSecondId(e.target.value)}
                className="min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-3 py-2 text-xs text-slate-100"
              >
                <option value="">Select second item...</option>
                {evidence.map((ev) => (
                  <option key={ev.id} value={ev.id}>
                    {ev.title}
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={!compareFirstId || !compareSecondId || comparing}
                onClick={() => void handleCompare()}
                className="min-h-[44px] rounded-lg border border-slate-700 bg-[#0b0f14] px-4 py-2 text-xs font-semibold text-slate-100 hover:border-emerald-500 disabled:opacity-50"
              >
                {comparing ? 'Comparing...' : 'Compare Evidence'}
              </button>
            </div>
            {compareResult && (
              <div className="mt-3 whitespace-pre-wrap rounded-lg border border-slate-800 bg-[#0b0f14] p-3.5 text-xs leading-relaxed text-slate-200">
                {compareResult}
              </div>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#121821] p-5">
            <h3 className="text-base font-semibold text-slate-100">
              Visual & Document Evidence Log ({evidence.length})
            </h3>
            {evidence.length === 0 ? (
              <p className="mt-4 text-xs text-slate-400">
                No visual evidence captured yet. Upload a screenshot, document, or capture a frame.
              </p>
            ) : (
              <div className="mt-4 space-y-4">
                {evidence.map((ev) => (
                  <div
                    key={ev.id}
                    className="rounded-xl border border-slate-800 bg-[#0b0f14] p-4"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <h4 className="text-sm font-semibold text-slate-100">{ev.title}</h4>
                        <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono tabular-nums">
                          <span>{ev.kind}</span>
                          <span aria-hidden="true">·</span>
                          <span>sha256:{ev.sha256.slice(0, 12)}</span>
                          <span aria-hidden="true">·</span>
                          <span>{Math.max(1, Math.round(ev.sizeBytes / 1024))} KB</span>
                          <span aria-hidden="true">·</span>
                          <span
                            className={
                              ev.validationStatus === 'verified'
                                ? 'text-emerald-400'
                                : ev.validationStatus === 'unverified'
                                  ? 'text-amber-400'
                                  : 'text-slate-400'
                            }
                          >
                            {ev.validationStatus}
                          </span>
                        </div>
                      </div>

                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => void handleValidateEvidence(ev.id, 'verified')}
                          className="inline-flex min-h-[36px] items-center gap-1 rounded-md border border-emerald-500/35 px-2.5 py-1 text-xs text-emerald-300 hover:bg-emerald-500/15"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Verify
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleValidateEvidence(ev.id, 'false_positive')}
                          className="inline-flex min-h-[36px] items-center gap-1 rounded-md border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
                        >
                          <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                          Dismiss
                        </button>
                      </div>
                    </div>

                    {ev.previewDataUrl && (
                      <div className="mt-3">
                        <img
                          src={ev.previewDataUrl}
                          alt={ev.title}
                          referrerPolicy="no-referrer"
                          className="max-h-56 rounded-lg border border-slate-800 object-contain"
                        />
                      </div>
                    )}

                    <p className="mt-3 text-xs text-slate-300">{ev.localSummary}</p>

                    {(ev.extractedIndicators.ips.length > 0 ||
                      ev.extractedIndicators.cves.length > 0 ||
                      ev.extractedIndicators.domains.length > 0) && (
                      <div className="mt-2 flex items-start gap-2 text-xs text-slate-400">
                        <FileText className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-400" aria-hidden="true" />
                        <span className="font-mono">
                          Indicators: IPs({ev.extractedIndicators.ips.length}) · Domains({ev.extractedIndicators.domains.length}) · CVEs({ev.extractedIndicators.cves.join(', ') || '0'}) · Ports({ev.extractedIndicators.ports.length})
                        </span>
                      </div>
                    )}

                    {ev.aiAnalysis && (
                      <div className="mt-3 whitespace-pre-wrap rounded-lg border border-slate-800 bg-[#121821] p-3 text-xs leading-relaxed text-slate-200">
                        {ev.aiAnalysis}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
