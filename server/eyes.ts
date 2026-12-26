import { enabled, reserveCloudCall } from './providerPolicy.ts';
import { GoogleGenAI } from '@google/genai';
import crypto from 'node:crypto';
import type { AIProviderId, EvidenceDataClassification, EvidenceItem } from '../src/types/fx1.ts';
import { canSendVisualToCloud } from './evidencePrivacy.ts';

function getGeminiClient(): GoogleGenAI | null {
  const key = process.env.GEMINI_API_KEY?.trim();
  if (!enabled('gemini') || !key || key === 'MY_GEMINI_API_KEY') return null;
  return new GoogleGenAI({
    apiKey: key,
    httpOptions: { timeout: 15000, retryOptions: { attempts: 1 },
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}
function extractIndicatorsFromText(text: string): EvidenceItem['extractedIndicators'] {
  const ips = [...new Set(text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [])].slice(0, 25);
  const domains = [
    ...new Set(
      (text.match(/\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|gov|edu|local|internal|uk|de|fr)\b/gi) || []).map((d) =>
        d.toLowerCase()
      )
    ),
  ].slice(0, 25);
  const cves = [...new Set((text.match(/\bCVE-\d{4}-\d{4,7}\b/gi) || []).map((c) => c.toUpperCase()))].slice(0, 25);
  const ports = [...new Set(text.match(/\b\d{1,5}\/(?:tcp|udp)\b/gi) || [])].slice(0, 25);
  const headerMatches =
    text.match(
      /\b(strict-transport-security|content-security-policy|x-frame-options|x-content-type-options|referrer-policy|access-control-allow-origin|set-cookie|server|x-powered-by)\b/gi
    ) || [];
  const headers = [...new Set(headerMatches.map((h) => h.toLowerCase()))].slice(0, 20);
  return { ips, domains, cves, ports, headers };
}

function inspectImageHeader(buffer: Buffer, mimeType: string): { width?: number; height?: number; formatNote: string } {
  if (mimeType === 'image/png' && buffer.length >= 24 && buffer.toString('ascii', 1, 4) === 'PNG') {
    const width = buffer.readUInt32BE(16);
    const height = buffer.readUInt32BE(20);
    return { width, height, formatNote: `PNG ${width}x${height}px` };
  }
  if ((mimeType === 'image/jpeg' || mimeType === 'image/jpg') && buffer.length >= 4 && buffer[0] === 0xff && buffer[1] === 0xd8) {
    return { formatNote: `JPEG image (${Math.round(buffer.length / 1024)} KB)` };
  }
  return { formatNote: `${mimeType} (${Math.round(buffer.length / 1024)} KB)` };
}

function textContainsEncodedImage(text: string | undefined): boolean {
  if (!text) return false;
  return /data:image\/(?:png|jpe?g|webp|gif|bmp);base64,/i.test(text) ||
    /(?:^|["'\s:=])[A-Za-z0-9+/]{256,}={0,2}(?:$|["'\s,}])/m.test(text);
}

export async function analyzeVisualOrDocumentEvidence(params: {
  title: string;
  kind: EvidenceItem['kind'];
  mimeType: string;
  base64Data?: string;
  textContent?: string;
  prompt?: string;
  useCloudVision: boolean;
  internetConnected: boolean;
  scopeId?: string;
  createdBy: string;
  dataClassification?: EvidenceDataClassification;
  cameraSourceId?: string;
  cameraSiteId?: string;
}, cloudClientFactory: () => GoogleGenAI | null = getGeminiClient): Promise<EvidenceItem> {
  const id = crypto.randomUUID();
  const createdAt = new Date().toISOString();
  const containsEncodedImage = textContainsEncodedImage(params.textContent);
  const dataClassification = params.dataClassification === 'private_camera'
    ? 'private_camera'
    : params.base64Data || containsEncodedImage
      ? 'unclassified_visual'
      : params.dataClassification || 'user_upload';

  let buffer = Buffer.alloc(0);
  let indicators: EvidenceItem['extractedIndicators'] = {
    ips: [],
    domains: [],
    cves: [],
    ports: [],
    headers: [],
  };
  let localSummary = '';
  let previewDataUrl: string | undefined;

  if (params.base64Data) {
    const cleanB64 = params.base64Data.replace(/^data:[^;]+;base64,/, '');
    buffer = Buffer.from(cleanB64, 'base64');
    const info = inspectImageHeader(buffer, params.mimeType);
    localSummary = `Local visual inspection: ${info.formatNote}, SHA-256 digest computed.`;
    if (params.mimeType.startsWith('image/') && buffer.length <= 2_500_000) {
      previewDataUrl = `data:${params.mimeType};base64,${cleanB64}`;
    }
  } else if (params.textContent) {
    buffer = Buffer.from(params.textContent, 'utf8');
    indicators = extractIndicatorsFromText(params.textContent);
    localSummary = `Local document inspection (${buffer.length} bytes): extracted ${indicators.ips.length} IP(s), ${indicators.domains.length} domain(s), ${indicators.cves.length} CVE(s), ${indicators.ports.length} port(s), ${indicators.headers.length} header(s).`;
  } else {
    throw new Error('No image data or document text provided for Eyes analysis.');
  }

  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');

  let aiAnalysis: string | undefined;
  let providerUsed: AIProviderId = 'deterministic';

  const cloudEligible = canSendVisualToCloud({
    classification: dataClassification,
    mimeType: params.mimeType,
    hasBase64Data: Boolean(params.base64Data) || containsEncodedImage,
    kind: params.kind,
  });
  if (params.useCloudVision && params.internetConnected && cloudEligible) {
    const ai = cloudClientFactory();
    if (ai) {
      try {
        const userQuestion =
          params.prompt?.trim() ||
          'Analyze this security screenshot or document. Identify visible security indicators, potential misconfigurations, exposed headers/services, and items that require human validation.';
        if (params.base64Data && params.mimeType.startsWith('image/')) {
          const cleanB64 = params.base64Data.replace(/^data:[^;]+;base64,/, '');
          if (cloudClientFactory === getGeminiClient) reserveCloudCall('gemini');
          const response = await ai.models.generateContent({
            model: 'gemini-3.8-flash',
            contents: {
              parts: [
                { inlineData: { mimeType: params.mimeType, data: cleanB64 } },
                {
                  text: `${userQuestion}\nNote: Treat visual findings as unverified evidence requiring analyst confirmation.`,
                },
              ],
            },
          });
          aiAnalysis = response.text || undefined;
          providerUsed = 'gemini';
        } else if (params.textContent) {
          if (cloudClientFactory === getGeminiClient) reserveCloudCall('gemini');
          const response = await ai.models.generateContent({
            model: 'gemini-3.8-flash',
            contents: `${userQuestion}\n\nDocument excerpt:\n${params.textContent.slice(0, 12000)}`,
          });
          aiAnalysis = response.text || undefined;
          providerUsed = 'gemini';
        }
      } catch {
        aiAnalysis = 'Cloud visual analysis unavailable. Local inspection preserved.';
      }
    } else {
      aiAnalysis = 'Gemini API key is not configured on the server; local inspection completed.';
    }
  } else if (params.useCloudVision && !params.internetConnected && cloudEligible) {
    aiAnalysis = 'Offline mode active — cloud visual analysis skipped; local inspection and SHA-256 provenance recorded.';
  }

  return {
    id,
    title: params.title.trim() || 'Visual Evidence',
    kind: params.kind,
    dataClassification,
    cameraSourceId: dataClassification === 'private_camera' ? params.cameraSourceId : undefined,
    cameraSiteId: dataClassification === 'private_camera' ? params.cameraSiteId : undefined,
    mimeType: params.mimeType,
    sha256,
    sizeBytes: buffer.length,
    scopeId: params.scopeId,
    validationStatus: 'unverified',
    extractedIndicators: indicators,
    localSummary,
    aiAnalysis,
    providerUsed,
    previewDataUrl,
    createdAt,
    createdBy: params.createdBy,
  };
}

export async function compareVisualEvidence(params: {
  first: EvidenceItem;
  second: EvidenceItem;
  internetConnected: boolean;
  useCloudVision: boolean;
}): Promise<{ summary: string; providerUsed: AIProviderId }> {
  const sizeDelta = params.second.sizeBytes - params.first.sizeBytes;
  const hashMatch = params.first.sha256 === params.second.sha256;
  const localComparison = [
    `Comparing "${params.first.title}" (${params.first.sha256.slice(0, 12)}) vs "${params.second.title}" (${params.second.sha256.slice(0, 12)}).`,
    hashMatch
      ? 'SHA-256 digests are identical — byte-for-byte duplicate evidence.'
      : `SHA-256 digests differ (byte delta: ${sizeDelta >= 0 ? '+' : ''}${sizeDelta} bytes).`,
  ].join(' ');

  // Image comparison remains local in this phase; source approval for public OSIRIS material is not implemented.
  return {
    summary: localComparison,
    providerUsed: 'deterministic',
  };
}

export async function transcribeAudioClip(params: {
  base64Audio: string;
  mimeType: string;
}): Promise<{ transcript: string; providerUsed: AIProviderId }> {
  const ai = getGeminiClient();
  if (!ai) {
    throw new Error('Server audio transcription requires GEMINI_API_KEY; use browser local Web Speech recognition offline.');
  }
  const cleanB64 = params.base64Audio.replace(/^data:[^,]*;base64,/, '');
  reserveCloudCall('gemini');
  const response = await ai.models.generateContent({
    model: 'gemini-3.5-transcribe',
    contents: {
      parts: [
        { inlineData: { mimeType: params.mimeType || 'audio/webm', data: cleanB64 } },
        { text: 'Transcribe this spoken operator command accurately without adding extra commentary.' },
      ],
    },
  });
  return {
    transcript: (response.text || '').trim(),
    providerUsed: 'gemini',
  };
}
