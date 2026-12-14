import type { EvidenceDataClassification, EvidenceItem } from '../src/types/fx1.ts';

export function isPrivateCameraEvidence(evidence: EvidenceItem): boolean {
  return evidence.dataClassification === 'private_camera' ||
    Boolean(evidence.cameraSourceId || evidence.cameraSiteId) ||
    evidence.kind === 'camera_capture';
}

export function isRestrictedEvidence(evidence: EvidenceItem): boolean {
  return isPrivateCameraEvidence(evidence) || evidence.dataClassification === 'unclassified_visual' ||
    (!evidence.dataClassification && (evidence.mimeType.startsWith('image/') || Boolean(evidence.previewDataUrl)));
}

export function canSendVisualToCloud(params: {
  classification: EvidenceDataClassification;
  mimeType: string;
  hasBase64Data: boolean;
  kind: EvidenceItem['kind'];
}): boolean {
  return params.classification === 'user_upload' &&
    !params.mimeType.startsWith('image/') &&
    !params.hasBase64Data &&
    params.kind !== 'camera_capture';
}

export function filterEvidenceForBrainCloud(evidence: EvidenceItem[]): EvidenceItem[] {
  // Source provenance for submitted evidence text cannot be independently established here.
  void evidence;
  return [];
}

export function eyesAuditDetail(classification: EvidenceDataClassification, provider: string): string {
  return `Analyzed ${classification} evidence using provider ${provider}.`;
}
