export type OrganId = 'brain' | 'eyes' | 'ears' | 'heart' | 'breathing';

export type ModuleState =
  | 'ready'
  | 'active'
  | 'observing'
  | 'processing'
  | 'listening'
  | 'degraded'
  | 'offline'
  | 'permission_required'
  | 'error'
  | 'disabled';

export type ModuleHealth = 'healthy' | 'degraded' | 'unhealthy' | 'unknown';

export interface ModuleRegistration {
  id: string;
  organ?: OrganId;
  name: string;
  category: 'organ' | 'scanner' | 'worker' | 'storage';
  version: string;
  capabilities: string[];
  state: ModuleState;
  health: ModuleHealth;
  lastCheckedAt: string;
  lastError?: string | null;
  metrics?: Record<string, string | number | boolean>;
}

export type AIProviderId =
  | 'altare'
  | 'gemini'
  | 'openai'
  | 'anthropic'
  | 'cerebras'
  | 'groq'
  | 'openrouter'
  | 'llamacpp'
  | 'ollama'
  | 'deterministic';

export interface ProviderStatus {
  id: AIProviderId;
  name: string;
  kind: 'cloud' | 'local' | 'deterministic';
  configured: boolean;
  availability: 'verified' | 'unverified' | 'unavailable';
  reachable: boolean;
  activeModel: string;
  note: string;
}

export type UserRole = 'admin' | 'analyst' | 'viewer';

export interface OperatorUser {
  id: string;
  username: string;
  role: UserRole;
  createdAt: string;
  lastLoginAt?: string;
  authorizedSites?: string[];
}

export type EvidenceDataClassification =
  | 'private_camera'
  | 'public_osiris'
  | 'user_upload'
  | 'unclassified_visual';

export interface PrivateCameraSite {
  id: string;
  name: string;
  status: 'pending' | 'approved' | 'rejected';
  createdAt: string;
  createdBy: string;
  reviewedAt?: string;
  reviewedBy?: string;
}

export interface CameraSiteGrantEvent {
  id: string;
  operatorId: string;
  siteId: string;
  status: 'pending' | 'active' | 'rejected' | 'revoked';
  createdAt: string;
  createdBy: string;
  source: 'legacy_migration' | 'administrator';
}

export interface PrivateCameraRegistration {
  id: string;
  name: string;
  siteId: string;
  classification: 'private_camera';
  accessScope: 'authorized_sites';
  enabled: boolean;
  createdAt: string;
  createdBy: string;
}

export interface AuthSession {
  token: string;
  user: OperatorUser;
  expiresAt: string;
}

export type AssessmentModuleId =
  | 'dns_intel'
  | 'http_headers'
  | 'email_sec'
  | 'nmap_import'
  | 'ip_intel';

export interface TargetScope {
  id: string;
  /** Trusted server assignment for signed Brain requests; omitted for legacy/local scopes. */
  accountId?: string;
  name: string;
  target: string;
  authorizationRef: string;
  ownerContact: string;
  approved: boolean;
  allowedModules: AssessmentModuleId[];
  permittedPorts: number[];
  rateLimitPerMinute: number;
  validUntil: string;
  createdAt: string;
  createdBy: string;
}

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type ValidationStatus = 'verified' | 'unverified' | 'false_positive' | 'remediated';

export interface AssessmentFinding {
  id: string;
  title: string;
  severity: FindingSeverity;
  category: string;
  description: string;
  evidenceRef?: string;
  remediation: string;
  validationStatus: ValidationStatus;
}

export interface AssessmentRecord {
  id: string;
  scopeId: string;
  target: string;
  moduleId: AssessmentModuleId;
  status: 'completed' | 'failed' | 'queued';
  executedBy: string;
  source: 'local_engine' | 'kali_worker' | 'imported';
  startedAt: string;
  completedAt: string;
  durationMs: number;
  summary: string;
  rawOutput: Record<string, unknown>;
  findings: AssessmentFinding[];
  provenanceHash: string;
}

export interface EvidenceItem {
  id: string;
  title: string;
  kind: 'screenshot' | 'document' | 'nmap_output' | 'assessment_artifact' | 'camera_capture';
  dataClassification?: EvidenceDataClassification;
  cameraSourceId?: string;
  cameraSiteId?: string;
  mimeType: string;
  sha256: string;
  sizeBytes: number;
  scopeId?: string;
  validationStatus: ValidationStatus;
  extractedIndicators: {
    ips: string[];
    domains: string[];
    cves: string[];
    ports: string[];
    headers: string[];
  };
  localSummary: string;
  aiAnalysis?: string;
  providerUsed?: AIProviderId;
  previewDataUrl?: string;
  createdAt: string;
  createdBy: string;
}

export interface SecurityReport {
  id: string;
  title: string;
  scopeId: string;
  target: string;
  assessmentIds: string[];
  evidenceIds: string[];
  executiveSummary: string;
  markdownContent: string;
  createdAt: string;
  createdBy: string;
}

export interface BrainActionProposal {
  id: string;
  label: string;
  moduleId: AssessmentModuleId;
  target: string;
  scopeId?: string;
  rationale: string;
  requiresApproval: true;
  approved?: boolean;
}

export interface BrainMessage {
  id: string;
  ownerOperatorId?: string;
  ownerAccountId?: string;
  role: 'user' | 'brain';
  content: string;
  providerUsed?: AIProviderId;
  modelUsed?: string;
  offlineFallback?: boolean;
  inconsistencies?: string[];
  nextSteps?: string[];
  proposals?: BrainActionProposal[];
  contextEvidenceIds?: string[];
  createdAt: string;
}

export interface WorkerRecord {
  id: string;
  name: string;
  environment: string;
  status: 'online' | 'stale' | 'offline' | 'revoked';
  capabilities: string[];
  installedTools: string[];
  hostname?: string;
  osInfo?: string;
  lastHeartbeatAt?: string;
  createdAt: string;
  revokedAt?: string;
}

export interface WorkerJob {
  id: string;
  workerId: string;
  scopeId: string;
  target: string;
  adapter: 'dns_lookup' | 'http_headers' | 'nmap_parse' | 'tls_inspect';
  params: Record<string, unknown>;
  status: 'queued' | 'assigned' | 'running' | 'completed' | 'failed' | 'cancelled';
  createdAt: string;
  updatedAt: string;
  createdBy: string;
  timeoutSec: number;
  result?: Record<string, unknown>;
  error?: string;
}

export interface QueuedTask {
  id: string;
  authorization?: { operatorId: string; sessionId: string };
  claim?: { id: string; expiresAt: number };
  idempotencyKey: string;
  kind: 'assessment' | 'brain_digest' | 'worker_dispatch' | 'sync_reconcile';
  title: string;
  payload: Record<string, unknown>;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
  attempts: number;
  maxAttempts: number;
  createdAt: string;
  updatedAt: string;
  lastError?: string;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  actor: string;
  role: string;
  actorType?: 'human' | 'service' | 'system';
  serviceId?: string;
  serviceKeyId?: string;
  initiatedByOperatorId?: string;
  action: string;
  target?: string;
  outcome: 'allowed' | 'denied' | 'success' | 'error';
  detail: string;
}

export interface SystemHealthSnapshot {
  heartbeatCount: number;
  lastHeartbeatAt: string;
  uptimeSeconds: number;
  supervisorRunning: boolean;
  supervisorIntervalMs: number;
  internetConnected: boolean;
  airGapForced: boolean;
  lastSyncAt: string | null;
  storageHealthy: boolean;
  storageBytes: number;
  pendingTaskCount: number;
  activeWorkerCount: number;
  providers: ProviderStatus[];
  modules: ModuleRegistration[];
  ollamaBaseUrl: string;
  dataRetentionDays: number;
}

export interface SyncQueueItem {
  clientMutationId: string;
  kind: 'create_evidence' | 'create_scope' | 'queue_assessment' | 'brain_note';
  payload: Record<string, unknown>;
  createdAt: string;
  status: 'pending' | 'synced' | 'conflict' | 'failed';
  error?: string;
}

export type MindMemoryStatus = 'proposed' | 'approved' | 'rejected' | 'revoked';

export interface MindMemory {
  id: string;
  ownerOperatorId: string;
  ownerAccountId?: string;
  title: string;
  content: string;
  category: string;
  source: 'owner_entry' | 'owner_correction';
  sourceName: string;
  sourceSha256: string;
  confidence: number;
  status: MindMemoryStatus;
  version: number;
  supersedesId?: string;
  createdByDeviceId?: string;
  reviewedByOperatorId?: string;
  reviewedAt?: string;
  deletedAt?: string;
  createdAt: string;
  updatedAt: string;
}
