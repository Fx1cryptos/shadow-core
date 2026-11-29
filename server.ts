import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import type {
  AIProviderId,
  AssessmentModuleId,
  BrainMessage,
  EvidenceItem,
  SecurityReport,
  SyncQueueItem,
  TargetScope,
  UserRole,
  ValidationStatus,
  WorkerJob,
} from './src/types/fx1.ts';
import { queryBrain } from './server/brain.ts';
import {
  cancelTask,
  enqueueTask,
  startBreathingSupervisor,
  stopBreathingSupervisor,
} from './server/breathing.ts';
import {
  analyzeVisualOrDocumentEvidence,
  compareVisualEvidence,
  transcribeAudioClip,
} from './server/eyes.ts';
import { buildSystemHealthSnapshot, checkInternetConnectivity } from './server/heart.ts';
import { authorizeAssessmentRequest, normalizeTargetHost } from './server/policy.ts';
import { executeAssessmentAdapter } from './server/scanners.ts';
import {
  authenticateOperatorCredentials,
  hashPassword,
  isAuthConfigured,
  requireAuth,
  signSessionToken,
  type AuthenticatedRequest,
} from './server/security.ts';
import {
  appendAuditLog,
  loadState,
  purgeExpiredRecords,
  readAuditLogs,
  updateState,
} from './server/store.ts';
import {
  generateKaliWorkerScript,
  registerWorker,
  requireWorkerAuth,
  revokeWorker,
  rotateWorkerToken,
  type WorkerAuthenticatedRequest,
} from './server/workers.ts';

const PORT = 3000;

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '10mb' }));

  // 1. Public Auth Status & First-Run Setup / Login
  app.get('/api/auth/status', (_req, res) => {
    const cfg = isAuthConfigured();
    res.json(cfg);
  });

  app.post('/api/auth/setup', (req, res) => {
    const cfg = isAuthConfigured();
    if (!cfg.needsSetup) {
      res.status(409).json({ error: 'Admin operator is already configured.' });
      return;
    }
    const username = typeof req.body?.username === 'string' ? req.body.username.trim() : 'operator';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (username.length < 2 || password.length < 8) {
      res.status(400).json({ error: 'Username (>=2 chars) and password (>=8 chars) are required.' });
      return;
    }

    const now = new Date().toISOString();
    const newAdmin = {
      id: crypto.randomUUID(),
      username: username.toLowerCase(),
      role: 'admin' as UserRole,
      passwordHash: hashPassword(password),
      createdAt: now,
      lastLoginAt: now,
    };

    updateState((draft) => {
      draft.operators.push(newAdmin);
    });

    appendAuditLog({
      actor: newAdmin.username,
      role: 'admin',
      action: 'auth:first_run_setup',
      outcome: 'success',
      detail: 'Initial admin operator claimed first-run setup.',
    });

    const userPublic = {
      id: newAdmin.id,
      username: newAdmin.username,
      role: newAdmin.role,
      createdAt: newAdmin.createdAt,
      lastLoginAt: newAdmin.lastLoginAt,
    };
    const { token, expiresAt } = signSessionToken(userPublic);
    res.json({ token, expiresAt, user: userPublic });
  });

  app.post('/api/auth/login', (req, res) => {
    const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!username || !password) {
      res.status(400).json({ error: 'Username and password are required.' });
      return;
    }
    const user = authenticateOperatorCredentials(username, password);
    if (!user) {
      appendAuditLog({
        actor: username,
        role: 'anonymous',
        action: 'auth:login',
        outcome: 'denied',
        detail: 'Invalid operator credentials.',
      });
      res.status(401).json({ error: 'Invalid credentials.' });
      return;
    }
    appendAuditLog({
      actor: user.username,
      role: user.role,
      action: 'auth:login',
      outcome: 'success',
      detail: 'Operator authenticated.',
    });
    const { token, expiresAt } = signSessionToken(user);
    res.json({ token, expiresAt, user });
  });

  app.get('/api/auth/me', requireAuth(), (req: AuthenticatedRequest, res) => {
    res.json({ user: req.operator });
  });

  // 2. Heart Health & Module Registry
  app.get('/api/health', async (req, res) => {
    const force = req.query.probe === '1';
    const snapshot = await buildSystemHealthSnapshot(force);
    res.json(snapshot);
  });

  // 3. Authorized Target Scopes
  app.get('/api/scopes', requireAuth(), (_req, res) => {
    const state = loadState();
    res.json({ scopes: state.scopes });
  });

  app.post('/api/scopes', requireAuth(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const targetRaw = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
    const authorizationRef =
      typeof req.body?.authorizationRef === 'string' ? req.body.authorizationRef.trim() : '';
    const ownerContact =
      typeof req.body?.ownerContact === 'string' ? req.body.ownerContact.trim() : '';
    const validDays = Number(req.body?.validDays || 30);
    const rateLimitPerMinute = Math.max(1, Math.min(60, Number(req.body?.rateLimitPerMinute || 10)));
    const allowedModules = Array.isArray(req.body?.allowedModules)
      ? (req.body.allowedModules as AssessmentModuleId[])
      : (['dns_intel', 'http_headers', 'email_sec', 'ip_intel', 'nmap_import'] as AssessmentModuleId[]);
    const permittedPorts = Array.isArray(req.body?.permittedPorts)
      ? req.body.permittedPorts.map((p: unknown) => Number(p)).filter((p: number) => p > 0 && p <= 65535)
      : [80, 443];

    if (!name || !targetRaw || !authorizationRef) {
      res.status(400).json({ error: 'Scope name, target host, and authorization reference are required.' });
      return;
    }

    let normalizedTarget = targetRaw;
    try {
      normalizedTarget = normalizeTargetHost(targetRaw).host;
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid target host' });
      return;
    }

    const scope: TargetScope = {
      id: crypto.randomUUID(),
      name,
      target: normalizedTarget,
      authorizationRef,
      ownerContact,
      approved: req.operator?.role === 'admin' ? Boolean(req.body?.approved ?? true) : false,
      allowedModules,
      permittedPorts,
      rateLimitPerMinute,
      validUntil: new Date(Date.now() + Math.max(1, validDays) * 86400_000).toISOString(),
      createdAt: new Date().toISOString(),
      createdBy: req.operator?.username || 'operator',
    };

    updateState((draft) => {
      draft.scopes.unshift(scope);
    });

    appendAuditLog({
      actor: req.operator?.username || 'operator',
      role: req.operator?.role || 'analyst',
      action: 'scope:create',
      target: scope.target,
      outcome: 'success',
      detail: `Created scope "${scope.name}" (approved=${scope.approved}, ref=${scope.authorizationRef}).`,
    });

    res.status(201).json({ scope });
  });

  app.patch('/api/scopes/:id/approve', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    const approved = Boolean(req.body?.approved);
    let updated: TargetScope | null = null;
    updateState((draft) => {
      const s = draft.scopes.find((item) => item.id === req.params.id);
      if (s) {
        s.approved = approved;
        updated = s;
      }
    });
    if (!updated) {
      res.status(404).json({ error: 'Target scope not found.' });
      return;
    }
    appendAuditLog({
      actor: req.operator?.username || 'admin',
      role: 'admin',
      action: 'scope:approval',
      target: (updated as TargetScope).target,
      outcome: 'success',
      detail: `Set scope approval to ${approved}.`,
    });
    res.json({ scope: updated });
  });

  // 4. Cybersecurity Assessments (Authorized + Policy Gated)
  app.get('/api/assessments', requireAuth(), (_req, res) => {
    const state = loadState();
    res.json({ assessments: state.assessments });
  });

  app.post('/api/assessments/run', requireAuth(['admin', 'analyst']), async (req: AuthenticatedRequest, res) => {
    const scopeId = typeof req.body?.scopeId === 'string' ? req.body.scopeId : '';
    const target = typeof req.body?.target === 'string' ? req.body.target : '';
    const moduleId = req.body?.moduleId as AssessmentModuleId;
    const nmapContent = typeof req.body?.nmapContent === 'string' ? req.body.nmapContent : undefined;
    const queueIfOffline = Boolean(req.body?.queueIfOffline);

    const authz = authorizeAssessmentRequest({
      scopeId,
      target,
      moduleId,
      actor: req.operator?.username || 'operator',
      role: req.operator?.role || 'analyst',
    });

    if (!authz.allowed) {
      res.status(403).json({ error: authz.reason || 'Assessment denied by policy engine.' });
      return;
    }

    const internetConnected = await checkInternetConnectivity(false);
    if (!internetConnected && moduleId !== 'nmap_import') {
      if (queueIfOffline) {
        const queued = enqueueTask({
          idempotencyKey: `assess:${scopeId}:${moduleId}:${authz.normalizedHost}:${Math.floor(Date.now() / 60000)}`,
          kind: 'assessment',
          title: `${moduleId} on ${authz.normalizedHost}`,
          payload: {
            scopeId,
            target: authz.normalizedHost,
            moduleId,
            executedBy: req.operator?.username || 'operator',
          },
        });
        res.status(202).json({
          queued: true,
          task: queued.task,
          message: 'Offline mode active: network assessment queued in Breathing supervisor for execution upon reconnection.',
        });
        return;
      }
      res.status(503).json({
        error: 'System is offline. Queue the task in Breathing or use local Nmap import.',
      });
      return;
    }

    try {
      const record = await executeAssessmentAdapter({
        scopeId,
        target: target || authz.normalizedHost || '',
        moduleId,
        executedBy: req.operator?.username || 'operator',
        nmapContent,
      });

      updateState((draft) => {
        draft.assessments.unshift(record);
      });

      res.status(201).json({ assessment: record });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Assessment execution failed.',
      });
    }
  });

  app.patch(
    '/api/assessments/:assessmentId/findings/:findingId',
    requireAuth(['admin', 'analyst']),
    (req: AuthenticatedRequest, res) => {
      const status = req.body?.validationStatus as ValidationStatus;
      if (!['verified', 'unverified', 'false_positive', 'remediated'].includes(status)) {
        res.status(400).json({ error: 'Invalid validation status.' });
        return;
      }
      let found = false;
      updateState((draft) => {
        const assessment = draft.assessments.find((a) => a.id === req.params.assessmentId);
        const finding = assessment?.findings.find((f) => f.id === req.params.findingId);
        if (finding) {
          finding.validationStatus = status;
          found = true;
        }
      });
      if (!found) {
        res.status(404).json({ error: 'Finding not found.' });
        return;
      }
      appendAuditLog({
        actor: req.operator?.username || 'operator',
        role: req.operator?.role || 'analyst',
        action: 'finding:validate',
        target: req.params.findingId,
        outcome: 'success',
        detail: `Marked finding validationStatus=${status}.`,
      });
      res.json({ ok: true });
    }
  );

  // 5. Eyes — Visual & Document Perception + Evidence Management
  app.get('/api/evidence', requireAuth(), (_req, res) => {
    const state = loadState();
    res.json({ evidence: state.evidence });
  });

  app.post('/api/eyes/analyze', requireAuth(['admin', 'analyst']), async (req: AuthenticatedRequest, res) => {
    try {
      const internetConnected = await checkInternetConnectivity(false);
      const item = await analyzeVisualOrDocumentEvidence({
        title: String(req.body?.title || 'Visual Evidence'),
        kind: (req.body?.kind as EvidenceItem['kind']) || 'screenshot',
        mimeType: String(req.body?.mimeType || 'image/png'),
        base64Data: typeof req.body?.base64Data === 'string' ? req.body.base64Data : undefined,
        textContent: typeof req.body?.textContent === 'string' ? req.body.textContent : undefined,
        prompt: typeof req.body?.prompt === 'string' ? req.body.prompt : undefined,
        useCloudVision: Boolean(req.body?.useCloudVision),
        internetConnected,
        scopeId: typeof req.body?.scopeId === 'string' ? req.body.scopeId : undefined,
        createdBy: req.operator?.username || 'operator',
      });

      updateState((draft) => {
        draft.evidence.unshift(item);
      });

      appendAuditLog({
        actor: req.operator?.username || 'operator',
        role: req.operator?.role || 'analyst',
        action: 'eyes:analyze',
        target: item.title,
        outcome: 'success',
        detail: `Analyzed ${item.kind} (${item.mimeType}, sha256:${item.sha256.slice(0, 12)}, provider=${item.providerUsed}).`,
      });

      res.status(201).json({ evidence: item });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Visual analysis failed' });
    }
  });

  app.post('/api/eyes/compare', requireAuth(['admin', 'analyst']), async (req: AuthenticatedRequest, res) => {
    const state = loadState();
    const first = state.evidence.find((e) => e.id === req.body?.firstId);
    const second = state.evidence.find((e) => e.id === req.body?.secondId);
    if (!first || !second) {
      res.status(404).json({ error: 'Both evidence items must exist to compare.' });
      return;
    }
    const internetConnected = await checkInternetConnectivity(false);
    const comparison = await compareVisualEvidence({
      first,
      second,
      internetConnected,
      useCloudVision: Boolean(req.body?.useCloudVision),
    });
    res.json(comparison);
  });

  app.patch('/api/evidence/:id/validate', requireAuth(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
    const status = req.body?.validationStatus as ValidationStatus;
    if (!['verified', 'unverified', 'false_positive', 'remediated'].includes(status)) {
      res.status(400).json({ error: 'Invalid validation status.' });
      return;
    }
    let updated: EvidenceItem | null = null;
    updateState((draft) => {
      const ev = draft.evidence.find((e) => e.id === req.params.id);
      if (ev) {
        ev.validationStatus = status;
        updated = ev;
      }
    });
    if (!updated) {
      res.status(404).json({ error: 'Evidence item not found.' });
      return;
    }
    res.json({ evidence: updated });
  });

  // 6. Ears — Optional Server Transcription Fallback
  app.post('/api/ears/transcribe', requireAuth(['admin', 'analyst']), async (req, res) => {
    const internetConnected = await checkInternetConnectivity(false);
    if (!internetConnected) {
      res.status(503).json({ error: 'Offline mode active; use local browser speech recognition.' });
      return;
    }
    try {
      const result = await transcribeAudioClip({
        base64Audio: String(req.body?.base64Audio || ''),
        mimeType: String(req.body?.mimeType || 'audio/webm'),
      });
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Transcription failed' });
    }
  });

  // 7. Brain — Multi-Provider Intelligence Core
  app.get('/api/brain/messages', requireAuth(), (_req, res) => {
    const state = loadState();
    res.json({ messages: state.brainMessages });
  });

  app.post('/api/brain/query', requireAuth(['admin', 'analyst']), async (req: AuthenticatedRequest, res) => {
    const prompt = typeof req.body?.prompt === 'string' ? req.body.prompt.trim() : '';
    if (!prompt) {
      res.status(400).json({ error: 'Prompt is required.' });
      return;
    }

    const userMsg: BrainMessage = {
      id: crypto.randomUUID(),
      role: 'user',
      content: prompt,
      contextEvidenceIds: Array.isArray(req.body?.contextEvidenceIds) ? req.body.contextEvidenceIds : undefined,
      createdAt: new Date().toISOString(),
    };

    const internetConnected = await checkInternetConnectivity(false);
    const reply = await queryBrain({
      prompt,
      preferredProvider: req.body?.preferredProvider as AIProviderId | undefined,
      internetConnected,
      contextEvidenceIds: userMsg.contextEvidenceIds,
    });

    const brainMsg: BrainMessage = {
      id: crypto.randomUUID(),
      role: 'brain',
      createdAt: new Date().toISOString(),
      ...reply,
    };

    updateState((draft) => {
      draft.brainMessages.push(userMsg, brainMsg);
      if (draft.brainMessages.length > 100) {
        draft.brainMessages = draft.brainMessages.slice(-100);
      }
    });

    appendAuditLog({
      actor: req.operator?.username || 'operator',
      role: req.operator?.role || 'analyst',
      action: 'brain:query',
      outcome: 'success',
      detail: `Provider=${brainMsg.providerUsed} offlineFallback=${Boolean(brainMsg.offlineFallback)}`,
    });

    res.json({ userMessage: userMsg, brainMessage: brainMsg });
  });

  // 8. Security Reports
  app.get('/api/reports', requireAuth(), (_req, res) => {
    const state = loadState();
    res.json({ reports: state.reports });
  });

  app.post('/api/reports/generate', requireAuth(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
    const scopeId = typeof req.body?.scopeId === 'string' ? req.body.scopeId : '';
    const state = loadState();
    const scope = state.scopes.find((s) => s.id === scopeId);
    if (!scope) {
      res.status(404).json({ error: 'Select an authorized Target Scope to generate a report.' });
      return;
    }

    const scopeAssessments = state.assessments.filter((a) => a.scopeId === scope.id);
    const scopeEvidence = state.evidence.filter((e) => e.scopeId === scope.id);

    const verifiedFindings = scopeAssessments.flatMap((a) =>
      a.findings.filter((f) => f.validationStatus === 'verified')
    );
    const unverifiedFindings = scopeAssessments.flatMap((a) =>
      a.findings.filter((f) => f.validationStatus === 'unverified')
    );

    const executiveSummary = `Security assessment report for ${scope.target} (Authorization Ref: ${scope.authorizationRef}). Analyzed ${scopeAssessments.length} assessment run(s) and ${scopeEvidence.length} evidence item(s): ${verifiedFindings.length} verified finding(s) and ${unverifiedFindings.length} unverified item(s) pending review.`;

    const mdLines = [
      `# FX1 Security Assessment Report — ${scope.name}`,
      '',
      `- **Target**: \`${scope.target}\``,
      `- **Authorization Reference**: \`${scope.authorizationRef}\``,
      `- **Generated At**: ${new Date().toISOString()}`,
      `- **Generated By**: ${req.operator?.username || 'operator'}`,
      '',
      '## Executive Summary',
      executiveSummary,
      '',
      `## Verified Findings (${verifiedFindings.length})`,
      ...(verifiedFindings.length > 0
        ? verifiedFindings.map(
            (f) =>
              `### [${f.severity.toUpperCase()}] ${f.title}\n- **Category**: ${f.category}\n- **Details**: ${f.description}\n- **Remediation**: ${f.remediation}\n`
          )
        : ['No verified findings recorded for this scope.\n']),
      `## Unverified Evidence & Imported Items (${unverifiedFindings.length})`,
      ...(unverifiedFindings.length > 0
        ? unverifiedFindings.map(
            (f) =>
              `- **[UNVERIFIED / ${f.severity.toUpperCase()}] ${f.title}**: ${f.description}`
          )
        : ['None.']),
    ];

    const report: SecurityReport = {
      id: crypto.randomUUID(),
      title: `${scope.name} — Security Report`,
      scopeId: scope.id,
      target: scope.target,
      assessmentIds: scopeAssessments.map((a) => a.id),
      evidenceIds: scopeEvidence.map((e) => e.id),
      executiveSummary,
      markdownContent: mdLines.join('\n'),
      createdAt: new Date().toISOString(),
      createdBy: req.operator?.username || 'operator',
    };

    updateState((draft) => {
      draft.reports.unshift(report);
    });

    res.status(201).json({ report });
  });

  // 9. Breathing Task Queue & Offline Sync Reconciliation
  app.get('/api/queue', requireAuth(), (_req, res) => {
    const state = loadState();
    res.json({ tasks: state.tasks });
  });

  app.post('/api/queue/:id/cancel', requireAuth(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
    const ok = cancelTask(req.params.id, req.operator?.username || 'operator');
    if (!ok) {
      res.status(404).json({ error: 'Task not found or already finalized.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/sync/reconcile', requireAuth(['admin', 'analyst']), async (req: AuthenticatedRequest, res) => {
    const items = Array.isArray(req.body?.items) ? (req.body.items as SyncQueueItem[]) : [];
    const results: Array<{ clientMutationId: string; status: 'synced' | 'conflict' | 'failed'; detail?: string }> = [];

    for (const item of items) {
      const state = loadState();
      if (state.reconciledClientIds.includes(item.clientMutationId)) {
        results.push({ clientMutationId: item.clientMutationId, status: 'synced', detail: 'Already reconciled (deduplicated).' });
        continue;
      }
      try {
        if (item.kind === 'create_evidence') {
          const ev = await analyzeVisualOrDocumentEvidence({
            title: String(item.payload.title || 'Offline Evidence'),
            kind: (item.payload.kind as EvidenceItem['kind']) || 'document',
            mimeType: String(item.payload.mimeType || 'text/plain'),
            textContent: typeof item.payload.textContent === 'string' ? item.payload.textContent : undefined,
            base64Data: typeof item.payload.base64Data === 'string' ? item.payload.base64Data : undefined,
            useCloudVision: false,
            internetConnected: false,
            scopeId: typeof item.payload.scopeId === 'string' ? item.payload.scopeId : undefined,
            createdBy: req.operator?.username || 'offline-sync',
          });
          ev.createdAt = item.createdAt; // Preserve original timestamp
          updateState((draft) => {
            draft.evidence.unshift(ev);
            draft.reconciledClientIds.push(item.clientMutationId);
          });
          results.push({ clientMutationId: item.clientMutationId, status: 'synced' });
        } else if (item.kind === 'queue_assessment') {
          const authz = authorizeAssessmentRequest({
            scopeId: String(item.payload.scopeId || ''),
            target: String(item.payload.target || ''),
            moduleId: item.payload.moduleId as AssessmentModuleId,
            actor: req.operator?.username || 'offline-sync',
            role: req.operator?.role || 'analyst',
          });
          if (!authz.allowed) {
            results.push({ clientMutationId: item.clientMutationId, status: 'conflict', detail: authz.reason });
            continue;
          }
          enqueueTask({
            idempotencyKey: `sync:${item.clientMutationId}`,
            kind: 'assessment',
            title: `${item.payload.moduleId} on ${authz.normalizedHost}`,
            payload: {
              scopeId: item.payload.scopeId,
              target: authz.normalizedHost,
              moduleId: item.payload.moduleId,
              executedBy: req.operator?.username || 'offline-sync',
            },
          });
          updateState((draft) => {
            draft.reconciledClientIds.push(item.clientMutationId);
          });
          results.push({ clientMutationId: item.clientMutationId, status: 'synced' });
        } else {
          updateState((draft) => {
            draft.reconciledClientIds.push(item.clientMutationId);
          });
          results.push({ clientMutationId: item.clientMutationId, status: 'synced' });
        }
      } catch (err) {
        results.push({
          clientMutationId: item.clientMutationId,
          status: 'failed',
          detail: err instanceof Error ? err.message : 'Sync failed',
        });
      }
    }

    updateState((draft) => {
      draft.settings.lastSyncAt = new Date().toISOString();
      if (draft.reconciledClientIds.length > 500) {
        draft.reconciledClientIds = draft.reconciledClientIds.slice(-500);
      }
    });

    res.json({ results, syncedAt: new Date().toISOString() });
  });

  // 10. Local Worker Control Plane (Admin UI + Worker Outbound HTTPS Endpoints)
  app.get('/api/workers', requireAuth(), (_req, res) => {
    const state = loadState();
    const safeWorkers = state.workers.map(({ tokenHash: _omit, ...rest }) => rest);
    res.json({ workers: safeWorkers, jobs: state.workerJobs });
  });

  app.post('/api/workers/register', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const environment = typeof req.body?.environment === 'string' ? req.body.environment.trim() : 'Kali Linux WSL';
    const capabilities = Array.isArray(req.body?.capabilities) ? req.body.capabilities.map(String) : [];
    if (!name) {
      res.status(400).json({ error: 'Worker name is required.' });
      return;
    }
    const created = registerWorker({
      name,
      environment,
      capabilities,
      actor: req.operator?.username || 'admin',
    });
    res.status(201).json(created);
  });

  app.post('/api/workers/:id/rotate', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    const rawToken = rotateWorkerToken(req.params.id, req.operator?.username || 'admin');
    if (!rawToken) {
      res.status(404).json({ error: 'Worker not found or revoked.' });
      return;
    }
    res.json({ rawToken });
  });

  app.post('/api/workers/:id/revoke', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    const ok = revokeWorker(req.params.id, req.operator?.username || 'admin');
    if (!ok) {
      res.status(404).json({ error: 'Worker not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/workers/:id/jobs', requireAuth(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
    const state = loadState();
    const worker = state.workers.find((w) => w.id === req.params.id && w.status !== 'revoked');
    if (!worker) {
      res.status(404).json({ error: 'Active worker not found.' });
      return;
    }
    const scopeId = String(req.body?.scopeId || '');
    const target = String(req.body?.target || '');
    const adapter = req.body?.adapter as WorkerJob['adapter'];
    if (!['dns_lookup', 'http_headers', 'nmap_parse', 'tls_inspect'].includes(adapter)) {
      res.status(400).json({ error: 'Invalid worker adapter.' });
      return;
    }

    const mappedModule: AssessmentModuleId =
      adapter === 'dns_lookup' ? 'dns_intel' : adapter === 'http_headers' ? 'http_headers' : 'nmap_import';
    const authz = authorizeAssessmentRequest({
      scopeId,
      target,
      moduleId: mappedModule,
      actor: req.operator?.username || 'operator',
      role: req.operator?.role || 'analyst',
    });
    if (!authz.allowed) {
      res.status(403).json({ error: authz.reason });
      return;
    }

    const now = new Date().toISOString();
    const job: WorkerJob = {
      id: crypto.randomUUID(),
      workerId: worker.id,
      scopeId,
      target: authz.normalizedHost || target,
      adapter,
      params: {},
      status: 'queued',
      createdAt: now,
      updatedAt: now,
      createdBy: req.operator?.username || 'operator',
      timeoutSec: 30,
    };

    updateState((draft) => {
      draft.workerJobs.unshift(job);
    });
    res.status(201).json({ job });
  });

  app.get('/api/workers/script', requireAuth(), (req, res) => {
    const origin = `${req.protocol}://${req.get('host')}`;
    const script = generateKaliWorkerScript(origin);
    res.json({ script });
  });

  // Outbound HTTPS Worker Endpoints (authenticated by worker bearer token)
  app.post('/api/worker/heartbeat', requireWorkerAuth, (req: WorkerAuthenticatedRequest, res) => {
    const worker = req.worker!;
    const now = new Date().toISOString();
    updateState((draft) => {
      const target = draft.workers.find((w) => w.id === worker.id);
      if (target) {
        target.status = 'online';
        target.lastHeartbeatAt = now;
        target.hostname = typeof req.body?.hostname === 'string' ? req.body.hostname.slice(0, 120) : target.hostname;
        target.osInfo = typeof req.body?.osInfo === 'string' ? req.body.osInfo.slice(0, 120) : target.osInfo;
        if (Array.isArray(req.body?.installedTools)) {
          target.installedTools = req.body.installedTools.map(String).slice(0, 30);
        }
      }
    });
    res.json({ ok: true, serverTime: now });
  });

  app.get('/api/worker/jobs', requireWorkerAuth, (req: WorkerAuthenticatedRequest, res) => {
    const worker = req.worker!;
    const assigned: WorkerJob[] = [];
    updateState((draft) => {
      for (const job of draft.workerJobs) {
        if (job.workerId === worker.id && job.status === 'queued') {
          job.status = 'assigned';
          job.updatedAt = new Date().toISOString();
          assigned.push(job);
        }
      }
    });
    res.json({ jobs: assigned });
  });

  app.post('/api/worker/jobs/:jobId/result', requireWorkerAuth, (req: WorkerAuthenticatedRequest, res) => {
    const worker = req.worker!;
    let found = false;
    updateState((draft) => {
      const job = draft.workerJobs.find(
        (j) => j.id === req.params.jobId && j.workerId === worker.id
      );
      if (job) {
        job.status = req.body?.status === 'failed' ? 'failed' : 'completed';
        job.result = typeof req.body?.result === 'object' ? req.body.result : undefined;
        job.error = typeof req.body?.error === 'string' ? req.body.error : undefined;
        job.updatedAt = new Date().toISOString();
        found = true;
      }
    });
    if (!found) {
      res.status(404).json({ error: 'Assigned worker job not found.' });
      return;
    }
    res.json({ ok: true });
  });

  // 11. Settings, Operator Management & Audit Logs
  app.get('/api/audit', requireAuth(['admin', 'analyst']), (_req, res) => {
    res.json({ logs: readAuditLogs(120) });
  });

  app.get('/api/settings', requireAuth(), (_req, res) => {
    const state = loadState();
    const operators = state.operators.map(({ passwordHash: _omit, ...rest }) => rest);
    res.json({ settings: state.settings, operators });
  });

  app.patch('/api/settings', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    updateState((draft) => {
      if (typeof req.body?.airGapForced === 'boolean') {
        draft.settings.airGapForced = req.body.airGapForced;
      }
      if (typeof req.body?.ollamaBaseUrl === 'string' && req.body.ollamaBaseUrl.trim()) {
        draft.settings.ollamaBaseUrl = req.body.ollamaBaseUrl.trim();
      }
      if (typeof req.body?.ollamaModel === 'string' && req.body.ollamaModel.trim()) {
        draft.settings.ollamaModel = req.body.ollamaModel.trim();
      }
      if (typeof req.body?.dataRetentionDays === 'number') {
        draft.settings.dataRetentionDays = Math.max(1, Math.min(3650, req.body.dataRetentionDays));
      }
    });
    purgeExpiredRecords();
    appendAuditLog({
      actor: req.operator?.username || 'admin',
      role: 'admin',
      action: 'settings:update',
      outcome: 'success',
      detail: `Updated system settings (airGapForced=${loadState().settings.airGapForced}).`,
    });
    res.json({ settings: loadState().settings });
  });

  app.post('/api/settings/operators', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    const username = typeof req.body?.username === 'string' ? req.body.username.trim().toLowerCase() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const role = (req.body?.role as UserRole) || 'analyst';
    if (!username || password.length < 8 || !['admin', 'analyst', 'viewer'].includes(role)) {
      res.status(400).json({ error: 'Valid username, password (>=8 chars), and role are required.' });
      return;
    }
    const state = loadState();
    if (state.operators.some((o) => o.username === username)) {
      res.status(409).json({ error: 'Operator username already exists.' });
      return;
    }
    const created = {
      id: crypto.randomUUID(),
      username,
      role,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString(),
    };
    updateState((draft) => {
      draft.operators.push(created);
    });
    appendAuditLog({
      actor: req.operator?.username || 'admin',
      role: 'admin',
      action: 'operator:create',
      target: username,
      outcome: 'success',
      detail: `Created operator account with role=${role}.`,
    });
    res.status(201).json({
      operator: { id: created.id, username: created.username, role: created.role, createdAt: created.createdAt },
    });
  });

  // Start Breathing Supervisor
  startBreathingSupervisor();

  const httpServer = http.createServer(app);

  // Mount Vite Dev Middleware or Static Production Build
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ws: { server: httpServer },
        hmr: process.env.DISABLE_HMR === 'true' ? false : { server: httpServer },
        watch: process.env.DISABLE_HMR === 'true' ? null : undefined,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`[FX1] Living Intelligence Control Plane listening on http://0.0.0.0:${PORT}`);
  });

  const shutdown = () => {
    stopBreathingSupervisor();
    httpServer.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

startServer().catch((err) => {
  console.error('Failed to start FX1 server:', err);
  process.exit(1);
});
