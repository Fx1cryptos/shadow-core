import 'dotenv/config';
import { registerInvestigations } from './server/investigations.ts';
import { registerCommandCentre } from './server/commandCentre.ts';
import { requireHeart, receiveRevocation } from './server/ownerHeart.ts';
import { registerEngineCapabilities } from './server/engineCapabilities.ts';
import { shadowToolsRouter } from './server/shadowTools/routes.ts';
import { emailOsintRouter } from './server/emailOsint/routes.ts';
import { openInvestigationMind } from './server/emailOsint/mind.ts';
import { registerOwnerApprovals } from './server/ownerApproval.ts';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { isIP } from 'node:net';
import path from 'node:path';
import express, { type Request, type Response, type NextFunction } from 'express';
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
  PrivateCameraRegistration,
} from './src/types/fx1.ts';
import { queryBrain } from './server/brain.ts';
import { mindMemoryToApprovedKnowledge } from './server/mindBrainContext.ts';
import { workstationBrainEvidence, visibleBrainHistory } from './server/brainHistory.ts';
import { publicQueuedTask } from './server/queuedAuthorization.ts';
import { QueueCapacityError } from './server/queueClaims.ts';
import {
  createLearningRecord,
  isNeonUnavailable,
  LearningRequestError,
  loadLearningSnapshot,
  revokeDevice,
  reviewLearningRecord,
  deleteLearningRecord,
  submitFeedback,
  type DeviceCredential,
  type LearningKind,
  type ApprovedKnowledge,
} from './server/learning.ts';
import { withAccountTransaction, assertValidFx1AccountId, beginNeonDrain, checkNeonConnection, closeNeonPool } from './server/neonStore.ts';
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
import { registerAssessmentRoute } from './server/assessmentRoute.ts';
import { applyHttpSecurityHeaders } from './server/httpSecurity.ts';
import { bootstrapInitialAdmin } from './server/adminBootstrap.ts';
import { eyesAuditDetail, isRestrictedEvidence } from './server/evidencePrivacy.ts';
import {
  authorizePrivateCamera,
  canAccessEvidence,
  filterAccessibleEvidence,
  grantOperatorSites,
  listAuthorizedPrivateCameras,
  listPrivateCameraSites,
  normalizeAuthorizedSites,
  registerPrivateCamera,
  registerPrivateCameraSite,
  decidePrivateCameraSite,
  rejectPendingOperatorSiteGrant,
  setPrivateCameraEnabled,
} from './server/cameraAuthorization.ts';
import {
  authenticateOperatorCredentials,
  clearAuthAttempts,
  consumeAuthAttempt,
  hashPassword,
  isAuthConfigured,
  requireAuth,
  revokeOperatorSessions,
  revokeSessionToken,
  signSessionToken,
  verifySessionToken,
  type AuthenticatedRequest,
} from './server/security.ts';
import { resolveStartupConfig, RestoreAuthorizationHoldError } from './server/startupConfig.ts';
import { earsConsentManager, InvalidAudioPayloadError, verifyAudioConsent } from './server/earsConsent.ts';
import {
  acquireSingleProcessLock,
  DATA_DIR,
  PersistentStateLockError,
  appendAuditLog,
  correctMindMemory,
  createMindMemory,
  getApprovedMindMemories,
  getMindMemoryById,
  getMindStatus,
  listMindMemories,
  loadState,
  PersistentStateError,
  purgeExpiredRecords,
  readAuditLogs,
  reviewMindMemoryAsAdmin,
  revokeMindMemoryAsAdmin,
  updateState,
} from './server/store.ts';
import {
  requireWorkerAuth,
  revokeWorker,
  type WorkerAuthenticatedRequest,
} from './server/workers.ts';
import {
  requireServiceAuth,
  revokeWhiteHackerKey,
  revokeWhiteHackerService,
  type AuthenticatedServiceRequest,
} from './server/serviceAuth.ts';
import { registerWhiteHackerBrainRoute } from './server/whiteHackerBrainRoute.ts';
import { validateOllamaBaseUrl } from './server/brainProviders.ts';
import { registerProbes } from './server/probes.ts';
import { createApplicationWork } from './server/applicationWork.ts';

function servicePayload(req: AuthenticatedServiceRequest): Record<string, unknown> {
  return typeof req.body === 'object' && req.body !== null && !Array.isArray(req.body)
    ? req.body as Record<string, unknown>
    : {};
}

function serviceDeviceCredential(body: Record<string, unknown>, req: AuthenticatedServiceRequest): DeviceCredential {
  return {
    recheck: req.recheckOwner,
    accountId: typeof body.accountId === 'string' ? body.accountId : '',
    deviceId: typeof body.deviceId === 'string' ? body.deviceId : '',
    deviceToken: typeof body.deviceToken === 'string' ? body.deviceToken : '',
  };
}

function sendLearningError(res: Response, error: unknown): void {
  if (error instanceof LearningRequestError) {
    res.status(error.status).json({ error: error.message });
    return;
  }
  if (isNeonUnavailable(error)) {
    res.status(503).json({ error: 'Neon learning storage is not configured or available.' });
    return;
  }
  console.error('SHADOWCORE learning request failed; private details withheld.');
  res.status(503).json({ error: 'Learning service is temporarily unavailable.' });
}

async function respondLearning<T>(
  res: Response,
  operation: () => Promise<T>,
  statusCode = 200,
): Promise<void> {
  try {
    const result = await operation();
    res.status(statusCode).json(result);
  } catch (error) {
    sendLearningError(res, error);
  }
}

function stringField(body: Record<string, unknown>, field: string): string {
  return typeof body[field] === 'string' ? body[field] as string : '';
}

function numberField(body: Record<string, unknown>, field: string): number {
  return typeof body[field] === 'number' ? body[field] as number : Number.NaN;
}

function createLearningInput(
  body: Record<string, unknown>,
  kind: LearningKind,
): {
  kind: LearningKind;
  title: string;
  content: string;
  sourceName: string;
  uploaded: boolean;
  confidence: number;
  category?: string;
  supersedesId?: string;
} {
  return {
    kind,
    title: stringField(body, 'title'),
    content: stringField(body, 'content'),
    sourceName: stringField(body, 'sourceName'),
    uploaded: body.uploaded === true,
    confidence: numberField(body, 'confidence'),
    ...(typeof body.category === 'string' ? { category: body.category } : {}),
    ...(typeof body.supersedesId === 'string' ? { supersedesId: body.supersedesId } : {}),
  };
}

function isLoopbackAddress(address: string | undefined): boolean {
  if (address === '::1') return true;
  const normalized = address?.startsWith('::ffff:') ? address.slice('::ffff:'.length) : address;
  return Boolean(normalized && isIP(normalized) === 4 && Number(normalized.split('.')[0]) === 127);
}

async function startServer() {
  const { mode: startupMode, host, port } = resolveStartupConfig(process.argv.slice(2), process.env);
  if (startupMode === 'development') process.env.NODE_ENV = 'development';
  const scopeAccountId = process.env.FX1_WORKSTATION_ACCOUNT_ID;
  if (scopeAccountId !== undefined) assertValidFx1AccountId(scopeAccountId);
  const releaseProcessLock = acquireSingleProcessLock();
  let lockReleaseResult: boolean | undefined;
  function releaseOwnedLock(): boolean {
    if (lockReleaseResult !== undefined) return lockReleaseResult;
    try {
      releaseProcessLock();
      return lockReleaseResult = true;
    } catch {
      console.error('Failed to release the SHADOWCORE persistent-state lock; manual recovery is required.');
      return lockReleaseResult = false;
    }
  }
  process.once('exit', releaseOwnedLock);
  // Detect damaged or unreadable persisted state before the process can listen.
  loadState();
  const app = express();
  const applicationWork = createApplicationWork();
  const track = applicationWork.track;
  app.disable('x-powered-by');
  const trustedProxies = (process.env.FX1_TRUSTED_PROXY || '').split(',').map((value) => value.trim()).filter(Boolean);
  if (trustedProxies.length) app.set('trust proxy', trustedProxies);
  const probes = registerProbes(app);
  app.use(applyHttpSecurityHeaders);
  app.use(probes.gate);
  if (startupMode === 'production') {
    // Probes are registered above. No independent browser login or provisioning surface.
    app.use((req, res, next) => {
      if (req.path.startsWith('/api/integrations/white-hacker/v1/')) return next();
      res.status(404).end();
    });
  }
  const emailMind = startupMode === 'development'
    ? openInvestigationMind(path.join(DATA_DIR, 'emailosint.sqlite'))
    : undefined;
  if (emailMind) {
    app.use('/api/emailosint', emailOsintRouter({ mind: emailMind, track, workstationAccount: scopeAccountId }));
  }
  if (startupMode === 'development') {
    app.use('/api/shadowtools', shadowToolsRouter({ track, workstationAccount: scopeAccountId }));
  }
  app.use(express.json({
    limit: '10mb',
    verify: (req, _res, buffer) => {
      (req as AuthenticatedServiceRequest).rawBody = Buffer.from(buffer);
    },
  }));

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
    const attemptKey = req.ip || req.socket.remoteAddress || 'unknown';
    if (!consumeAuthAttempt(attemptKey)) {
      res.setHeader('Retry-After', '900');
      res.status(429).json({ error: 'Too many authentication attempts. Try again later.' });
      return;
    }
    if (!req.secure && !(process.env.NODE_ENV === 'development' && isLoopbackAddress(req.socket.remoteAddress))) {
      res.status(426).json({ error: 'Secure transport is required for administrator bootstrap.' });
      return;
    }
    const result = bootstrapInitialAdmin(req.body || {});
    if (result.status !== 201) {
      res.status(result.status).json({ error: result.error });
      return;
    }
    clearAuthAttempts(attemptKey);

    appendAuditLog({
      actor: result.user.username,
      role: 'admin',
      action: 'auth:first_run_setup',
      outcome: 'success',
      detail: 'Initial admin operator claimed first-run setup.',
    });

    const { token, expiresAt } = signSessionToken(result.user);
    res.json({ token, expiresAt, user: result.user });
  });

  app.post('/api/auth/login', (req, res) => {
    const attemptKey = req.ip || req.socket.remoteAddress || 'unknown';
    if (!consumeAuthAttempt(attemptKey)) {
      res.setHeader('Retry-After', '900');
      res.status(429).json({ error: 'Too many authentication attempts. Try again later.' });
      return;
    }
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
    clearAuthAttempts(attemptKey);
    const { token, expiresAt } = signSessionToken(user);
    res.json({ token, expiresAt, user });
  });

  app.get('/api/auth/me', requireAuth(), (req: AuthenticatedRequest, res) => {
    res.json({ user: req.operator });
  });

  app.post('/api/auth/logout', requireAuth(), (req: AuthenticatedRequest, res) => {
    const token = req.headers.authorization!.slice(7).trim();
    revokeSessionToken(token);
    appendAuditLog({ actor: req.operator!.username, role: req.operator!.role, action: 'auth:logout', outcome: 'success', detail: 'Current session revoked.' });
    res.json({ ok: true });
  });

  // 2. Heart Health & Module Registry
  app.get('/api/health', requireAuth(), track(async (req, res, next) => {
    try {
      res.set('Cache-Control', 'no-store').json(await buildSystemHealthSnapshot(req.query.probe === '1'));
    } catch (error) {
      next(error);
    }
  }));

  app.get(
    '/api/integrations/white-hacker/v1/auth/verify',
    requireHeart('service:verify'),
    (req: AuthenticatedServiceRequest, res) => {
      res.json({
        authenticated: true,
        serviceId: req.service!.id,
        keyId: req.service!.keyId,
        permissions: req.service!.permissions,
      });
    }
  );

  app.get(
    '/api/integrations/white-hacker/v1/status',
    requireServiceAuth('service:status:read'),
    (req: AuthenticatedServiceRequest, res) => {
      res.json({
        serviceId: req.service!.id,
        status: 'available',
        checkedAt: new Date().toISOString(),
      });
    }
  );

  app.get(
    '/api/integrations/white-hacker/v1/learning/status',
    requireServiceAuth('service:status:read'),
    track(async (_req: AuthenticatedServiceRequest, res) => {
      const storage = await checkNeonConnection();
      res.json({
        serviceId: 'white-hacker',
        learningStorage: storage.state,
        checkedAt: new Date().toISOString(),
      });
    })
  );

  app.post(
    '/api/integrations/white-hacker/v1/learning/read',
    requireHeart('learning:read'),
    track(async (req: AuthenticatedServiceRequest, res) => {
      const body = servicePayload(req);
      await respondLearning(res, () => loadLearningSnapshot(serviceDeviceCredential(body, req)));
    })
  );

  app.post(
    '/api/integrations/white-hacker/v1/learning/devices/register',
    requireServiceAuth('devices:manage'),
    (req: AuthenticatedServiceRequest, res) => {
      appendAuditLog({
        actor: req.service!.id, role: 'service', actorType: 'service', serviceId: req.service!.id,
        serviceKeyId: req.service!.keyId, action: 'device:enrollment', outcome: 'denied',
        detail: 'Independent account approval is unavailable.',
      });
      res.set('Cache-Control', 'no-store').status(403).json({ error: 'Device enrollment requires independent account approval.' });
    }
  );

  app.post(
    '/api/integrations/white-hacker/v1/learning/devices/revoke',
    requireHeart('devices:manage'),
    track(async (req: AuthenticatedServiceRequest, res) => {
      const body = servicePayload(req);
      await respondLearning(res, async () => {
        await revokeDevice(serviceDeviceCredential(body, req), stringField(body, 'targetDeviceId'));
        return { revoked: true };
      });
    })
  );

  app.post(
    '/api/integrations/white-hacker/v1/learning/records/lesson',
    requireHeart('learning:write'),
    track(async (req: AuthenticatedServiceRequest, res) => {
      const body = servicePayload(req);
      await respondLearning(res, () => createLearningRecord(
        serviceDeviceCredential(body, req),
        createLearningInput(body, 'lesson'),
      ), 201);
    })
  );

  app.post(
    '/api/integrations/white-hacker/v1/learning/observations',
    requireHeart('observations:write'),
    track(async (req: AuthenticatedServiceRequest, res) => {
      const body = servicePayload(req);
      await respondLearning(res, () => createLearningRecord(
        serviceDeviceCredential(body, req),
        createLearningInput(body, 'observation'),
      ), 201);
    })
  );

  app.post(
    '/api/integrations/white-hacker/v1/learning/records/instruction',
    requireHeart('learning:write'),
    track(async (req: AuthenticatedServiceRequest, res) => {
      const body = servicePayload(req);
      await respondLearning(res, () => createLearningRecord(
        serviceDeviceCredential(body, req),
        createLearningInput(body, 'instruction'),
      ), 201);
    })
  );

  app.post(
    '/api/integrations/white-hacker/v1/learning/feedback',
    requireHeart('feedback:write'),
    track(async (req: AuthenticatedServiceRequest, res) => {
      const body = servicePayload(req);
      await respondLearning(res, () => submitFeedback({
        credential: serviceDeviceCredential(body, req),
        category: body.category as 'helpful' | 'incorrect' | 'incomplete',
        note: stringField(body, 'note'),
        ...(typeof body.correction === 'object' && body.correction !== null && !Array.isArray(body.correction)
          ? { correction: createLearningInput(body.correction as Record<string, unknown>, 'correction') }
          : {}),
      }), 201);
    })
  );

  app.post(
    '/api/integrations/white-hacker/v1/learning/records/:recordId/review',
    requireHeart('learning:review'),
    track(async (req: AuthenticatedServiceRequest, res) => {
      const body = servicePayload(req);
      if (body.decision !== 'approve' && body.decision !== 'reject') {
        res.status(400).json({ error: 'Knowledge review decision must be approve or reject.' });
        return;
      }
      await respondLearning(res, () => reviewLearningRecord(
        serviceDeviceCredential(body, req),
        req.params.recordId || stringField(body, 'recordId'),
        body.decision as 'approve' | 'reject',
      ));
    })
  );

  app.post(
    '/api/integrations/white-hacker/v1/learning/records/:recordId/delete',
    requireHeart('learning:delete'),
    track(async (req: AuthenticatedServiceRequest, res) => {
      const body = servicePayload(req);
      await respondLearning(res, async () => {
        await deleteLearningRecord(serviceDeviceCredential(body, req), req.params.recordId);
        return { deleted: true };
      });
    })
  );

  registerEngineCapabilities(app, track);
  registerCommandCentre(app, track, withAccountTransaction);
  registerWhiteHackerBrainRoute(app, { track });
  registerOwnerApprovals(app, track);
  app.post('/api/integrations/white-hacker/v1/owner/session/revocations',
    requireServiceAuth('owner:session:revoke'), receiveRevocation);

  app.delete(
    '/api/settings/service-integrations/white-hacker/keys/:keyId',
    requireAuth(['admin']),
    (req: AuthenticatedRequest, res) => {
      try {
        if (!revokeWhiteHackerKey(req.params.keyId, req.operator!)) {
          res.status(404).json({ error: 'Active service key not found.' });
          return;
        }
        res.json({ ok: true });
      } catch {
        res.status(503).json({ error: 'Service credential storage is unavailable.' });
      }
    }
  );

  app.post(
    '/api/settings/service-integrations/white-hacker/revoke',
    requireAuth(['admin']),
    (req: AuthenticatedRequest, res) => {
      try {
        if (!revokeWhiteHackerService(req.operator!)) {
          res.status(404).json({ error: 'Active service identity not found.' });
          return;
        }
        res.json({ ok: true });
      } catch {
        res.status(503).json({ error: 'Service credential storage is unavailable.' });
      }
    }
  );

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
      ...(scopeAccountId === undefined ? {} : { accountId: scopeAccountId }),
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

  registerAssessmentRoute(app, track, scopeAccountId);
  registerInvestigations(app, scopeAccountId);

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
  app.get('/api/cameras/private', requireAuth(), (req: AuthenticatedRequest, res) => {
    res.json({ cameras: listAuthorizedPrivateCameras(req.operator!.id) });
  });

  app.get('/api/cameras/private/manage', requireAuth(['admin']), (_req, res) => {
    res.json({ cameras: loadState().cameraSources, sites: listPrivateCameraSites() });
  });

  app.post('/api/cameras/sites', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    const id = typeof req.body?.id === 'string' ? req.body.id.trim() : '';
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    if (!normalizeAuthorizedSites([id]) || !name || name.length > 120) {
      res.status(400).json({ error: 'A valid site identifier and name are required.' });
      return;
    }
    const site = registerPrivateCameraSite({ id, name, actor: req.operator!.username });
    if (!site) {
      res.status(409).json({ error: 'Site identifier is already registered.' });
      return;
    }
    appendAuditLog({ actor: req.operator!.username, role: 'admin', action: 'camera:site_register', outcome: 'success', detail: 'Registered a private camera site.' });
    res.status(201).json({ site });
  });

  app.patch('/api/cameras/sites/:id/review', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    const decision = req.body?.decision;
    if (decision !== 'approve' && decision !== 'reject') {
      res.status(400).json({ error: 'Site decision must be approve or reject.' });
      return;
    }
    if (!decidePrivateCameraSite(req.params.id, decision, req.operator!.username)) {
      res.status(409).json({ error: 'Site is unavailable or has already been reviewed.' });
      return;
    }
    appendAuditLog({ actor: req.operator!.username, role: 'admin', action: `camera:site_${decision}`, target: req.params.id, outcome: 'success', detail: `Private camera site ${decision}d by administrator.` });
    res.json({ ok: true });
  });

  app.post('/api/cameras/private', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const siteId = typeof req.body?.siteId === 'string' ? req.body.siteId.trim() : '';
    const registeredSite = listPrivateCameraSites().find((site) => site.id === siteId);
    if (!name || name.length > 120 || !normalizeAuthorizedSites([siteId]) || !registeredSite) {
      res.status(400).json({ error: 'A camera name and registered site are required.' });
      return;
    }
    if (registeredSite.status !== 'approved') {
      res.status(409).json({ error: 'The site must be approved before camera registration.' });
      return;
    }
    const camera = registerPrivateCamera({ name, siteId, actor: req.operator!.username });
    appendAuditLog({ actor: req.operator!.username, role: 'admin', action: 'camera:register', outcome: 'success', detail: 'Registered a private camera within an authorized site.' });
    res.status(201).json({ camera });
  });

  app.patch('/api/cameras/private/:id', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    if (typeof req.body?.enabled !== 'boolean') {
      res.status(400).json({ error: 'An enabled boolean is required.' });
      return;
    }
    if (!setPrivateCameraEnabled(req.params.id, req.body.enabled)) {
      res.status(404).json({ error: 'Camera source not found.' });
      return;
    }
    appendAuditLog({ actor: req.operator!.username, role: 'admin', action: 'camera:configure', outcome: 'success', detail: `Updated private camera enabled state to ${req.body.enabled}.` });
    res.json({ ok: true });
  });

  app.get('/api/evidence', requireAuth(), (req: AuthenticatedRequest, res) => {
    const state = loadState();
    res.json({ evidence: filterAccessibleEvidence(req.operator!.id, state.evidence) });
  });

  app.post('/api/eyes/analyze', requireAuth(['admin', 'analyst']), track(async (req: AuthenticatedRequest, res) => {
    try {
      const internetConnected = await checkInternetConnectivity(false);
      const cameraSourceId = typeof req.body?.cameraSourceId === 'string' ? req.body.cameraSourceId : '';
      const requestedKind = req.body?.kind;
      let cameraSource: PrivateCameraRegistration | null = null;
      if (cameraSourceId) {
        cameraSource = authorizePrivateCamera(req.operator!.id, cameraSourceId);
        if (!cameraSource) {
          appendAuditLog({ actor: req.operator!.username, role: req.operator!.role, action: 'camera:access', outcome: 'denied', detail: 'Private camera request was rejected by site authorization.' });
          res.status(404).json({ error: 'Authorized camera source is unavailable.' });
          return;
        }
      } else if (requestedKind === 'camera_capture') {
        appendAuditLog({ actor: req.operator!.username, role: req.operator!.role, action: 'camera:access', outcome: 'denied', detail: 'Private camera request was rejected because no registered source was selected.' });
        res.status(404).json({ error: 'Authorized camera source is unavailable.' });
        return;
      }
      const base64Data = typeof req.body?.base64Data === 'string' ? req.body.base64Data : undefined;
      const mimeType = String(req.body?.mimeType || 'image/png');
      const item = await analyzeVisualOrDocumentEvidence({
        title: String(req.body?.title || 'Visual Evidence'),
        kind: cameraSource ? 'camera_capture' : (requestedKind as EvidenceItem['kind']) || 'screenshot',
        mimeType,
        base64Data,
        textContent: typeof req.body?.textContent === 'string' ? req.body.textContent : undefined,
        prompt: typeof req.body?.prompt === 'string' ? req.body.prompt : undefined,
        useCloudVision: Boolean(req.body?.useCloudVision),
        internetConnected,
        scopeId: cameraSource ? undefined : typeof req.body?.scopeId === 'string' ? req.body.scopeId : undefined,
        createdBy: req.operator?.username || 'operator',
        dataClassification: cameraSource ? 'private_camera' : base64Data ? 'unclassified_visual' : 'user_upload',
        cameraSourceId: cameraSource?.id,
        cameraSiteId: cameraSource?.siteId,
      });

      updateState((draft) => {
        draft.evidence.unshift(item);
      });

      appendAuditLog({
        actor: req.operator?.username || 'operator',
        role: req.operator?.role || 'analyst',
        action: 'eyes:analyze',
        target: 'eyes-evidence',
        outcome: 'success',
        detail: eyesAuditDetail(item.dataClassification || 'unclassified_visual', item.providerUsed || 'deterministic'),
      });

      res.status(201).json({ evidence: item });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Visual analysis failed' });
    }
  }));

  app.post('/api/eyes/compare', requireAuth(['admin', 'analyst']), track(async (req: AuthenticatedRequest, res) => {
    const state = loadState();
    const first = state.evidence.find((e) => e.id === req.body?.firstId);
    const second = state.evidence.find((e) => e.id === req.body?.secondId);
    if (!first || !second || !canAccessEvidence(req.operator!.id, first) || !canAccessEvidence(req.operator!.id, second)) {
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
  }));

  app.patch('/api/evidence/:id/validate', requireAuth(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
    const status = req.body?.validationStatus as ValidationStatus;
    if (!['verified', 'unverified', 'false_positive', 'remediated'].includes(status)) {
      res.status(400).json({ error: 'Invalid validation status.' });
      return;
    }
    const existing = loadState().evidence.find((entry) => entry.id === req.params.id);
    if (!existing || !canAccessEvidence(req.operator!.id, existing)) {
      res.status(404).json({ error: 'Evidence item not found.' });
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

  app.delete('/api/evidence/:id', requireAuth(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
    const existing = loadState().evidence.find((entry) => entry.id === req.params.id);
    if (!existing || !canAccessEvidence(req.operator!.id, existing)) {
      res.status(404).json({ error: 'Evidence item not found.' });
      return;
    }
    updateState((state) => {
      state.evidence = state.evidence.filter((entry) => entry.id !== req.params.id);
      if (isRestrictedEvidence(existing)) {
        state.reports = state.reports.filter((report) => !report.evidenceIds.includes(existing.id));
      }
    });
    appendAuditLog({ actor: req.operator!.username, role: req.operator!.role, action: 'eyes:evidence_delete', target: 'eyes-evidence', outcome: 'success', detail: `Deleted ${existing.dataClassification || 'unclassified_visual'} evidence.` });
    res.json({ ok: true });
  });

  // 6. Ears — Optional Server Transcription Fallback
  app.post('/api/ears/transcription-consents', requireAuth(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
    const contentSha256 = typeof req.body?.contentSha256 === 'string' ? req.body.contentSha256 : '';
    const mimeType = typeof req.body?.mimeType === 'string' ? req.body.mimeType.trim().toLowerCase() : '';
    if (!/^[a-f0-9]{64}$/i.test(contentSha256) || !/^audio\/(webm|ogg|mp4|wav)(?:;[a-z0-9=._-]+)*$/.test(mimeType) || mimeType.length > 80) {
      res.status(400).json({ error: 'A valid recording digest and supported audio type are required.' });
      return;
    }
    const consentToken = earsConsentManager.issue({
      userId: req.operator!.id,
      purpose: 'cloud_transcription',
      contentSha256,
      mimeType,
    });
    res.json({ consentToken });
  });

  app.post('/api/ears/brain-consents', requireAuth(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
    const contentSha256 = typeof req.body?.contentSha256 === 'string' ? req.body.contentSha256 : '';
    if (!/^[a-f0-9]{64}$/i.test(contentSha256)) {
      res.status(400).json({ error: 'A valid transcript digest is required.' });
      return;
    }
    const consentToken = earsConsentManager.issue({
      userId: req.operator!.id,
      purpose: 'brain_dispatch',
      contentSha256,
    });
    res.json({ consentToken });
  });

  app.post('/api/ears/transcribe', requireAuth(['admin', 'analyst']), track(async (req: AuthenticatedRequest, res) => {
    const base64Audio = typeof req.body?.base64Audio === 'string' ? req.body.base64Audio : '';
    const mimeType = typeof req.body?.mimeType === 'string' ? req.body.mimeType.trim().toLowerCase() : '';
    try {
      verifyAudioConsent({
        manager: earsConsentManager,
        token: typeof req.body?.consentToken === 'string' ? req.body.consentToken : '',
        userId: req.operator!.id,
        contentSha256: typeof req.body?.contentSha256 === 'string' ? req.body.contentSha256 : '',
        mimeType,
        base64Audio,
      });
    } catch (err) {
      if (err instanceof InvalidAudioPayloadError) {
        res.status(400).json({ error: 'Audio payload is invalid or too large.' });
      } else {
        res.status(403).json({ error: 'Explicit cloud transcription consent is missing, expired, or does not match this recording.' });
      }
      return;
    }
    if (!await checkInternetConnectivity(false)) {
      res.status(503).json({ error: 'Gemini cloud transcription is unavailable while offline. No audio was forwarded.' });
      return;
    }
    try {
      const result = await transcribeAudioClip({ base64Audio, mimeType });
      res.json(result);
    } catch (err) {
      res.status(502).json({ error: 'Cloud transcription is unavailable.' });
    }
  }));

  // 6.5. MIND — Memory Governance (account-isolated)
  app.get('/api/mind/status', requireAuth(), (req: AuthenticatedRequest, res) => {
    try {
      const status = getMindStatus(req.operator!.id);
      res.json(status);
    } catch {
      res.status(503).json({ error: 'MIND status is temporarily unavailable.' });
    }
  });

  app.get('/api/mind/memory', requireAuth(), (req: AuthenticatedRequest, res) => {
    try {
      const memories = listMindMemories(req.operator!.id);
      res.json({ memories });
    } catch {
      res.status(503).json({ error: 'MIND memory listing is temporarily unavailable.' });
    }
  });

  app.get('/api/mind/memory/:id', requireAuth(), (req: AuthenticatedRequest, res) => {
    try {
      const memory = getMindMemoryById(req.params.id, req.operator!.id);
      if (!memory) {
        res.status(404).json({ error: 'Memory not found.' });
        return;
      }
      res.json({ memory });
    } catch {
      res.status(503).json({ error: 'MIND memory read is temporarily unavailable.' });
    }
  });

  app.post('/api/mind/memory', requireAuth(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
    try {
      const { title, content, category, sourceName, confidence } = req.body || {};
      if (
        typeof title !== 'string' || title.length < 1 || title.length > 160 ||
        typeof content !== 'string' || content.length < 1 || content.length > 32000 ||
        typeof category !== 'string' || category.length < 1 || category.length > 80 ||
        typeof sourceName !== 'string' || sourceName.length < 1 || sourceName.length > 255 ||
        typeof confidence !== 'number' || !Number.isFinite(confidence) || confidence < 0 || confidence > 1
      ) {
        res.status(400).json({ error: 'Invalid memory input.' });
        return;
      }
      const memory = createMindMemory({
        ownerOperatorId: req.operator!.id,
        ownerAccountId: scopeAccountId,
        input: { title, content, category, sourceName, confidence },
      });
      res.status(201).json({ memory });
    } catch {
      res.status(503).json({ error: 'MIND memory creation is temporarily unavailable.' });
    }
  });

  app.patch('/api/mind/memory/:id/review', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    try {
      const { decision } = req.body || {};
      if (decision !== 'approve' && decision !== 'reject') {
        res.status(400).json({ error: 'Decision must be approve or reject.' });
        return;
      }
      const memory = reviewMindMemoryAsAdmin(req.params.id, req.operator!.id, { decision });
      if (!memory) {
        res.status(404).json({ error: 'Memory not found or not in proposed state.' });
        return;
      }
      res.json({ memory });
    } catch {
      res.status(503).json({ error: 'MIND memory review is temporarily unavailable.' });
    }
  });

  app.delete('/api/mind/memory/:id', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    try {
      const memory = revokeMindMemoryAsAdmin(req.params.id, req.operator!.id);
      if (!memory) {
        res.status(404).json({ error: 'Memory not found.' });
        return;
      }
      res.json({ memory });
    } catch {
      res.status(503).json({ error: 'MIND memory revocation is temporarily unavailable.' });
    }
  });

  app.post('/api/mind/memory/:id/correct', requireAuth(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
    try {
      const { title, content, category, sourceName, confidence } = req.body || {};
      if (
        typeof title !== 'string' || title.length < 1 || title.length > 160 ||
        typeof content !== 'string' || content.length < 1 || content.length > 32000 ||
        typeof category !== 'string' || category.length < 1 || category.length > 80 ||
        typeof sourceName !== 'string' || sourceName.length < 1 || sourceName.length > 255 ||
        typeof confidence !== 'number' || !Number.isFinite(confidence) || confidence < 0 || confidence > 1
      ) {
        res.status(400).json({ error: 'Invalid correction input.' });
        return;
      }
      const correction = correctMindMemory(req.params.id, req.operator!.id, {
        input: { title, content, category, sourceName, confidence },
      });
      if (!correction) {
        res.status(404).json({ error: 'Original memory not found or not approved.' });
        return;
      }
      res.status(201).json({ memory: correction });
    } catch {
      res.status(503).json({ error: 'MIND memory correction is temporarily unavailable.' });
    }
  });

  // 7. Brain — Multi-Provider Intelligence Core
  app.get('/api/brain/messages', requireAuth(), (req: AuthenticatedRequest, res) => {
    const state = loadState();
    const allowedEvidenceIds = new Set(workstationBrainEvidence(state, req.operator!.id, scopeAccountId).map((item) => item.id));
    const messages = visibleBrainHistory(state.brainMessages, req.operator!.id, scopeAccountId, allowedEvidenceIds);
    res.set('Cache-Control', 'no-store').json({ messages });
  });

  app.post('/api/brain/query', requireAuth(['admin', 'analyst']), track(async (req: AuthenticatedRequest, res) => {
    const prompt = typeof req.body?.prompt === 'string' ? req.body.prompt.trim() : '';
    if (!prompt) {
      res.status(400).json({ error: 'Prompt is required.' });
      return;
    }

    const earsDispatchToken = typeof req.body?.earsDispatchToken === 'string' ? req.body.earsDispatchToken : '';
    const earsTranscriptSha256 = typeof req.body?.earsTranscriptSha256 === 'string' ? req.body.earsTranscriptSha256 : '';
    if (earsDispatchToken || earsTranscriptSha256) {
      const actualTranscriptHash = crypto.createHash('sha256').update(prompt, 'utf8').digest('hex');
      if (!earsConsentManager.consume({
        token: earsDispatchToken,
        userId: req.operator!.id,
        purpose: 'brain_dispatch',
        contentSha256: actualTranscriptHash,
      }) || actualTranscriptHash !== earsTranscriptSha256.toLowerCase()) {
        res.status(403).json({ error: 'Explicit Brain dispatch confirmation is missing, expired, or does not match this transcript.' });
        return;
      }
    }

    const internetConnected = await checkInternetConnectivity(false);
    const stillAuthorized = () => {
      const operator = verifySessionToken(req.headers.authorization!.slice(7).trim());
      return operator?.id === req.operator!.id && ['admin', 'analyst'].includes(operator.role);
    };
    if (!stillAuthorized()) {
      res.status(403).json({ error: 'Brain access is no longer authorized.' });
      return;
    }
    const requestedEvidenceIds = Array.isArray(req.body?.contextEvidenceIds)
      ? req.body.contextEvidenceIds.filter((id: unknown): id is string => typeof id === 'string')
      : undefined;
    const availableEvidence = workstationBrainEvidence(loadState(), req.operator!.id, scopeAccountId);
    const allowedEvidence = new Set(availableEvidence.map((item) => item.id));
    if (requestedEvidenceIds?.some((id: string) => !allowedEvidence.has(id))) {
      res.status(403).json({ error: 'Requested Brain evidence is unavailable.' });
      return;
    }
    const contextEvidenceIds = requestedEvidenceIds ?? [...allowedEvidence];
    const owner = { ownerOperatorId: req.operator!.id, ownerAccountId: scopeAccountId };
    const assertWorkstationAccess = () => {
      const current = new Set(workstationBrainEvidence(loadState(), req.operator!.id, scopeAccountId).map((item) => item.id));
      const currentMemories = new Set(getApprovedMindMemories(req.operator!.id, 10).map(m => m.id));
      if (learningContext.some(m => !currentMemories.has(m.recordId)) ||
          req.aborted || res.destroyed || !stillAuthorized() || contextEvidenceIds.some((id: string) => !current.has(id))) {
        throw Object.assign(new Error('Brain access or evidence is no longer authorized.'), { status: 403 });
      }
    };

    // Retrieve approved MIND memories as untrusted context for inference.
    let learningContext: ApprovedKnowledge[] = [];
    try {
      learningContext = getApprovedMindMemories(req.operator!.id, 10).map(mindMemoryToApprovedKnowledge);
    } catch {
      // Retrieval failure must not crash inference; proceed without learning context.
      learningContext = [];
    }

    if (req.body?.shareMindMemoryWithCloud === true && learningContext.length > 0) {
      appendAuditLog({
        actor: req.operator!.username,
        role: req.operator!.role,
        action: 'mind:memory:cloud-egress-consent',
        outcome: 'success',
        detail: 'Request-scoped consent for cloud egress of ' + learningContext.length + ' approved MIND memory item(s); content is sent only if this request selects a cloud provider.',
      });
    }

    const userMsg: BrainMessage = {
      id: crypto.randomUUID(),
      role: 'user',
      ...owner,
      content: prompt,
      contextEvidenceIds,
      createdAt: new Date().toISOString(),
    };

    const cancellation = new AbortController();
    const cancel = () => cancellation.abort();
    res.once('close', cancel);
    let reply;
    try {
      reply = await queryBrain({
        signal: cancellation.signal,
        prompt,
        preferredProvider: req.body?.preferredProvider as AIProviderId | undefined,
        internetConnected,
        contextEvidenceIds,
        operatorId: req.operator!.id,
        workstationAccountId: scopeAccountId,
        assertWorkstationAccess,
        learningContext,
        allowCloudMemoryContext: req.body?.shareMindMemoryWithCloud === true,
      });
    } catch (error) {
      if (req.body?.preferredProvider !== 'altare') throw error;
      appendAuditLog({ actor: req.operator!.username, role: req.operator!.role,
        action: 'brain:query', outcome: 'denied', detail: 'Altare is unavailable.' });
      if (!res.destroyed) res.status(503).json({ error: 'Altare is unavailable.' });
      return;
    } finally {
      res.off('close', cancel);
    }

    const brainMsg: BrainMessage = {
      id: crypto.randomUUID(),
      role: 'brain',
      createdAt: new Date().toISOString(),
      contextEvidenceIds,
      ...reply,
      ...owner,
    };

    if (req.aborted || res.destroyed) return;
    assertWorkstationAccess();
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
  }));

  // 8. Security Reports
  app.get('/api/reports', requireAuth(), (req: AuthenticatedRequest, res) => {
    const state = loadState();
    const accessibleIds = new Set(filterAccessibleEvidence(req.operator!.id, state.evidence).map((item) => item.id));
    const evidenceById = new Map(state.evidence.map((item) => [item.id, item]));
    const reports = state.reports.filter((report) => report.evidenceIds.every((id) => {
      const item = evidenceById.get(id);
      return !item || accessibleIds.has(id);
    }));
    res.json({ reports });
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
    const scopeEvidence = filterAccessibleEvidence(req.operator!.id, state.evidence)
      .filter((e) => e.scopeId === scope.id && !isRestrictedEvidence(e));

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
  app.get('/api/queue', requireAuth(), (req: AuthenticatedRequest, res) => {
    const tasks = loadState().tasks.filter((task) => task.authorization?.operatorId === req.operator!.id);
    res.set('Cache-Control', 'no-store').json({ tasks: tasks.map(publicQueuedTask) });
  });

  app.post('/api/queue/:id/cancel', requireAuth(['admin', 'analyst']), (req: AuthenticatedRequest, res) => {
    const ok = cancelTask(req.params.id, req.operator!.id, req.operator!.username);
    if (!ok) {
      res.status(404).json({ error: 'Task not found or already finalized.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/sync/reconcile', requireAuth(['admin', 'analyst']), track(async (req: AuthenticatedRequest, res) => {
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
          const cameraSourceId = typeof item.payload.cameraSourceId === 'string' ? item.payload.cameraSourceId : '';
          const requestedKind = item.payload.kind;
          const cameraSource = cameraSourceId
            ? authorizePrivateCamera(req.operator!.id, cameraSourceId)
            : null;
          if ((cameraSourceId && !cameraSource) || (requestedKind === 'camera_capture' && !cameraSource)) {
            appendAuditLog({ actor: req.operator!.username, role: req.operator!.role, action: 'camera:access', outcome: 'denied', detail: 'Offline private camera evidence was rejected by site authorization.' });
            results.push({ clientMutationId: item.clientMutationId, status: 'conflict', detail: 'Authorized camera source is unavailable.' });
            continue;
          }
          const base64Data = typeof item.payload.base64Data === 'string' ? item.payload.base64Data : undefined;
          const ev = await analyzeVisualOrDocumentEvidence({
            title: String(item.payload.title || 'Offline Evidence'),
            kind: cameraSource ? 'camera_capture' : (requestedKind as EvidenceItem['kind']) || 'document',
            mimeType: String(item.payload.mimeType || 'text/plain'),
            textContent: typeof item.payload.textContent === 'string' ? item.payload.textContent : undefined,
            base64Data,
            useCloudVision: false,
            internetConnected: false,
            scopeId: cameraSource ? undefined : typeof item.payload.scopeId === 'string' ? item.payload.scopeId : undefined,
            createdBy: req.operator?.username || 'offline-sync',
            dataClassification: cameraSource ? 'private_camera' : base64Data ? 'unclassified_visual' : 'user_upload',
            cameraSourceId: cameraSource?.id,
            cameraSiteId: cameraSource?.siteId,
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
            consumeRateLimit: false,
          });
          if (!authz.allowed) {
            results.push({ clientMutationId: item.clientMutationId, status: 'conflict', detail: authz.reason });
            continue;
          }
          if (!req.sessionId || scopeAccountId !== undefined || authz.scope?.accountId !== undefined) {
            results.push({ clientMutationId: item.clientMutationId, status: 'conflict', detail: 'A current local session and local scope are required.' });
            continue;
          }
          enqueueTask({
            authorization: { operatorId: req.operator!.id, sessionId: req.sessionId },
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
  }));

  // 10. Local Worker Control Plane (Admin UI + Worker Outbound HTTPS Endpoints)
  app.get('/api/workers', requireAuth(), (_req, res) => {
    const state = loadState();
    const safeWorkers = state.workers.map(({ tokenHash: _omit, ...rest }) => rest);
    res.json({ workers: safeWorkers, jobs: state.workerJobs });
  });

  function workerIssuanceClosed(req: AuthenticatedRequest, res: Response): void {
    appendAuditLog({ actor: req.operator!.username, role: 'admin', action: 'worker:issuance',
      outcome: 'denied', detail: 'Independent enrollment approval is unavailable.' });
    res.set('Cache-Control', 'no-store').status(403).json({ error: 'Worker enrollment is closed.' });
  }
  app.post('/api/workers/register', requireAuth(['admin']), workerIssuanceClosed);
  app.post('/api/workers/:id/rotate', requireAuth(['admin']), workerIssuanceClosed);

  app.post('/api/workers/:id/revoke', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    const ok = revokeWorker(req.params.id, req.operator?.username || 'admin');
    if (!ok) {
      res.status(404).json({ error: 'Worker not found.' });
      return;
    }
    res.json({ ok: true });
  });

  function remoteDispatchUnavailable(_req: Request, res: Response): void {
    res.set('Cache-Control', 'no-store').status(503).json({ error: 'Remote dispatch requires verified claim and lease authorization.' });
  }

  app.post('/api/workers/:id/jobs', requireAuth(['admin', 'analyst']), remoteDispatchUnavailable);

  app.get('/api/workers/script', requireAuth(['admin']), workerIssuanceClosed);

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

  app.get('/api/worker/jobs', requireWorkerAuth, remoteDispatchUnavailable);
  app.post('/api/worker/jobs/:jobId/result', requireWorkerAuth, remoteDispatchUnavailable);

  // 11. Settings, Operator Management & Audit Logs
  app.get('/api/audit', requireAuth(['admin', 'analyst']), (_req, res) => {
    res.json({ logs: readAuditLogs(120) });
  });

  app.get('/api/settings', requireAuth(), (req: AuthenticatedRequest, res) => {
    const state = loadState();
    const operators = state.operators.map(({ passwordHash: _omit, authorizedSites, legacyAuthorizedSites: _legacyOmit, ...rest }) => ({
      ...rest,
      ...(req.operator?.role === 'admin' ? { authorizedSites: authorizedSites || [] } : {}),
    }));
    if (isAuthConfigured().hasEnvPasscode) {
      operators.push({ id: 'env-admin', username: 'Environment admin', role: 'admin', createdAt: new Date(0).toISOString() });
    }
    res.json({ settings: {
      ...state.settings,
      ollamaBaseUrl: validateOllamaBaseUrl(state.settings.ollamaBaseUrl) ?? '',
    }, operators, ...(req.operator?.role === 'admin' ? {
      cameraSites: state.cameraSites,
      cameraSiteGrantEvents: state.cameraSiteGrantEvents,
    } : {}) });
  });

  app.patch('/api/settings', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    let normalizedOllamaBaseUrl: string | undefined;
    if (typeof req.body?.ollamaBaseUrl === 'string' && req.body.ollamaBaseUrl.trim()) {
      normalizedOllamaBaseUrl = validateOllamaBaseUrl(req.body.ollamaBaseUrl.trim()) ?? undefined;
      if (!normalizedOllamaBaseUrl) {
        res.status(400).json({ error: 'Ollama must use a loopback HTTP URL without credentials or query parameters.' });
        return;
      }
    }
    updateState((draft) => {
      if (typeof req.body?.airGapForced === 'boolean') {
        draft.settings.airGapForced = req.body.airGapForced;
      }
      if (normalizedOllamaBaseUrl) {
        draft.settings.ollamaBaseUrl = normalizedOllamaBaseUrl;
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

  app.patch('/api/settings/operators/:id/authorized-sites', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    const authorizedSites = normalizeAuthorizedSites(req.body?.authorizedSites);
    if (!authorizedSites) {
      res.status(400).json({ error: 'Authorized sites must be a list of up to 100 valid site identifiers.' });
      return;
    }
    if (authorizedSites.some((siteId) => !loadState().cameraSites.some((site) => site.id === siteId))) {
      res.status(400).json({ error: 'Every grant must reference a registered site.' });
      return;
    }
    if (authorizedSites.some((siteId) => !loadState().cameraSites.some((site) => site.id === siteId && site.status === 'approved'))) {
      res.status(409).json({ error: 'Verify each site before granting operator access.' });
      return;
    }
    const before = loadState().operators.find((operator) => operator.id === req.params.id)?.authorizedSites || [];
    if (!grantOperatorSites(req.params.id, authorizedSites, req.operator!.username)) {
      res.status(404).json({ error: 'Operator not found.' });
      return;
    }
    for (const siteId of before.filter((siteId) => !authorizedSites.includes(siteId))) {
      appendAuditLog({ actor: req.operator!.username, role: 'admin', action: 'camera:site_grant_revoke', target: req.params.id, outcome: 'success', detail: `Revoked operator access to registered site ${siteId}.` });
    }
    for (const siteId of authorizedSites.filter((siteId) => !before.includes(siteId))) {
      appendAuditLog({ actor: req.operator!.username, role: 'admin', action: 'camera:site_grant_approve', target: req.params.id, outcome: 'success', detail: `Approved operator access to registered site ${siteId}.` });
    }
    appendAuditLog({ actor: req.operator!.username, role: 'admin', action: 'camera:site_grant', target: req.params.id, outcome: 'success', detail: `Updated authorized site grant count to ${authorizedSites.length}.` });
    res.json({ ok: true, authorizedSites });
  });

  app.post('/api/settings/operators/:id/authorized-sites/:siteId/reject', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    if (!rejectPendingOperatorSiteGrant(req.params.id, req.params.siteId, req.operator!.username)) {
      res.status(409).json({ error: 'No pending legacy grant is available for review.' });
      return;
    }
    appendAuditLog({ actor: req.operator!.username, role: 'admin', action: 'camera:site_grant_reject', target: req.params.id, outcome: 'success', detail: 'Rejected a pending legacy site grant.' });
    res.json({ ok: true });
  });

  app.post('/api/settings/operators/:id/revoke-sessions', requireAuth(['admin']), (req: AuthenticatedRequest, res) => {
    const operator = loadState().operators.find((entry) => entry.id === req.params.id);
    const isEnvironmentAdmin = req.params.id === 'env-admin' && isAuthConfigured().hasEnvPasscode;
    if (!operator && !isEnvironmentAdmin) {
      res.status(404).json({ error: 'Operator not found.' });
      return;
    }
    const targetId = operator?.id || 'env-admin';
    const targetName = operator?.username || 'env-admin';
    const revoked = revokeOperatorSessions(targetId);
    appendAuditLog({ actor: req.operator!.username, role: 'admin', action: 'operator:revoke_sessions', target: targetName, outcome: 'success', detail: `Revoked ${revoked} session(s).` });
    res.json({ ok: true, revoked });
  });

  app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) return next(err);
    if (err instanceof QueueCapacityError) {
      res.status(429).json({ error: err.message });
      return;
    }
    if (err instanceof PersistentStateError) {
      res.status(503).json({ error: 'Persistent application state is unavailable. Administrator recovery is required.' });
      return;
    }
    const status = (err as { status?: number } | null)?.status;
    if (status && Number.isInteger(status) && status >= 400 && status < 500) {
      res.status(status).json({ error: 'Request rejected.' });
      return;
    }
    res.status(500).json({ error: 'Request failed.' });
  });

  const httpServer = http.createServer({ headersTimeout: 15_000, requestTimeout: 60_000 }, app);
  let closeDevServer: (() => Promise<void>) | undefined;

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
    closeDevServer = () => vite.close();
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

  let draining = false;
  function shutdown() {
    if (draining) return;
    draining = true;
    probes.stop();
    const started = performance.now();
    console.log(JSON.stringify({ event: 'shutdown_started', mode: startupMode }));
    const applicationDrained = applicationWork.drain();
    beginNeonDrain();
    const deadline = setTimeout(() => {
      console.error('SHADOWCORE shutdown deadline exceeded.');
      httpServer.closeAllConnections();
      process.exit(1);
    }, 15_000);
    const supervisorStopped = stopBreathingSupervisor();
    const devClosed = Promise.resolve().then(() => closeDevServer?.());
    const httpClosed = new Promise<void>((resolve, reject) => {
      httpServer.close((error) => { if (error) reject(error); else resolve(); });
    });
    void (async () => {
      const results = await Promise.allSettled([httpClosed, applicationDrained, supervisorStopped, devClosed]);
      const failed = results.some((result) => result.status === 'rejected');
      let code = failed || process.exitCode ? 1 : 0;
      try {
        emailMind?.close();
      } catch {
        code = 1;
      }
      try {
        await closeNeonPool();
      } catch {
        code = 1;
      }
      clearTimeout(deadline);
      if (!releaseOwnedLock()) code = 1;
      if (code) console.error('SHADOWCORE shutdown cleanup failed.');
      console.log(JSON.stringify({ event: 'shutdown_complete', code, elapsedMs: Math.round(performance.now() - started) }));
      process.exit(code);
    })();
  }
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  httpServer.on('error', () => {
    console.error('SHADOWCORE HTTP listener failed.');
    process.exitCode = 1;
    shutdown();
  });
  startBreathingSupervisor();
  httpServer.listen(port, host, () => {
    if (draining) return;
    probes.ready();
    console.log(JSON.stringify({ event: 'listener_ready', mode: startupMode, message: 'SHADOWCORE HTTP listener ready.' }));
  });
}

startServer().catch((err) => {
  if (err instanceof RestoreAuthorizationHoldError) {
    console.error('SHADOWCORE_AUTH_RESTORE_HOLD: Independent authorization reconciliation is required; startup stopped.');
  } else if (err instanceof PersistentStateLockError) {
    console.error('SHADOWCORE_STATE_LOCK_HELD: Another SHADOWCORE process holds the persistent-state lock.');
  } else if (err instanceof PersistentStateError) {
    console.error('Failed to start FX1 server: persisted application state is unavailable or invalid; startup stopped.');
  } else {
    console.error('SHADOWCORE startup failed. Check startup mode, PORT, session settings and persistent volume.');
  }
  process.exit(1);
});
