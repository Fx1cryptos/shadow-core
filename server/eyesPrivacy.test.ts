import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import type { EvidenceItem } from '../src/types/fx1.ts';
import type { Request, Response } from 'express';

async function removeTemporaryDirectory(directory: string): Promise<void> {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    try {
      fs.rmSync(directory, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      return;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EPERM' || attempt === 4) throw error;
      for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
        const entryPath = path.join(directory, entry.name);
        if (entry.isDirectory()) {
          await removeTemporaryDirectory(entryPath);
        } else if (entry.isFile()) {
          fs.chmodSync(entryPath, 0o600);
        }
      }
      fs.chmodSync(directory, 0o700);
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

test('private camera access, image privacy, Brain filtering, and audit data fail closed', async () => {
  const originalCwd = process.cwd();
  const originalNodeEnv = process.env.NODE_ENV;
  const testRoot = path.join(originalCwd, '.test-tmp');
  fs.mkdirSync(testRoot, { recursive: true });
  const testDir = fs.mkdtempSync(path.join(testRoot, 'fx1-eyes-privacy-'));
  process.chdir(testDir);
  process.env.NODE_ENV = 'test';
  delete process.env.FX1_SESSION_SECRET;
  delete process.env.FX1_SESSION_SECRET_DEV;

  try {
    const store = await import('./store.ts');
    const security = await import('./security.ts');
    const cameras = await import('./cameraAuthorization.ts');
    const eyes = await import('./eyes.ts');
    const privacy = await import('./evidencePrivacy.ts');
    const now = new Date().toISOString();
    const admin = { id: 'admin-1', username: 'admin', role: 'admin' as const, createdAt: now, passwordHash: 'test-hash', authorizedSites: [] as string[] };
    const siteAOperator = { id: 'site-a-op', username: 'operator-a', role: 'analyst' as const, createdAt: now, passwordHash: 'test-hash', authorizedSites: [] as string[] };
    const siteBOperator = { id: 'site-b-op', username: 'operator-b', role: 'analyst' as const, createdAt: now, passwordHash: 'test-hash', authorizedSites: [] as string[] };
    store.updateState((state) => { state.operators.push(admin, siteAOperator, siteBOperator); });

    assert.ok(cameras.registerPrivateCameraSite({ id: 'site-a', name: 'Site A', actor: 'admin' }));
    assert.ok(cameras.registerPrivateCameraSite({ id: 'site-b', name: 'Site B', actor: 'admin' }));
    assert.equal(cameras.registerPrivateCameraSite({ id: 'site-a', name: 'Duplicate', actor: 'admin' }), null);
    assert.equal(store.loadState().cameraSites.find((site) => site.id === 'site-a')?.status, 'pending');
    assert.equal(cameras.authorizePrivateCamera(siteAOperator.id, 'not-yet-created'), null);
    assert.equal(cameras.decidePrivateCameraSite('site-a', 'approve', 'admin'), true);
    assert.equal(cameras.decidePrivateCameraSite('site-b', 'reject', 'admin'), true);
    assert.equal(cameras.decidePrivateCameraSite('site-b', 'approve', 'admin'), false);
    const privateCamera = cameras.registerPrivateCamera({ name: 'Synthetic camera', siteId: 'site-a', actor: 'admin' });
    assert.equal(cameras.authorizePrivateCamera(siteAOperator.id, privateCamera.id), null); // Site approval alone does not grant an operator.
    assert.deepEqual(cameras.listAuthorizedPrivateCameras(siteAOperator.id), []);
    assert.equal(cameras.grantOperatorSites(siteAOperator.id, ['site-a']), true);
    assert.equal(cameras.grantOperatorSites(siteBOperator.id, ['site-b']), false);

    assert.equal(privateCamera.accessScope, 'authorized_sites');
    assert.equal(cameras.authorizePrivateCamera(siteAOperator.id, privateCamera.id)?.id, privateCamera.id);
    assert.equal(cameras.authorizePrivateCamera(siteAOperator.id, privateCamera.id)?.siteId, 'site-a');
    assert.equal(cameras.authorizePrivateCamera(siteBOperator.id, privateCamera.id), null);
    assert.equal(cameras.authorizePrivateCamera(admin.id, privateCamera.id), null); // Admin role alone is not a site grant.
    assert.throws(() => cameras.registerPrivateCamera({ name: 'Unregistered site source', siteId: 'unregistered', actor: 'admin' }), /site is not registered/);
    assert.equal(cameras.authorizePrivateCamera(siteAOperator.id, 'unregistered-camera'), null);
    assert.deepEqual(cameras.listAuthorizedPrivateCameras(siteBOperator.id), []);

    const forgedEvidence = {
      id: 'private-evidence', title: 'Synthetic frame', kind: 'camera_capture',
      dataClassification: 'private_camera', cameraSourceId: privateCamera.id, cameraSiteId: privateCamera.siteId,
      mimeType: 'image/png', sha256: 'synthetic', sizeBytes: 12, validationStatus: 'unverified',
      extractedIndicators: { ips: [], domains: [], cves: [], ports: [], headers: [] },
      localSummary: 'Synthetic frame', providerUsed: 'deterministic', createdAt: now, createdBy: 'operator-a',
    } as EvidenceItem;
    assert.equal(cameras.canAccessEvidence(siteAOperator.id, forgedEvidence), true);
    assert.equal(cameras.canAccessEvidence(siteBOperator.id, forgedEvidence), false);
    assert.equal(cameras.canAccessEvidence(admin.id, forgedEvidence), false);
    assert.equal(cameras.canAccessEvidence('deleted-operator', forgedEvidence), false);
    assert.deepEqual(cameras.filterAccessibleEvidence('deleted-operator', [forgedEvidence]), []);
    const missingSiteEvidence = { ...forgedEvidence, cameraSiteId: 'missing-site' };
    assert.equal(cameras.canAccessEvidence(siteAOperator.id, missingSiteEvidence), false);
    assert.deepEqual(cameras.filterAccessibleEvidence(siteAOperator.id, [missingSiteEvidence]), []);
    assert.equal(cameras.authorizePrivateCamera(siteBOperator.id, privateCamera.id), null); // A forged siteId is never consulted.

    store.updateState((state) => { state.cameraSites.find((site) => site.id === 'site-a')!.status = 'pending'; });
    assert.equal(cameras.canAccessEvidence(siteAOperator.id, forgedEvidence), false);
    assert.deepEqual(cameras.filterAccessibleEvidence(siteAOperator.id, [forgedEvidence]), []);
    store.updateState((state) => { state.cameraSites.find((site) => site.id === 'site-a')!.status = 'approved'; });

    assert.equal(cameras.grantOperatorSites(siteAOperator.id, []), true);
    assert.equal(cameras.authorizePrivateCamera(siteAOperator.id, privateCamera.id), null);
    assert.equal(cameras.canAccessEvidence(siteAOperator.id, forgedEvidence), false);
    assert.deepEqual(cameras.filterAccessibleEvidence(siteAOperator.id, [forgedEvidence]), []);
    assert.equal(cameras.grantOperatorSites(siteAOperator.id, ['site-a']), true);
    assert.equal(cameras.authorizePrivateCamera(siteAOperator.id, privateCamera.id)?.id, privateCamera.id);

    cameras.setPrivateCameraEnabled(privateCamera.id, false);
    assert.equal(cameras.authorizePrivateCamera(siteAOperator.id, privateCamera.id), null);
    cameras.setPrivateCameraEnabled(privateCamera.id, true);

    const token = security.signSessionToken({
      id: siteBOperator.id, username: siteBOperator.username, role: siteBOperator.role, createdAt: siteBOperator.createdAt,
      authorizedSites: ['site-a'],
    }).token;
    let roleStatus = 200;
    let passed = false;
    const req = { headers: { authorization: `Bearer ${token}` }, method: 'POST', path: '/api/cameras/private' } as unknown as Request;
    const res = {
      status(code: number) { roleStatus = code; return this; },
      json() { return this; },
    } as unknown as Response;
    security.requireAuth(['admin'])(req, res, () => { passed = true; });
    assert.equal(roleStatus, 403);
    assert.equal(passed, false);
    assert.deepEqual(security.verifySessionToken(token)?.authorizedSites, []); // Rejected site/grant never survives into a session claim.

    roleStatus = 200;
    passed = false;
    const unauthenticated = { headers: {}, method: 'GET', path: '/api/cameras/private' } as unknown as Request;
    security.requireAuth()(unauthenticated, res, () => { passed = true; });
    assert.equal(roleStatus, 401);

    const frameMarker = 'SYNTHETIC_PRIVATE_FRAME_CONTENT';
    const base64Data = `data:image/png;base64,${Buffer.from(frameMarker).toString('base64')}`;
    let cloudFactoryCalls = 0;
    const privateResult = await eyes.analyzeVisualOrDocumentEvidence({
      title: 'Private local capture', kind: 'camera_capture', mimeType: 'image/png', base64Data,
      useCloudVision: true, internetConnected: true, createdBy: 'operator-a',
      dataClassification: 'private_camera', cameraSourceId: privateCamera.id, cameraSiteId: privateCamera.siteId,
    }, () => { cloudFactoryCalls += 1; return null; });
    assert.equal(privateResult.dataClassification, 'private_camera');
    assert.equal(privateResult.providerUsed, 'deterministic');
    assert.ok(privateResult.previewDataUrl);
    assert.equal(cloudFactoryCalls, 0);

    const unclassifiedResult = await eyes.analyzeVisualOrDocumentEvidence({
      title: 'Unclassified image', kind: 'screenshot', mimeType: 'image/png', base64Data,
      useCloudVision: true, internetConnected: true, createdBy: 'operator-a',
    }, () => { cloudFactoryCalls += 1; return null; });
    assert.equal(unclassifiedResult.dataClassification, 'unclassified_visual');
    assert.equal(unclassifiedResult.providerUsed, 'deterministic');
    assert.equal(cloudFactoryCalls, 0);
    assert.equal(cameras.canAccessEvidence(siteAOperator.id, unclassifiedResult), true);
    assert.equal(cameras.canAccessEvidence(siteBOperator.id, unclassifiedResult), false);

    const disguisedImage = await eyes.analyzeVisualOrDocumentEvidence({
      title: 'Text disguised image', kind: 'document', mimeType: 'text/plain', textContent: base64Data,
      useCloudVision: true, internetConnected: true, createdBy: 'operator-a', dataClassification: 'user_upload',
    }, () => { cloudFactoryCalls += 1; return null; });
    assert.equal(disguisedImage.dataClassification, 'unclassified_visual');
    assert.equal(cloudFactoryCalls, 0);

    const ordinaryText = { ...unclassifiedResult, dataClassification: 'user_upload' as const, kind: 'document' as const, mimeType: 'text/plain', previewDataUrl: undefined };
    const cloudContext = privacy.filterEvidenceForBrainCloud([privateResult, unclassifiedResult, ordinaryText]);
    assert.deepEqual(cloudContext, []);
    assert.equal(privacy.canSendVisualToCloud({ classification: 'private_camera', mimeType: 'image/png', hasBase64Data: true, kind: 'camera_capture' }), false);
    assert.equal(privacy.canSendVisualToCloud({ classification: 'unclassified_visual', mimeType: 'image/png', hasBase64Data: true, kind: 'screenshot' }), false);
    const auditDetail = privacy.eyesAuditDetail('private_camera', 'deterministic');
    store.appendAuditLog({ actor: 'operator-a', role: 'analyst', action: 'eyes:analyze', target: 'eyes-evidence', outcome: 'success', detail: auditDetail });
    const auditContents = fs.readFileSync(path.join(testDir, '.fx1-data', 'audit.jsonl'), 'utf8');
    assert.equal(auditContents.includes(frameMarker), false);
    assert.equal(auditContents.includes(base64Data), false);
    assert.equal(auditContents.includes(auditDetail), true);

    const publicClaim = { ...forgedEvidence, dataClassification: 'public_osiris' as const };
    assert.equal(cameras.canAccessEvidence(siteBOperator.id, publicClaim), false);
  } finally {
    process.chdir(originalCwd);
    if (originalNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = originalNodeEnv;
    await removeTemporaryDirectory(testDir);
    try {
      fs.rmdirSync(testRoot);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOTEMPTY' &&
          (error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
  }
});
