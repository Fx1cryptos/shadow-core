import crypto from 'node:crypto';
import type { CameraSiteGrantEvent, EvidenceItem, PrivateCameraRegistration, PrivateCameraSite } from '../src/types/fx1.ts';
import { loadState, updateState } from './store.ts';
import { isPrivateCameraEvidence, isRestrictedEvidence } from './evidencePrivacy.ts';

export function normalizeAuthorizedSites(input: unknown): string[] | null {
  if (!Array.isArray(input) || input.length > 100) return null;
  const sites: string[] = [];
  for (const entry of input) {
    if (typeof entry !== 'string') return null;
    const site = entry.trim();
    if (!site || site.length > 80 || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(site)) return null;
    if (!sites.includes(site)) sites.push(site);
  }
  return sites;
}

export function grantOperatorSites(operatorId: string, siteIds: string[], actor = 'administrator'): boolean {
  let updated = false;
  updateState((state) => {
    if (siteIds.some((siteId) => !state.cameraSites.some((site) => site.id === siteId && site.status === 'approved'))) return;
    const operator = state.operators.find((entry) => entry.id === operatorId);
    if (operator) {
      const latest = latestGrantEvents(state.cameraSiteGrantEvents);
      const currentActive = [...latest.values()].filter((grant) => grant.operatorId === operatorId && grant.status === 'active');
      for (const grant of currentActive) if (!siteIds.includes(grant.siteId)) {
        state.cameraSiteGrantEvents.push(makeGrantEvent(operatorId, grant.siteId, 'revoked', actor));
      }
      for (const siteId of siteIds) {
        const current = latest.get(`${operatorId}\0${siteId}`);
        if (current?.status !== 'active') state.cameraSiteGrantEvents.push(makeGrantEvent(operatorId, siteId, 'active', actor));
      }
      operator.authorizedSites = [...siteIds];
      updated = true;
    }
  });
  return updated;
}

function latestGrantEvents(events: CameraSiteGrantEvent[]): Map<string, CameraSiteGrantEvent> {
  const latest = new Map<string, CameraSiteGrantEvent>();
  for (const event of events) latest.set(`${event.operatorId}\0${event.siteId}`, event);
  return latest;
}

function makeGrantEvent(operatorId: string, siteId: string, status: CameraSiteGrantEvent['status'], actor: string): CameraSiteGrantEvent {
  return {
    id: crypto.randomUUID(), operatorId, siteId, status, createdAt: new Date().toISOString(),
    createdBy: actor, source: 'administrator',
  };
}

export function decidePrivateCameraSite(siteId: string, decision: 'approve' | 'reject', actor: string): boolean {
  let updated = false;
  updateState((state) => {
    const site = state.cameraSites.find((entry) => entry.id === siteId);
    if (!site || site.status !== 'pending') return;
    site.status = decision === 'approve' ? 'approved' : 'rejected';
    site.reviewedAt = new Date().toISOString();
    site.reviewedBy = actor;
    {
      const latest = latestGrantEvents(state.cameraSiteGrantEvents);
      for (const grant of latest.values()) {
        if (decision === 'reject' && grant.siteId === siteId && grant.status === 'pending') {
          state.cameraSiteGrantEvents.push(makeGrantEvent(grant.operatorId, siteId, 'rejected', actor));
        } else if (grant.siteId === siteId && grant.status === 'active') {
          state.cameraSiteGrantEvents.push(makeGrantEvent(grant.operatorId, siteId, 'revoked', actor));
        }
      }
    }
    for (const operator of state.operators) {
      operator.authorizedSites = (operator.authorizedSites || []).filter((id) => id !== siteId);
    }
    updated = true;
  });
  return updated;
}

export function rejectPendingOperatorSiteGrant(operatorId: string, siteId: string, actor: string): boolean {
  let rejected = false;
  updateState((state) => {
    const latest = latestGrantEvents(state.cameraSiteGrantEvents).get(`${operatorId}\0${siteId}`);
    if (!latest || latest.status !== 'pending') return;
    state.cameraSiteGrantEvents.push(makeGrantEvent(operatorId, siteId, 'rejected', actor));
    rejected = true;
  });
  return rejected;
}

export function registerPrivateCameraSite(params: { id: string; name: string; actor: string }): PrivateCameraSite | null {
  let site: PrivateCameraSite | null = null;
  updateState((state) => {
    if (state.cameraSites.some((entry) => entry.id === params.id)) return;
    site = { id: params.id, name: params.name.trim(), status: 'pending', createdAt: new Date().toISOString(), createdBy: params.actor };
    state.cameraSites.push(site);
  });
  return site;
}

export function listPrivateCameraSites(): PrivateCameraSite[] {
  return loadState().cameraSites;
}

export function registerPrivateCamera(params: {
  name: string;
  siteId: string;
  actor: string;
}): PrivateCameraRegistration {
  if (!loadState().cameraSites.some((site) => site.id === params.siteId)) {
    throw new Error('Private camera site is not registered.');
  }
  if (!loadState().cameraSites.some((site) => site.id === params.siteId && site.status === 'approved')) {
    throw new Error('Private camera site is pending administrator verification.');
  }
  const source: PrivateCameraRegistration = {
    id: crypto.randomUUID(),
    name: params.name.trim(),
    siteId: params.siteId,
    classification: 'private_camera',
    accessScope: 'authorized_sites',
    enabled: true,
    createdAt: new Date().toISOString(),
    createdBy: params.actor,
  };
  updateState((state) => { state.cameraSources.push(source); });
  return source;
}

export function setPrivateCameraEnabled(cameraId: string, enabled: boolean): boolean {
  let updated = false;
  updateState((state) => {
    const camera = state.cameraSources.find((entry) => entry.id === cameraId);
    if (camera) {
      camera.enabled = enabled;
      updated = true;
    }
  });
  return updated;
}

export function listAuthorizedPrivateCameras(operatorId: string): PrivateCameraRegistration[] {
  const state = loadState();
  const operator = state.operators.find((entry) => entry.id === operatorId);
  if (!operator) return [];
  const authorizedSites = new Set(operator.authorizedSites || []);
  return state.cameraSources.filter((camera) =>
    camera.enabled && camera.classification === 'private_camera' && camera.accessScope === 'authorized_sites' &&
    state.cameraSites.some((site) => site.id === camera.siteId && site.status === 'approved') && authorizedSites.has(camera.siteId)
  );
}

export function authorizePrivateCamera(operatorId: string, cameraId: string): PrivateCameraRegistration | null {
  const state = loadState();
  const operator = state.operators.find((entry) => entry.id === operatorId);
  if (!operator) return null;
  const camera = state.cameraSources.find((entry) => entry.id === cameraId);
  if (
    !camera || !camera.enabled || camera.classification !== 'private_camera' ||
    camera.accessScope !== 'authorized_sites' ||
    !state.cameraSites.some((site) => site.id === camera.siteId && site.status === 'approved') ||
    !(operator.authorizedSites || []).includes(camera.siteId)
  ) return null;
  return camera;
}

export function canAccessEvidence(operatorId: string, evidence: EvidenceItem): boolean {
  const state = loadState();
  const operator = state.operators.find((entry) => entry.id === operatorId);
  if (isPrivateCameraEvidence(evidence)) {
    return Boolean(
      operator && evidence.cameraSiteId &&
      state.cameraSites.some((site) => site.id === evidence.cameraSiteId && site.status === 'approved') &&
      operator.authorizedSites?.includes(evidence.cameraSiteId)
    );
  }
  if (isRestrictedEvidence(evidence)) return Boolean(operator && evidence.createdBy === operator.username);
  return true;
}

export function filterAccessibleEvidence(operatorId: string, evidence: EvidenceItem[]): EvidenceItem[] {
  const state = loadState();
  const operator = state.operators.find((entry) => entry.id === operatorId);
  if (!operator) return evidence.filter((item) => !isRestrictedEvidence(item));
  const authorizedSites = new Set(operator.authorizedSites || []);
  return evidence.filter((item) =>
    isPrivateCameraEvidence(item)
      ? Boolean(item.cameraSiteId && authorizedSites.has(item.cameraSiteId) &&
        state.cameraSites.some((site) => site.id === item.cameraSiteId && site.status === 'approved'))
      : isRestrictedEvidence(item)
        ? item.createdBy === operator.username
        : true
  );
}
