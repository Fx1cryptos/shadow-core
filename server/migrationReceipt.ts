import { randomUUID } from 'node:crypto';
import type { MigrationFinding } from './migrationManifest.ts';

export const RECEIPT_MAX_AGE_MS = 10 * 60 * 1000;

export interface MigrationReceipt {
  version: 1;
  id: string;
  targetFingerprint: string;
  manifestFingerprint: string;
  createdAt: string;
  result: 'passed';
  findingCodes: string[];
}

export function createMigrationReceipt(
  targetFingerprint: string,
  manifest: string,
  findings: readonly MigrationFinding[],
  now: Date = new Date(),
): MigrationReceipt {
  return {
    version: 1,
    id: randomUUID(),
    targetFingerprint,
    manifestFingerprint: manifest,
    createdAt: now.toISOString(),
    result: 'passed',
    findingCodes: findings.map((entry) => entry.code),
  };
}

export function parseMigrationReceipt(json: string): MigrationReceipt | null {
  try {
    const value: unknown = JSON.parse(json);
    if (!value || typeof value !== 'object') return null;
    const receipt = value as Partial<MigrationReceipt>;
    if (
      receipt.version !== 1 ||
      typeof receipt.id !== 'string' ||
      typeof receipt.targetFingerprint !== 'string' ||
      typeof receipt.manifestFingerprint !== 'string' ||
      typeof receipt.createdAt !== 'string' ||
      receipt.result !== 'passed' ||
      !Array.isArray(receipt.findingCodes)
    ) return null;
    return receipt as MigrationReceipt;
  } catch {
    return null;
  }
}

export function validateMigrationReceipt(
  receipt: MigrationReceipt,
  expected: { targetFingerprint: string; manifestFingerprint: string },
  now: Date = new Date(),
  maxAgeMs: number = RECEIPT_MAX_AGE_MS,
): { ok: boolean; code?: string } {
  if (receipt.targetFingerprint !== expected.targetFingerprint) {
    return { ok: false, code: 'PREFLIGHT_RECEIPT_TARGET_MISMATCH' };
  }
  if (receipt.manifestFingerprint !== expected.manifestFingerprint) {
    return { ok: false, code: 'PREFLIGHT_RECEIPT_MANIFEST_MISMATCH' };
  }
  const createdAt = Date.parse(receipt.createdAt);
  if (!Number.isFinite(createdAt) || now.getTime() - createdAt > maxAgeMs || createdAt > now.getTime()) {
    return { ok: false, code: 'PREFLIGHT_RECEIPT_STALE' };
  }
  return { ok: true };
}
