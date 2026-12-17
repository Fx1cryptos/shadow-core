import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createMigrationReceipt,
  parseMigrationReceipt,
  validateMigrationReceipt,
} from './migrationReceipt.ts';

const EXPECTED = { targetFingerprint: 'a'.repeat(64), manifestFingerprint: 'b'.repeat(64) };

test('a successful preflight receipt is parseable and valid for its exact target and manifest', () => {
  const now = new Date('2026-12-17T12:00:00.000Z');
  const receipt = createMigrationReceipt(EXPECTED.targetFingerprint, EXPECTED.manifestFingerprint, [], now);
  const parsed = parseMigrationReceipt(JSON.stringify(receipt));
  assert.deepEqual(parsed, receipt);
  assert.deepEqual(validateMigrationReceipt(receipt, EXPECTED, now), { ok: true });
  assert.match(receipt.id, /^[0-9a-f-]{36}$/);
});

test('malformed, target-mismatched, and manifest-mismatched receipts are rejected', () => {
  const now = new Date('2026-12-17T12:00:00.000Z');
  const receipt = createMigrationReceipt(EXPECTED.targetFingerprint, EXPECTED.manifestFingerprint, [], now);
  assert.equal(parseMigrationReceipt('{not-json'), null);
  assert.equal(parseMigrationReceipt(JSON.stringify({ ...receipt, version: 2 })), null);
  assert.equal(validateMigrationReceipt(receipt, { ...EXPECTED, targetFingerprint: 'c'.repeat(64) }, now).code, 'PREFLIGHT_RECEIPT_TARGET_MISMATCH');
  assert.equal(validateMigrationReceipt(receipt, { ...EXPECTED, manifestFingerprint: 'd'.repeat(64) }, now).code, 'PREFLIGHT_RECEIPT_MANIFEST_MISMATCH');
});

test('stale and future-dated receipts cannot authorize an apply', () => {
  const createdAt = new Date('2026-12-17T12:00:00.000Z');
  const receipt = createMigrationReceipt(EXPECTED.targetFingerprint, EXPECTED.manifestFingerprint, [], createdAt);
  const stale = new Date(createdAt.getTime() + 10 * 60 * 1000 + 1);
  const future = new Date(createdAt.getTime() - 1);
  assert.equal(validateMigrationReceipt(receipt, EXPECTED, stale).code, 'PREFLIGHT_RECEIPT_STALE');
  assert.equal(validateMigrationReceipt(receipt, EXPECTED, future).code, 'PREFLIGHT_RECEIPT_STALE');
});
