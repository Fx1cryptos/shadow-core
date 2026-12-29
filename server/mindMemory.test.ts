import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import type { CreateMindMemoryInput, ReviewMindMemoryInput, MindMemory } from './store.ts';

// Never clear the workstation's real state, including when CI inherits FX1_DATA_DIR.
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mind-fixture-'));
process.env.FX1_DATA_DIR = dir;
process.env.FX1_WORKSTATION_ACCOUNT_ID = 'fx1_account_1';
after(() => fs.rmSync(dir, { recursive: true, force: true }));
const {
  createMindMemory, correctMindMemory, getApprovedMindMemories, getMindMemoryById,
  getMindStatus, listMindMemories, reviewMindMemory, reviewMindMemoryAsAdmin, revokeMindMemory, revokeMindMemoryAsAdmin, loadState, updateState,
} = await import('./store.ts');

let seedCounter = 0;

function clearMindMemories(): void {
  updateState((draft) => {
    draft.mindMemories = [];
  });
  seedCounter = 0;
}

function seedMemory(overrides: Partial<MindMemory> = {}): MindMemory {
  seedCounter += 1;
  const now = new Date().toISOString();
  const base: MindMemory = {
    id: `test-memory-${String(seedCounter).padStart(8, '0')}`,
    ownerOperatorId: 'operator-1',
    ownerAccountId: 'fx1_account_1',
    title: 'Test memory',
    content: 'Test content',
    category: 'general',
    source: 'owner_entry',
    sourceName: 'Owner entry',
    sourceSha256: '0'.repeat(64),
    confidence: 0.5,
    status: 'proposed',
    version: 1,
    createdAt: now,
    updatedAt: now,
  };
  const memory = { ...base, ...overrides };
  updateState((draft) => {
    draft.mindMemories.push(memory);
  });
  return memory;
}

test('createMindMemory stores a proposed memory with provenance', () => {
  clearMindMemories();
  const input: CreateMindMemoryInput = {
    title: 'Remember this',
    content: 'The owner likes dark mode.',
    category: 'personal',
    sourceName: 'Owner entry',
    confidence: 0.9,
  };
  const memory = createMindMemory({
    ownerOperatorId: 'operator-1',
    ownerAccountId: 'fx1_account_1',
    input,
  });
  assert.strictEqual(memory.ownerOperatorId, 'operator-1');
  assert.strictEqual(memory.ownerAccountId, 'fx1_account_1');
  assert.strictEqual(memory.title, 'Remember this');
  assert.strictEqual(memory.status, 'proposed');
  assert.strictEqual(memory.version, 1);
  assert.strictEqual(memory.source, 'owner_entry');
  assert.strictEqual(memory.sourceSha256.length, 64);
  assert.ok(memory.createdAt);
  assert.ok(memory.updatedAt);

  const fetched = getMindMemoryById(memory.id, 'operator-1');
  assert.ok(fetched);
  assert.strictEqual(fetched!.title, 'Remember this');
});

test('listMindMemories returns only the requesting operator’s memories', () => {
  clearMindMemories();
  seedMemory({ ownerOperatorId: 'operator-1', title: 'Memory A' });
  seedMemory({ ownerOperatorId: 'operator-1', title: 'Memory B' });
  seedMemory({ ownerOperatorId: 'operator-2', title: 'Memory C' });

  const op1 = listMindMemories('operator-1');
  assert.strictEqual(op1.length, 2);
  assert.ok(op1.every((m) => m.ownerOperatorId === 'operator-1'));

  const op2 = listMindMemories('operator-2');
  assert.strictEqual(op2.length, 1);
  assert.strictEqual(op2[0].title, 'Memory C');
});

test('getMindMemoryById rejects cross-operator access', () => {
  clearMindMemories();
  const first = seedMemory({ ownerOperatorId: 'operator-1', title: 'Private memory' });

  const own = getMindMemoryById(first.id, 'operator-1');
  assert.ok(own);

  const other = getMindMemoryById(first.id, 'operator-2');
  assert.strictEqual(other, null);

  const missing = getMindMemoryById('nonexistent-id', 'operator-1');
  assert.strictEqual(missing, null);
});

test('reviewMindMemory approves a proposed memory', () => {
  clearMindMemories();
  const memory = seedMemory({ status: 'proposed' });

  const input: ReviewMindMemoryInput = { decision: 'approve' };
  const reviewed = reviewMindMemory(memory.id, 'operator-1', input);
  assert.ok(reviewed);
  assert.strictEqual(reviewed.status, 'approved');
  assert.ok(reviewed.reviewedByOperatorId);
  assert.ok(reviewed.reviewedAt);

  // Re-reviewing an already-reviewed memory should not change it
  const again = reviewMindMemory(memory.id, 'operator-1', { decision: 'reject' });
  assert.strictEqual(again, null);
});

test('reviewMindMemory rejects a proposed memory', () => {
  clearMindMemories();
  const memory = seedMemory({ status: 'proposed' });

  const input: ReviewMindMemoryInput = { decision: 'reject' };
  const reviewed = reviewMindMemory(memory.id, 'operator-1', input);
  assert.ok(reviewed);
  assert.strictEqual(reviewed.status, 'rejected');
});

test('administrator can review another operator proposal without changing its owner', () => {
  clearMindMemories();
  const proposal = seedMemory({ ownerOperatorId: 'analyst-1', status: 'proposed' });
  const reviewed = reviewMindMemoryAsAdmin(proposal.id, 'admin-1', { decision: 'approve' });
  assert.ok(reviewed);
  assert.equal(reviewed.ownerOperatorId, 'analyst-1');
  assert.equal(reviewed.reviewedByOperatorId, 'admin-1');
  assert.equal(reviewed.status, 'approved');
  assert.equal(getApprovedMindMemories('analyst-1').some(m => m.id === proposal.id), true);
  assert.equal(getApprovedMindMemories('admin-1').some(m => m.id === proposal.id), false);
});

test('administrator can revoke another operator memory while preserving ownership', () => {
  clearMindMemories();
  const memory = seedMemory({ ownerOperatorId: 'analyst-2', status: 'approved' });
  const revoked = revokeMindMemoryAsAdmin(memory.id, 'admin-2');
  assert.ok(revoked);
  assert.equal(revoked.ownerOperatorId, 'analyst-2');
  assert.equal(revoked.status, 'revoked');
  assert.ok(revoked.deletedAt);
  assert.equal(getApprovedMindMemories('analyst-2').some(m => m.id === memory.id), false);
});

test('unbound workstation disables MIND isolation and writes', () => {
  const childDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mind-unbound-'));
  const env = { ...process.env, FX1_DATA_DIR: childDir };
  delete env.FX1_WORKSTATION_ACCOUNT_ID;
  const script = [
    "const s = await import('./server/store.ts');",
    "const status = s.getMindStatus('operator-x');",
    "if (status.accountIsolated || status.governanceEnabled || status.retrievalAvailable) process.exit(1);",
    "try { s.createMindMemory({ ownerOperatorId: 'operator-x', input: { title: 'x', content: 'y', category: 'general', sourceName: 'test', confidence: 0.5 } }); process.exit(2); } catch (e) { if (e.name !== 'PersistentStateError') process.exit(3); }"
  ].join(' ');
  const result = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', script], {
    cwd: process.cwd(), env, encoding: 'utf8',
  });
  fs.rmSync(childDir, { recursive: true, force: true });
  assert.equal(result.status, 0, result.stderr || result.stdout);
});

test('revokeMindMemory soft-deletes a memory', () => {
  clearMindMemories();
  const memory = seedMemory({ status: 'approved' });

  const revoked = revokeMindMemory(memory.id, 'operator-1');
  assert.ok(revoked);
  assert.strictEqual(revoked.status, 'revoked');
  assert.ok(revoked.deletedAt);

  // Revoked memory should not appear in listing
  const listed = listMindMemories('operator-1');
  assert.strictEqual(listed.length, 0);

  // Direct lookup should also return null
  const lookup = getMindMemoryById(memory.id, 'operator-1');
  assert.strictEqual(lookup, null);
});

test('correctMindMemory creates a versioned correction record', () => {
  clearMindMemories();
  const original = seedMemory({ status: 'approved', version: 1 });

  const correction = correctMindMemory(original.id, 'operator-1', {
    input: {
      title: 'Corrected title',
      content: 'Corrected content',
      category: 'general',
      sourceName: 'Owner correction',
      confidence: 0.8,
    },
  });
  assert.ok(correction);
  assert.strictEqual(correction.status, 'proposed');
  assert.strictEqual(correction.version, 2);
  assert.strictEqual(correction.supersedesId, original.id);
  assert.strictEqual(correction.source, 'owner_correction');

  // Original is preserved unchanged
  const stillOriginal = getMindMemoryById(original.id, 'operator-1');
  assert.ok(stillOriginal);
  assert.strictEqual(stillOriginal!.title, 'Test memory');
  assert.strictEqual(stillOriginal!.status, 'approved');
});

test('correctMindMemory rejects corrections to non-approved memories', () => {
  clearMindMemories();
  seedMemory({ status: 'proposed' });

  const correction = correctMindMemory(
    'test-memory-00000001',
    'operator-1',
    {
      input: {
        title: 'X',
        content: 'Y',
        category: 'general',
        sourceName: 'Z',
        confidence: 0.5,
      },
    },
  );
  assert.strictEqual(correction, null);
});

test('getApprovedMindMemories returns only approved, non-superseded records', () => {
  clearMindMemories();
  seedMemory({ status: 'approved', title: 'Approved A', supersedesId: undefined });
  seedMemory({ status: 'approved', title: 'Approved B (superseded)', supersedesId: 'some-other-id' });
  seedMemory({ status: 'proposed', title: 'Proposed C' });
  seedMemory({ status: 'rejected', title: 'Rejected D' });
  seedMemory({ status: 'revoked', title: 'Revoked E' });

  const approved = getApprovedMindMemories('operator-1');
  // Only non-superseded approved records
  assert.strictEqual(approved.length, 1);
  assert.strictEqual(approved[0].title, 'Approved A');
});

test('getApprovedMindMemories excludes records from other accounts', () => {
  clearMindMemories();
  seedMemory({ ownerOperatorId: 'operator-1', status: 'approved', title: 'Op1 Approved' });
  seedMemory({ ownerOperatorId: 'operator-2', status: 'approved', title: 'Op2 Approved' });

  const op1 = getApprovedMindMemories('operator-1');
  assert.strictEqual(op1.length, 1);
  assert.strictEqual(op1[0].title, 'Op1 Approved');
});

test('getMindStatus returns accurate counts', () => {
  clearMindMemories();
  seedMemory({ status: 'approved' });
  seedMemory({ status: 'approved' });
  seedMemory({ status: 'proposed' });
  seedMemory({ status: 'rejected' });
  seedMemory({ status: 'revoked' });

  const status = getMindStatus('operator-1');
  assert.strictEqual(status.accountIsolated, true);
  assert.strictEqual(status.governanceEnabled, true);
  assert.strictEqual(status.approvedCount, 2);
  assert.strictEqual(status.proposedCount, 1);
  assert.strictEqual(status.rejectedCount, 1);
  assert.strictEqual(status.revokedCount, 1);
  assert.strictEqual(status.storageType, 'file');
});

test('getMindStatus reports available when storage is healthy', () => {
  clearMindMemories();
  const status = getMindStatus('operator-1');
  assert.ok(status.storageAvailable);
  assert.ok(['operational', 'degraded'].includes(status.status));
});

test('clearMindMemories helper isolates tests', () => {
  clearMindMemories();
  assert.strictEqual(listMindMemories('operator-1').length, 0);
});

test('one operator cannot read or change a different account or legacy unscoped memory', () => {
  clearMindMemories();
  for (const ownerAccountId of ['fx1_account_2', undefined]) {
    const foreign = seedMemory({ ownerAccountId });
    assert.equal(reviewMindMemory(foreign.id, 'operator-1', { decision: 'approve' }), null);
    assert.equal(revokeMindMemory(foreign.id, 'operator-1'), null);
    seedMemory({ ownerAccountId, status: 'approved' });
  }
  assert.deepEqual(listMindMemories('operator-1'), []);
  assert.deepEqual(getApprovedMindMemories('operator-1'), []);
  assert.equal(getMindStatus('operator-1').approvedCount, 0);
});

test('approved lineage and journaled revocation survive interruption and restart', async t => {
  clearMindMemories();
  const operator = 'operator-1';
  const root = seedMemory({ status: 'approved' });
  const middle = seedMemory({ supersedesId: root.id, version: 2 });
  const ids = () => getApprovedMindMemories(operator).map(m => m.id);
  assert.deepEqual(ids(), [root.id]);
  assert.ok(reviewMindMemory(middle.id, operator, { decision: 'approve' }));
  assert.deepEqual(ids(), [middle.id]);
  const tip = seedMemory({ supersedesId: middle.id, version: 3, status: 'approved' });
  assert.ok(revokeMindMemory(middle.id, operator));
  assert.deepEqual(ids(), [tip.id]);
  const fault = t.mock.method(fs, 'appendFileSync', () => { throw new Error('audit unavailable'); });
  assert.throws(() => revokeMindMemory(tip.id, operator));
  assert.throws(ids);
  fault.mock.restore();
  const restarted = await import(`./store.ts?mind-restart=${Date.now()}`);
  assert.deepEqual(restarted.getApprovedMindMemories(operator), []);
  assert.equal(restarted.loadState().mindMemories.find((m: MindMemory) => m.id === tip.id)?.supersedesId, middle.id);
  assert.equal(restarted.readAuditLogs(100).filter((e: { target?: string; action: string }) =>
    e.target === tip.id && e.action === 'mind:memory:revoke').length, 1);
});

test('a correction requires an uninterrupted approved lineage in the same account', () => {
  clearMindMemories();
  const pending = seedMemory();
  const foreign = seedMemory({ ownerAccountId: 'fx1_account_2', status: 'approved' });
  for (const parent of [pending.id, foreign.id, 'missing']) {
    const child = seedMemory({ status: 'approved', version: 2, supersedesId: parent });
    seedMemory({ status: 'approved', version: 3, supersedesId: child.id });
  }
  assert.deepEqual(getApprovedMindMemories('operator-1'), []);
  assert.equal(getMindStatus('operator-1').retrievalAvailable, false);
});
