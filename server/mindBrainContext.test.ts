import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mindMemoryToApprovedKnowledge, memoryContextForProvider } from './mindBrainContext.ts';
import type { MindMemory } from './store.ts';

const memory: MindMemory = {
  id: 'mind-test-1',
  ownerOperatorId: 'operator-1',
  ownerAccountId: 'account-1',
  title: 'Response preference',
  content: 'Use concise responses.',
  category: 'instruction',
  source: 'owner_entry',
  sourceName: 'Owner entry',
  sourceSha256: 'a'.repeat(64),
  confidence: 0.9,
  status: 'approved',
  version: 1,
  createdAt: new Date(0).toISOString(),
  updatedAt: new Date(0).toISOString(),
};

test('MIND category is preserved and instruction category maps to BRAIN instruction kind', () => {
  const mapped = mindMemoryToApprovedKnowledge(memory);
  assert.equal(mapped.recordId, memory.id);
  assert.equal(mapped.category, 'instruction');
  assert.equal(mapped.kind, 'instruction');
});

test('cloud provider receives no MIND context without request-scoped consent', () => {
  const mapped = [mindMemoryToApprovedKnowledge(memory)];
  assert.deepEqual(memoryContextForProvider(mapped, 'cloud', false), []);
  assert.deepEqual(memoryContextForProvider(mapped, 'cloud', true), mapped);
});

test('local and deterministic providers retain MIND context without cloud consent', () => {
  const mapped = [mindMemoryToApprovedKnowledge(memory)];
  assert.deepEqual(memoryContextForProvider(mapped, 'local', false), mapped);
  assert.deepEqual(memoryContextForProvider(mapped, 'deterministic', false), mapped);
});
