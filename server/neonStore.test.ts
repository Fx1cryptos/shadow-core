import assert from 'node:assert/strict';
import test from 'node:test';
import { inspectNeonConfiguration } from './neonStore.ts';
import { retrieveApprovedKnowledge } from './brain.ts';
import type { ApprovedKnowledge } from './learning.ts';

test('Neon configuration is fail-closed and requires exact project, branch, and Neon host', () => {
  assert.deepEqual(
    inspectNeonConfiguration({
      FX1_NEON_DATABASE_URL: 'postgresql://user:pass@host.neon.tech/neondb',
      FX1_NEON_PROJECT_ID: 'polished-silence-80760517',
      FX1_NEON_BRANCH_ID: 'br-super-forest-bbnh7sgr',
    }),
    {
      configured: true,
      projectMatches: true,
      branchMatches: true,
      neonHost: true,
    },
  );
  assert.equal(inspectNeonConfiguration({
    FX1_NEON_DATABASE_URL: 'postgresql://user:pass@localhost/neondb',
    FX1_NEON_PROJECT_ID: 'polished-silence-80760517',
    FX1_NEON_BRANCH_ID: 'br-super-forest-bbnh7sgr',
  }).configured, false);
  assert.equal(inspectNeonConfiguration({}).configured, false);
});

test('approved knowledge retrieval is bounded and term-ranked', () => {
  const knowledge: ApprovedKnowledge[] = [
    {
      recordId: '11111111-1111-4111-8111-111111111111',
      title: 'Incident response',
      content: 'Use the documented incident response checklist.',
      sourceName: 'owner lesson',
      sourceSha256: 'a'.repeat(64),
      confidence: 0.9,
      version: 1,
    },
    {
      recordId: '22222222-2222-4222-8222-222222222222',
      title: 'Network ports',
      content: 'Only authorized ports are in scope.',
      sourceName: 'owner lesson',
      sourceSha256: 'b'.repeat(64),
      confidence: 0.8,
      version: 1,
    },
  ];
  assert.deepEqual(
    retrieveApprovedKnowledge('incident response checklist', knowledge).map((item) => item.recordId),
    [knowledge[0].recordId],
  );
  assert.deepEqual(retrieveApprovedKnowledge('unrelated weather', knowledge), []);
});
