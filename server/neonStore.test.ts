import assert from 'node:assert/strict';
import test from 'node:test';
import { inspectNeonConfiguration, verifyNeonTarget } from './neonStore.ts';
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
  assert.equal(inspectNeonConfiguration({
    FX1_NEON_DATABASE_URL: 'postgresql://user:pass@host.neon.tech/neondb',
    FX1_NEON_PROJECT_ID: 'polished-silence-80760517',
    FX1_NEON_BRANCH_ID: 'br-weathered-firefly-bbpvp4pl',
  }).configured, false);
  assert.equal(inspectNeonConfiguration({
    FX1_NEON_DATABASE_URL: 'postgresql://user:pass@host.neon.tech/neondb',
    FX1_NEON_PROJECT_ID: 'polished-silence-80760517',
    FX1_NEON_BRANCH_ID: 'br-weathered-firefly-bbpvp4pl',
    FX1_NEON_ALLOW_RECOVERY_MIGRATION: 'true',
  }).configured, true);
  assert.equal(inspectNeonConfiguration({}).configured, false);
});

test('Neon target verification binds project, branch, and connection host to the read-only control-plane response', async () => {
  const env = {
    FX1_NEON_DATABASE_URL: 'postgresql://user:pass@ep-approved.us-east-2.aws.neon.tech/neondb',
    FX1_NEON_PROJECT_ID: 'polished-silence-80760517',
    FX1_NEON_BRANCH_ID: 'br-super-forest-bbnh7sgr',
    FX1_NEON_API_KEY: 'synthetic-test-key',
  };
  let calledUrl = '';
  let authorizationHeader = '';
  const matchingFetch: typeof fetch = async (input, init) => {
    calledUrl = String(input);
    authorizationHeader = new Headers(init?.headers).get('authorization') || '';
    return new Response(JSON.stringify({ endpoints: [{
      project_id: env.FX1_NEON_PROJECT_ID,
      branch_id: env.FX1_NEON_BRANCH_ID,
      host: 'ep-approved.us-east-2.aws.neon.tech',
    }] }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  assert.equal(await verifyNeonTarget(env, matchingFetch), 'verified');
  assert.match(calledUrl, /projects\/polished-silence-80760517\/branches\/br-super-forest-bbnh7sgr\/endpoints$/);
  assert.equal(authorizationHeader, 'Bearer synthetic-test-key');

  const wrongEndpointFetch: typeof fetch = async () => new Response(JSON.stringify({ endpoints: [{
    project_id: env.FX1_NEON_PROJECT_ID,
    branch_id: env.FX1_NEON_BRANCH_ID,
    host: 'ep-other.us-east-2.aws.neon.tech',
  }] }), { status: 200 });
  assert.equal(await verifyNeonTarget(env, wrongEndpointFetch), 'mismatch');
  assert.equal(await verifyNeonTarget({ ...env, FX1_NEON_API_KEY: '' }, matchingFetch), 'not_configured');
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
      kind: 'lesson',
      category: 'operations',
    },
    {
      recordId: '22222222-2222-4222-8222-222222222222',
      title: 'Network ports',
      content: 'Only authorized ports are in scope.',
      sourceName: 'owner lesson',
      sourceSha256: 'b'.repeat(64),
      confidence: 0.8,
      version: 1,
      kind: 'lesson',
      category: 'security',
    },
    {
      recordId: '33333333-3333-4333-8333-333333333333',
      title: 'Persistent instruction',
      content: 'Prefer concise answers for incident response checklist questions.',
      sourceName: 'owner instruction',
      sourceSha256: 'c'.repeat(64),
      confidence: 1,
      version: 1,
      kind: 'instruction',
      category: 'preferences',
    },
  ];
  assert.deepEqual(
    retrieveApprovedKnowledge('incident response checklist', knowledge).map((item) => item.recordId),
    [knowledge[0].recordId],
  );
  assert.deepEqual(retrieveApprovedKnowledge('unrelated weather', knowledge), []);
});
