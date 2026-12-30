import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildSystemHealthSnapshot } from './heart.ts';

test('HEART does not report browser-only EAR and EYES as server-verified', async () => {
  const snapshot = await buildSystemHealthSnapshot();
  const ears = snapshot.modules.find((module) => module.id === 'fx1.ears');
  const eyes = snapshot.modules.find((module) => module.id === 'fx1.eyes');

  assert.ok(ears);
  assert.ok(eyes);
  assert.equal(ears.state, 'degraded');
  assert.equal(ears.health, 'unknown');
  assert.equal(ears.metrics?.serverVerified, false);
  assert.equal(ears.metrics?.microphoneRequiresUserPermission, true);
  assert.equal(eyes.state, 'degraded');
  assert.equal(eyes.health, 'unknown');
  assert.equal(eyes.metrics?.serverVerified, false);
  assert.equal(eyes.metrics?.cameraRequiresUserPermission, true);
});
