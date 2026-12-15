import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';
import { resolveListenHost, resolveStartupMode } from './startupConfig.ts';

const productionArgs = ['--start-mode=production'];
const developmentArgs = ['--start-mode=development'];
const validProductionSecret = '0123456789abcdef0123456789abcdef';
const validDataDirectory = path.resolve(process.cwd(), '.test-tmp', 'shadowcore-data');

test('production listener stays on loopback while development remains reachable on the LAN', () => {
  assert.equal(resolveListenHost('production'), '127.0.0.1');
  assert.equal(resolveListenHost('development'), '0.0.0.0');
});

test('production startup fails when NODE_ENV is missing', () => {
  assert.throws(
    () => resolveStartupMode(productionArgs, {}),
    /Production startup requires NODE_ENV=production/
  );
});

test('production startup rejects invalid and non-production modes', () => {
  assert.throws(
    () => resolveStartupMode(productionArgs, { NODE_ENV: 'development' }),
    /Production startup requires NODE_ENV=production/
  );
  assert.throws(
    () => resolveStartupMode(productionArgs, { NODE_ENV: 'staging' }),
    /Production startup requires NODE_ENV=production/
  );
  assert.throws(
    () => resolveStartupMode(['--start-mode=staging'], { NODE_ENV: 'production' }),
    /Invalid startup mode/
  );
});

test('production startup rejects missing or weak session secrets', () => {
  assert.throws(
    () => resolveStartupMode(productionArgs, { NODE_ENV: 'production' }),
    /FX1_SESSION_SECRET must contain at least 32 bytes/
  );
  assert.throws(
    () => resolveStartupMode(productionArgs, { NODE_ENV: 'production', FX1_SESSION_SECRET: 'too-short' }),
    /FX1_SESSION_SECRET must contain at least 32 bytes/
  );
});

test('production startup requires an absolute durable state directory', () => {
  assert.throws(() => resolveStartupMode(productionArgs, {
    NODE_ENV: 'production', FX1_SESSION_SECRET: validProductionSecret,
  }), /FX1_DATA_DIR must be an absolute path/);
  assert.throws(() => resolveStartupMode(productionArgs, {
    NODE_ENV: 'production', FX1_SESSION_SECRET: validProductionSecret, FX1_DATA_DIR: '.fx1-data',
  }), /FX1_DATA_DIR must be an absolute path/);
});

test('production startup accepts explicit production mode and a sufficiently long secret', () => {
  assert.equal(
    resolveStartupMode(productionArgs, {
      NODE_ENV: 'production', FX1_SESSION_SECRET: validProductionSecret, FX1_DATA_DIR: validDataDirectory,
    }),
    'production'
  );
});

test('explicit development startup remains usable with NODE_ENV unset or development', () => {
  assert.equal(resolveStartupMode(developmentArgs, {}), 'development');
  assert.equal(resolveStartupMode(developmentArgs, { NODE_ENV: 'development' }), 'development');
  assert.throws(
    () => resolveStartupMode(developmentArgs, { NODE_ENV: 'production' }),
    /Development startup requires NODE_ENV/
  );
});

test('startup rejects a missing or duplicate explicit mode argument', () => {
  assert.throws(() => resolveStartupMode([], {}), /explicit --start-mode/);
  assert.throws(
    () => resolveStartupMode([...productionArgs, ...developmentArgs], {
      NODE_ENV: 'production', FX1_SESSION_SECRET: validProductionSecret, FX1_DATA_DIR: validDataDirectory,
    }),
    /explicit --start-mode/
  );
});
