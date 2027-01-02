import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { InventoryResults } from './ShadowToolPanel';

test('inventory keeps imported labels inert, separates units and deduplicates radios', () => {
  const radio = { ssid: '<img>', bssid: 'AA:BB:CC:DD:EE:FF', channel: 6, encryption: 'Open' };
  const html = renderToStaticMarkup(<InventoryResults verified={false} networks={[
    { ...radio, signal: -61, signal_unit: 'dBm' },
    { ...radio, bssid: radio.bssid.toLowerCase(), signal: 70, signal_unit: 'percent' },
  ]} />);
  for (const text of ['Unverified import', '&lt;img&gt;', '-61 dBm', '70%', 'Ch 6: 1']) {
    assert.ok(html.includes(text));
  }
  assert.doesNotMatch(html, /<img/);
});

import { SeverityReport } from './SecurityToolsPanel';
import { parseSummary } from '../lib/securitySummary';

test('summary rejects arbitrary fields, invalid totals and unknown sources before upload', () => {
  const counts = { high: 2, medium: 0, low: 1, info: 0 };
  for (const source of ['constructor', '<img>', 'unknown']) assert.equal(parseSummary({ source, counts }), undefined);
  for (const high of [-1, 1.5, 1000000, '2']) {
    assert.equal(parseSummary({ source: 'ossec', counts: { ...counts, high } }), undefined);
  }
  assert.equal(parseSummary({ source: 'ossec', counts, log: 'private' }), undefined);
  const report = parseSummary({ source: 'ossec', counts })!;
  const html = renderToStaticMarkup(<SeverityReport report={report} />);
  assert.match(html, /Unverified import/);
  assert.match(html, /3 findings/);
  assert.match(html, /Export JSON/);
});

test('dashboard drops expired or invalid reports even when they are out of order', async () => {
  const { activeReports } = await import('./SecurityToolsPanel');
  const report = parseSummary({ source: 'ossec', counts: { high: 1, medium: 0, low: 0, info: 0 } })!;
  const fresh = { ...report, importedAt: new Date(1_001).toISOString() };
  const expired = { ...report, importedAt: new Date(1_000).toISOString() };
  assert.deepEqual(activeReports([fresh, expired, { ...report, importedAt: '' }], 3_601_000), [fresh]);
  assert.deepEqual(activeReports([fresh], 3_601_001), []);
});
