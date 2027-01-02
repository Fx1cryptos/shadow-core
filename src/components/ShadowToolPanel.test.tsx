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
