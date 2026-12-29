import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {pwaIdentity} from '../../vite.config';
import App from '../App';
import {AuthGate} from '../components/AuthGate';

test('browser, social previews, and installed app share the SHADOWCORE identity', () => {
  const html = readFileSync(new URL('../../index.html', import.meta.url), 'utf8');
  const {name, short_name, description} = pwaIdentity;
  assert.equal(name, 'SHADOWCORE — AI Mind');
  assert.equal(short_name, 'SHADOWCORE');
  assert.ok(html.includes(`<title>${name}</title>`));
  assert.ok(html.includes(`property="og:title" content="${name}"`));
  assert.ok(html.includes(`name="apple-mobile-web-app-title" content="${short_name}"`));
  assert.ok(html.includes(`name="description" content="${description}"`));
  assert.ok(html.includes(`property="og:description" content="${description}"`));
});

test('authentication and startup show the SHADOWCORE identity', () => {
  const login = renderToStaticMarkup(createElement(AuthGate, {
    needsSetup: false, hasEnvPasscode: false, onAuthenticated: () => {},
  }));
  assert.match(login, /<h1\b[^>]*>\s*SHADOWCORE\s*<\/h1>/);
  assert.match(login, /Sign in with your local SHADOWCORE operator credentials\./);
  assert.match(renderToStaticMarkup(createElement(App)), /Initializing SHADOWCORE Heart\.\.\./);
});
