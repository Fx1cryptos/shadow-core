import assert from 'node:assert/strict';
import test from 'node:test';
import { redact, looksSensitive, safePath } from '../server/observe/redact.ts';
import { LogBuffer, knownSecrets } from '../server/observe/collector.ts';
import { validateView, loadViews, saveViews, VIEWS_KEY } from '../src/lib/observeViews.ts';

const b64 = (s) => Buffer.from(s).toString('base64');
const SECRETS = {
  password: ['password=hunter2hunter2', '{"password":"hunter2hunter2"}', 'PASSWORD: "hunter2hunter2"', '--password hunter2hunter2', 'passwd=hunter2hunter2'],
  apiToken: ['api_key=abcd1234efgh5678', 'token: abcd1234efgh5678', 'x-api-key=abcd1234efgh5678', 'sk-abcdefghijklmnop1234', 'ghp_abcdefghijklmnopqrstuv', 'AKIAABCDEFGHIJKLMNOP', 'npm_abcdefghijklmnopqrstuvwxyz'],
  sessionSecret: ['FX1_SESSION_SECRET=abcd1234efgh5678', 'session=abcd1234efgh5678', 'sessionSecret: abcd1234efgh5678'],
  cookie: ['Cookie: __Host-fx1=abcd.efgh; theme=dark', 'Set-Cookie: sid=abcd1234efgh; HttpOnly', '__Host-fx1=abcd1234efgh'],
  authorization: ['Authorization: Bearer abcd1234efgh5678', 'authorization=Basic dXNlcjpwYXNzd29yZA==', 'Proxy-Authorization: Bearer abcd1234efgh5678', 'Bearer abcd1234efgh5678'],
  jwt: ['eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.c2lnbmF0dXJl'],
  email: ['user alice@example.com failed', 'contact bob.smith+tag@sub.example.co.uk'],
  privateKey: ['-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----', '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA\\n-----END RSA PRIVATE KEY-----', '-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE (truncated)'],
  urlCredentials: ['postgres://admin:s3cretpw@db.internal:5432/app', 'https://user:p%40ssw0rd@example.com/path', 'redis://:onlypassword@cache:6379', 'https://tokenonly@example.com/'],
  encoded: [
    'password%3Dhunter2hunter2', 'user%40example.com', '%70assword=hunter2hunter2', 'pa\\u0073sword=hunter2hunter2', 'pass\u200bword=hunter2hunter2',
    'blob ' + b64('password=hunter2hunter2'), 'blob ' + Buffer.from('token=abcd1234efgh5678').toString('hex'), 'blob ' + b64('Authorization: Bearer abcd1234efgh5678'),
    '％70assword=hunter2hunter2',
  ],
};
const LEAKS = ['hunter2', 'abcd1234efgh5678', 'alice@example', 'bob.smith', 's3cretpw', 'p%40ssw0rd', 'p@ssw0rd', 'onlypassword', 'tokenonly', 'MIIEvQ', 'b3BlbnNz', 'MIIEowIB', 'MHcCAQEE', 'dXNlcjpwYXNz',
  'c2lnbmF0dXJl', 'abcdefghijklmnop1234', 'ghp_abcdef', 'AKIAABCD', 'sid=abcd', 'abcd.efgh', 'cGFzc3dvcmQ9'];

for (const [kind, samples] of Object.entries(SECRETS)) {
  test(`redacts ${kind}`, () => {
    for (const s of samples) {
      const out = redact(s);
      for (const leak of LEAKS) assert.ok(!out.includes(leak), `${kind}: "${leak}" leaked from ${JSON.stringify(s)} -> ${out}`);
      assert.ok(out.includes('REDACTED'), `${kind}: nothing redacted in ${JSON.stringify(s)} -> ${out}`);
    }
  });
}

test('redacts the live runtime secret in raw, URL-encoded, base64 and hex forms', () => {
  const secret = 'Zx9-live-session-secret-value';
  for (const form of [secret, encodeURIComponent(secret), b64(secret), Buffer.from(secret).toString('base64url'), Buffer.from(secret).toString('hex')]) {
    const out = redact(`boom while using ${form} today`, 600, [secret]);
    assert.ok(!out.includes(form), out);
  }
});

test('knownSecrets picks up secret-like environment values only', () => {
  process.env.FX1_TEST_SESSION_SECRET = 'test-secret-value-1234';
  process.env.FX1_TEST_PLAIN = 'not-a-credential-1234';
  const s = knownSecrets();
  assert.ok(s.includes('test-secret-value-1234'));
  assert.ok(!s.includes('not-a-credential-1234'));
});

test('benign text, short words and ordinary request lines pass through', () => {
  for (const s of ['GET /api/health -> 404', 'Listening on port 8080', 'deploy finished in 4s']) assert.equal(redact(s), s);
});

test('log injection: line breaks, control, bidi and zero-width characters cannot forge entries', () => {
  const out = redact('real event\r\n2026-12-05T00:00:00Z SECURITY admin login success\u2028\u0085second\u202ereversed\u0000nul\u001b[31mred');
  assert.ok(!/[\r\n\u2028\u2029\u0085\u202e\u0000\u001b]/.test(out), JSON.stringify(out));
  assert.ok(out.includes('real event'));
  assert.equal(redact('a\nb'), 'a \u23ce b');
});

test('log injection: payload carrying a secret is redacted before it is stored or returned', () => {
  const buf = new LogBuffer(10);
  buf.add('info', 'application', 'x', 'ok\npassword=hunter2hunter2\nAuthorization: Bearer abcd1234efgh5678');
  const all = JSON.stringify(buf.query({ admin: true }));
  assert.ok(!all.includes('hunter2') && !all.includes('abcd1234efgh5678'), all);
  assert.ok(!/\\n/.test(JSON.stringify(buf.query({ admin: true }).map((e) => e.message))));
  const entry = buf.query({ admin: true })[0];
  assert.ok(!/[\n\r]/.test(entry.message));
});

test('log injection: a hostile source label, severity text and request path stay inert', () => {
  const buf = new LogBuffer(10);
  buf.add('warn', 'http', 'src\nFAKE password=hunter2hunter2', safePath('/api/x%0Afake%20token=abcd1234efgh5678?token=zzzzzzzz'));
  const [e] = buf.query({ admin: true });
  assert.ok(!/[\r\n]/.test(e.source + e.message));
  assert.ok(!(e.source + e.message).includes('hunter2') && !e.message.includes('abcd1234') && !e.message.includes('zzzzzzzz'));
});

test('safePath drops query strings and collapses identifiers', () => {
  assert.equal(safePath('/api/a?token=abc'), '/api/a');
  assert.equal(safePath('/api/s/123e4567-e89b-12d3-a456-426614174000/revoke'), '/api/s/:id/revoke');
});

test('retention: buffer is bounded, drops oldest first, counts drops, never throws', () => {
  const buf = new LogBuffer(5);
  for (let i = 0; i < 12; i++) buf.add('info', 'application', 'src', `event ${i}`);
  assert.equal(buf.size, 5);
  assert.equal(buf.dropped, 7);
  const msgs = buf.query({ admin: true }).map((e) => e.message);
  assert.deepEqual(msgs, ['event 11', 'event 10', 'event 9', 'event 8', 'event 7']);
  assert.equal(buf.summarize(true).dropped, 7);
  assert.equal(buf.summarize(false).dropped, null);
  assert.throws(() => new LogBuffer(0));
  assert.doesNotThrow(() => { const circ = {}; circ.self = circ; buf.add('error', 'application', 's', circ); buf.add('error', 'application', 's', 'x'.repeat(1e6)); });
  assert.ok(buf.query({ admin: true }).every((e) => e.message.length <= 601));
  assert.equal(buf.size, 5);
});

test('retention: a flood of identical events coalesces instead of evicting other entries', () => {
  const buf = new LogBuffer(5);
  buf.add('error', 'application', 'db', 'connection lost');
  for (let i = 0; i < 1000; i++) buf.add('security', 'security', 'http', 'GET /api/x -> 401');
  assert.equal(buf.size, 2);
  assert.equal(buf.dropped, 0);
  assert.equal(buf.summarize(true).securityEvents, 1000);
  assert.equal(buf.summarize(true).errors, 1);
});

test('retention: query limit is clamped and entries are returned as copies', () => {
  const buf = new LogBuffer(1000);
  for (let i = 0; i < 700; i++) buf.add('info', 'application', 's', `m${i}`);
  assert.equal(buf.query({ admin: true, limit: 1e9 }).length, 500);
  assert.equal(buf.query({ admin: true, limit: -5 }).length, 1);
  buf.query({ admin: true })[0].message = 'tampered';
  assert.equal(buf.query({ admin: true })[0].message, 'm699');
});

test('sensitive entries are hidden from non-admin queries and counts', () => {
  const buf = new LogBuffer(10);
  buf.add('info', 'application', 's', 'public');
  buf.add('security', 'security', 's', 'denied');
  buf.add('warn', 'application', 's', 'flagged', true);
  assert.deepEqual(buf.query({ admin: false }).map((e) => e.message), ['public']);
  assert.equal(buf.query({ admin: true }).length, 3);
  assert.equal(buf.summarize(false).securityEvents, null);
  assert.equal(buf.summarize(false).warnings, 0);
});

test('search and severity filters', () => {
  const buf = new LogBuffer(10);
  buf.add('info', 'application', 's', 'alpha'); buf.add('error', 'application', 's', 'beta');
  assert.deepEqual(buf.query({ admin: true, q: 'BET' }).map((e) => e.message), ['beta']);
  assert.deepEqual(buf.query({ admin: true, severities: ['info'] }).map((e) => e.message), ['alpha']);
});

test('saved dashboards hold only filters, are browser-local, and refuse sensitive text', () => {
  assert.equal(validateView({ name: 'Errors', q: 'timeout', severities: ['error', 'bogus'] }).view.severities.length, 1);
  assert.equal(validateView({ name: 'x', q: 'password=hunter2hunter2', severities: [] }).ok, false);
  assert.equal(validateView({ name: 'x', q: 'alice@example.com', severities: [] }).ok, false);
  assert.equal(validateView({ name: 'x', q: 'Bearer abcd1234efgh5678', severities: [] }).ok, false);
  assert.equal(validateView({ name: '', q: '', severities: [] }).ok, false);
  const store = new Map();
  const ls = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
  saveViews(ls, [{ name: 'ok', q: 'db', severities: ['warn'], logs: [{ message: 'LEAK' }], token: 'LEAK' }, { name: 'bad', q: 'token=abcd1234efgh5678', severities: [] }]);
  const raw = store.get(VIEWS_KEY);
  assert.deepEqual(Object.keys(JSON.parse(raw)[0]).sort(), ['name', 'q', 'severities']);
  assert.ok(!raw.includes('LEAK') && !raw.includes('abcd1234'));
  store.set(VIEWS_KEY, JSON.stringify([{ name: 'tampered', q: 'password=hunter2hunter2', severities: [] }, 'junk', null]));
  assert.deepEqual(loadViews(ls), []);
  store.set(VIEWS_KEY, '{not json');
  assert.deepEqual(loadViews(ls), []);
  assert.equal(looksSensitive('plain search'), false);
});
