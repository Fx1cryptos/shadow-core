import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { inspectDns } from './dns.ts';
import { inspectHeaders } from './headers.ts';
import { createProviders } from './providers.ts';
import { isPublicIp, mailbox } from './validation.ts';

test('normalizes international domains and rejects local names, URLs, address literals and malformed mailboxes', () => {
  assert.deepEqual(mailbox(' Alice+mail@BÜCHER.de '), { address: 'Alice+mail@xn--bcher-kva.de', domain: 'xn--bcher-kva.de' });
  for (const value of ['a@local', 'a@dept.internal', 'a@127.0.0.1', 'a@[::1]', 'a@evil.com/path',
    'a@evil.com\\path', 'a@dept%2elocal', 'a@evil.com:80', 'a..b@example.com', 'a@b@example.com']) {
    assert.equal(mailbox(value), undefined, value);
  }
});

test('allows only global IP literals', () => {
  for (const ip of ['8.8.8.8', '2606:4700::1111']) assert.equal(isPublicIp(ip), true, ip);
  for (const ip of ['169.254.169.254', '127.0.0.1', '100.64.1.1', '198.18.0.1', '203.0.113.1', '255.255.255.255',
    '::ffff:8.8.8.8', '2001:db8::1', 'fe80::1%eth0', '64:ff9b::7f00:1', '2002:7f00:0001::1', 'example.com']) {
    assert.equal(isPublicIp(ip), false, ip);
  }
});

test('DNS distinguishes null MX, split SPF, revoked DKIM, bad policy and transient failures', async () => {
  const resolver = {
    async resolveMx(name: string) {
      assert.equal(name, 'example.com.');
      return [{ exchange: '', priority: 0 }];
    },
    async resolveTxt(name: string) {
      switch (name) {
        case 'example.com.': return [['v=spf1 include:', 'example.net -all'], ['other=record']];
        case '_dmarc.example.com.': return [['v=DMARC1; p=reject; p=none']];
        case 'key._domainkey.example.com.': return [['v=DKIM1; p=']];
        case 'retry._domainkey.example.com.': throw Object.assign(new Error(), { code: 'ETIMEOUT' });
        default: throw Object.assign(new Error(), { code: 'ENODATA' });
      }
    },
  };
  const result = await inspectDns('example.com', ['key', 'retry', 'absent'], resolver);
  assert.deepEqual(result.mx, { status: 'observed', value: [{ exchange: '.', priority: 0 }] });
  assert.deepEqual(result.spf, { status: 'observed', value: { allPolicy: 'fail', usesRedirect: false } });
  assert.equal(result.dmarc.status, 'invalid');
  const currentDmarc = await inspectDns('example.com', [], {
    ...resolver,
    resolveTxt: name => name === '_dmarc.example.com.' ?
      Promise.resolve([['v=DMARC1; p=quarantine; sp=reject; t=y; pct=10']]) : resolver.resolveTxt(name),
  });
  assert.deepEqual(currentDmarc.dmarc, {
    status: 'observed', value: { policy: 'quarantine', subdomainPolicy: 'reject', testing: true, legacyPercent: 10 },
  });
  assert.deepEqual(result.dkim.map(e => e.record), [
    { status: 'observed', value: { keyState: 'revoked' } }, { status: 'unavailable' }, { status: 'not_found' },
  ]);
});

test('header analysis drops raw content and private IPs while preserving unverified claims', () => {
  const result = inspectHeaders('Received: from nowhere ([8.8.8.8])\r\n\t ([10.0.0.1])\r\n' +
    'Subject: content must not survive\r\nAuthentication-Results: untrusted.example.com; spf=pass; dkim=fail\r\n\r\n');
  assert.deepEqual(result, {
    receivedCount: 1, publicRelayCandidates: ['8.8.8.8'],
    authenticationClaims: [{ mechanism: 'spf', result: 'pass' }, { mechanism: 'dkim', result: 'fail' }],
  });
  assert.equal(inspectHeaders('Subject: a\n\nBody'), undefined);
  assert.equal(inspectHeaders('Subject: a\rX-Forged: b'), undefined);
});

test('provider adapters bound destinations and return validated evidence only', async () => {
  const email = 'test.person@example.com';
  const hash = createHash('sha1').update(email).digest('hex').toUpperCase();
  const suffix = 'A'.repeat(35);
  let calls = 0;
  const transport: typeof fetch = async (resource, init) => {
    const url = new URL(String(resource));
    calls++;
    assert.equal(init?.redirect, 'error');
    assert.ok(init?.signal);
    assert.ok(!url.href.includes(email));
    switch (url.origin) {
      case 'https://haveibeenpwned.com':
        assert.equal(url.pathname, '/api/v3/breachedaccount/range/' + hash.slice(0, 6));
        return Response.json([{ hashSuffix: hash.slice(6), websites: ['SyntheticBreach'], unrelated: 'ignored' }]);
      case 'https://api.github.com':
        assert.equal(url.pathname, '/users/example-user');
        return Response.json({ login: 'example-user', type: 'User', email, extra: 'ignored' });
      case 'https://api.abuseipdb.com':
        assert.equal(url.searchParams.get('ipAddress'), '8.8.8.8');
        return Response.json({ data: { ipAddress: '8.8.8.8', abuseConfidenceScore: 12, totalReports: 3, comments: 'ignored' } });
      case 'https://api.pwnedpasswords.com':
        assert.equal(url.pathname, '/range/ABCDE');
        assert.equal(new Headers(init.headers).get('Add-Padding'), 'true');
        return new Response(suffix + ':0\r\n');
      default: throw new Error('Unexpected destination.');
    }
  };
  const services = createProviders({ hibpKey: 'synthetic', abuseIpDbKey: 'synthetic' }, transport);
  assert.deepEqual(await services.breaches(email), { status: 'observed', value: ['SyntheticBreach'] });
  const profile = await services.profile('example-user', email);
  assert.equal(profile.value?.confidence, 'medium');
  assert.ok(!JSON.stringify(profile).includes(email));
  assert.deepEqual(await services.reputation('8.8.8.8'), { status: 'observed', value: { ip: '8.8.8.8', score: 12, reports: 3 } });
  assert.deepEqual(await services.passwordRange('ABCDE'), { status: 'observed', value: suffix + ':0' });
  assert.equal((await services.reputation('127.0.0.1')).status, 'invalid');
  assert.equal((await services.profile('../repos', email)).status, 'invalid');
  assert.equal(calls, 4);
});

test('provider errors, unsafe responses and missing configuration are distinct from no match', async () => {
  const email = 'test.person@example.com';
  const configured = { hibpKey: 'synthetic', abuseIpDbKey: 'synthetic' };
  assert.equal((await createProviders({}).breaches(email)).status, 'not_configured');
  const noMatch = createProviders(configured, async () => new Response(null, { status: 404 }));
  assert.equal((await noMatch.breaches(email)).status, 'not_found');
  assert.equal((await noMatch.profile('example-user', email)).status, 'not_found');
  const rateLimited = createProviders(configured, async () => new Response('sensitive diagnostic', { status: 429 }));
  assert.deepEqual(await rateLimited.breaches(email), { status: 'unavailable' });
  const malformed = createProviders(configured, async () => Response.json({ data: {
    ipAddress: '1.1.1.1', abuseConfidenceScore: 3, totalReports: 1,
  } }));
  assert.deepEqual(await malformed.reputation('8.8.8.8'), { status: 'unavailable' });
  const huge = createProviders(configured, async () => new Response('A'.repeat(65_537)));
  assert.deepEqual(await huge.passwordRange('ABCDE'), { status: 'unavailable' });
});
