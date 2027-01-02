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

test('MX validates all answers and retains preferred exchanges when capped', async () => {
  const rows = Array.from({length: 21}, (_, i) => ({ exchange: 'mx' + i + '.example.com', priority: 21 - i }));
  const resolver = { resolveMx: async () => rows, resolveTxt: async () => [] };
  const { mx } = await inspectDns('example.com', [], resolver);
  assert.equal(mx.value?.length, 20);
  assert.equal(mx.value?.[0].priority, 1);
  rows.push({ exchange: '.', priority: 0 });
  assert.equal((await inspectDns('example.com', [], resolver)).mx.status, 'invalid');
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
    hops: [{from: undefined, by: undefined, utc: undefined, offset: undefined, relay: '8.8.8.8'}], receivedCount: 1, publicRelayCandidates: ['8.8.8.8'],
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
  assert.deepEqual(await services.breaches(email), { status: 'breaches_found', value: ['SyntheticBreach'] });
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
  assert.equal((await noMatch.breaches(email)).status, 'no_breaches');
  assert.equal((await noMatch.profile('example-user', email)).status, 'not_found');
  const rateLimited = createProviders(configured, async () => new Response('sensitive diagnostic', { status: 429 }));
  assert.deepEqual(await rateLimited.breaches(email), { status: 'rate_limited' });
  const malformed = createProviders(configured, async () => Response.json({ data: {
    ipAddress: '1.1.1.1', abuseConfidenceScore: 3, totalReports: 1,
  } }));
  assert.deepEqual(await malformed.reputation('8.8.8.8'), { status: 'unavailable' });
  const huge = createProviders(configured, async () => new Response('A'.repeat(65_537)));
  assert.deepEqual(await huge.passwordRange('ABCDE'), { status: 'unavailable' });
});

import { checkedAddress, providerGet } from './transport.ts';
import { targetKey } from './validation.ts';

test('connection policy rejects mixed or private results and arbitrary origins', async () => {
  const publicRow = {address:'8.8.8.8', family:4};
  assert.equal(checkedAddress([publicRow]), publicRow);
  assert.equal(checkedAddress([publicRow, {address:'::1', family:6}]), undefined);
  await assert.rejects(providerGet(new URL('https://example.org/'), {signal:AbortSignal.timeout(50)}));
});
test('local references validate by kind; header dates use explicit offsets', () => {
  assert.equal(targetKey('domain','Example.COM'), 'domain:example.com');
  assert.equal(targetKey('ip','127.0.0.1'), undefined);
  assert.equal(targetKey('phone','+15551234567'), 'phone:+15551234567');
  assert.equal(targetKey('wallet','a'.repeat(64)), undefined);
  const data = inspectHeaders('Received: from a.example.com ([8.8.8.8]) by b.example.com; 1 Jan 2026 12:10:00 +0530\nReceived: from invalid; bad');
  assert.equal(data?.hops?.[0].utc,'2026-01-01T06:40:00.000Z');
  assert.equal(data?.hops?.[1].utc,undefined);
  assert.equal(inspectHeaders('Received: a\n'.repeat(51)),undefined);
});
test('provider failures and redirects stay unavailable with no retries', async () => {
  for (const code of [302,401,403,429,500,0]) {
    let count=0;
    const p=createProviders({hibpKey:'fixture',abuseIpDbKey:'fixture'},async()=>{
      count++;
      if (!code) throw new Error('private');
      return new Response(null,{status:code});
    });
    assert.deepEqual(await p.breaches('alice@example.com'),{status:
      code === 302 ? 'failed' : [401,403].includes(code) ? 'unauthorized' : code === 429 ? 'rate_limited' : 'unavailable'});
    assert.deepEqual(await p.reputation('8.8.8.8'),{status:'unavailable'});
    assert.equal(count,2);
  }
});
test('only matching breach catalogue fields survive', async()=>{
  const p=createProviders({},async()=>Response.json([
    {Name:'Example',BreachDate:'2026-01-02',DataClasses:['Email addresses','<script>'],Description:'private'},
    {Name:'Other',BreachDate:'2026-01-02',DataClasses:['Emails']},
  ]));
  assert.deepEqual(await p.details(['Example']),[{name:'Example',date:'2026-01-02',categories:['Email addresses']}]);
});

test('direct HIBP sends one encoded address segment and returns only public metadata', async () => {
  const key = crypto.randomUUID().replaceAll('-', '');
  const email = 'user+tag/box@example.com';
  let calls = 0;
  const provider = createProviders({ hibpKey: key }, async (url, options) => {
    calls++;
    assert.equal(String(url), 'https://haveibeenpwned.com/api/v3/breachedaccount/user%2Btag%2Fbox%40example.com?truncateResponse=false');
    assert.ok(new Headers(options?.headers).get('hibp-api-key') === key);
    assert.ok(new Headers(options?.headers).has('User-Agent'));
    assert.equal(options?.redirect, 'error');
    return Response.json([{ Name:'Example', BreachDate:'2024-01-20', DataClasses:['Passwords','Email addresses'],
      Description:'discarded', extra: email }, { Name:'NameOnly' }]);
  });
  assert.deepEqual(await provider.breaches(email,'direct'), {
    status:'breaches_found', value:['Example','NameOnly'],
    details:[{name:'Example',date:'2024-01-20',categories:['Passwords','Email addresses']}],
  });
  assert.equal(calls,1);
  assert.ok(!JSON.stringify(provider.config).includes(key));
});

test('HIBP failures never trigger a fallback or expose the request', async () => {
  const email = 'sample@example.com';
  assert.deepEqual(await createProviders({}).breaches(email,'direct'), {status:'not_configured'});
  for (const [code,status] of [[400,'invalid'],[401,'unauthorized'],[403,'unauthorized'],[404,'no_breaches'],
    [429,'rate_limited'],[503,'unavailable'],[302,'failed']] as const) {
    for (const mode of ['direct','range'] as const) {
      let calls = 0;
      const provider = createProviders({hibpKey:crypto.randomUUID()},async url => {
        calls++;
        assert.equal(String(url).includes('/range/'),mode === 'range');
        return new Response(email,{status:code});
      });
      assert.deepEqual(await provider.breaches(email,mode),{status});
      assert.equal(calls,1);
    }
  }
});

test('direct HIBP rejects malformed success data', async () => {
  for (const body of ['bad json','[]','{}','[{"Name":123}]','[{"Name":"A","BreachDate":"bad","DataClasses":[]}]']) {
    const provider = createProviders({hibpKey:crypto.randomUUID()},async()=>new Response(body));
    assert.deepEqual(await provider.breaches('user@example.com','direct'),{status:'failed'});
  }
});

test('direct HIBP cancels a stalled request', {timeout:8000}, async () => {
  let aborted = false;
  const provider = createProviders({hibpKey:crypto.randomUUID()},async (_url, init) =>
    new Promise<Response>((_,reject) => {
      const timer = setTimeout(()=>reject(new Error('deadline missed')),6500);
      init?.signal?.addEventListener('abort',()=>{
        clearTimeout(timer);
        aborted = true;
        reject(new Error('synthetic timeout'));
      },{once:true});
    }));
  assert.deepEqual(await provider.breaches('user@example.com','direct'),{status:'unavailable'});
  assert.equal(aborted,true);
});

import { providerLookup } from './transport.ts';
import { Socket } from 'node:net';
import { lookup } from 'node:dns';

test('Node socket requests both DNS callback shapes; real localhost answers fail before connection', async () => {
  for (const all of [true, false]) {
    let requested: boolean | undefined;
    const resolve = providerLookup((_host, options, done) => {
      assert.equal(options.all, true);
      lookup('localhost', options, done);
    });
    await new Promise<void>((accept, reject) => {
      const socket = new Socket();
      socket.once('error', error => {
        if (error.message === 'Provider address unavailable.') accept();
        else reject(error);
      });
      socket.connect({host:'api.github.com', port:443, autoSelectFamily:all,
        lookup(host, options, done) {
          requested = Boolean(options.all);
          resolve(host, options, done);
        },
      });
    });
    assert.equal(requested, all);
  }
});

test('DNS socket callback returns validated arrays or address/family without a second resolution', () => {
  const good = [{address:'8.8.8.8',family:4},{address:'2606:4700:4700::1111',family:6}];
  for (const all of [true,false]) {
    for (const rows of [good, [], [...good,{address:'127.0.0.1',family:4}],
      [...good,{address:'8.8.8.8',family:6}], [{address:'bad',family:4}], null]) {
      let calls = 0;
      const resolve = providerLookup((host, options, done) => {
        assert.equal(host,'api.github.com');
        assert.equal(options.all,true);
        done(rows ? null : new Error('resolution failed'), rows ?? []);
      });
      resolve('api.github.com',{all},(error, value, family) => {
        calls++;
        if (rows !== good) return assert.ok(error);
        assert.ifError(error);
        assert.deepEqual(value, all ? good : good[0].address);
        assert.equal(family, all ? undefined : 4);
      });
      assert.equal(calls,1);
    }
  }
});

test('range validates nonmatching rows before reporting no match', async () => {
  for (const websites of [['Example'],null]) {
    const provider = createProviders({hibpKey:crypto.randomUUID()},async()=>Response.json([
      {hashSuffix:'A'.repeat(34),websites},
    ]));
    assert.equal((await provider.breaches('user@example.com','range')).status,websites?'no_breaches':'failed');
  }
});

test('empty profile email cannot establish a link to a local reference', async () => {
  const providers = createProviders({}, async () => Response.json({ login: 'sample', type: 'User', email: '' }));
  assert.equal((await providers.profile('sample', '')).value?.confidence, 'low');
});

test('Received timestamps reject normalized dates and preserve day rollover', () => {
  const time = (date: string) => inspectHeaders('Received: from mail.example.com; ' + date)?.hops?.[0].utc;
  assert.equal(time('31 Feb 2026 12:00:00 +0000'), undefined);
  assert.equal(time('1 Mar 2026 24:00:00 +0000'), undefined);
  assert.equal(time('1 Mar 2026 12:00:00 -0000'), undefined);
  assert.equal(time('Thu, 29 Feb 2024 23:45 -0330'), '2024-03-01T03:15:00.000Z');
});
