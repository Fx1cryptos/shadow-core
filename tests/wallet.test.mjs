import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, writeFile, chmod, rm, mkdir, readFile } from 'node:fs/promises';
import { once } from 'node:events';
import { randomBytes, scryptSync } from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import net from 'node:net';
import os from 'node:os';
import { base58, bech32m } from '@scure/base';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { getNetwork, validateAddress, base58check } from '../server/wallet/networks.ts';
import { createWalletService } from '../server/wallet/providers.ts';
import { researchCase, researchPublicKey, verifySignature } from '../server/wallet/crypto.ts';
import { inspectTools } from '../server/wallet/tools.ts';
import { readPublicWallet, displayUnits } from '../src/lib/publicWallet.ts';

const evm = '0x' + '12'.repeat(20);
const sol = base58.encode(new Uint8Array(32).fill(2));
const tron = base58check.encode(Uint8Array.of(65, ...new Uint8Array(20).fill(4)));
const txid = '33'.repeat(32);
const btc = researchCase.address;

test('checks address encoding, checksum and network without guessing an EVM chain', () => {
  const testnet = base58check.encode(Uint8Array.of(111, ...new Uint8Array(20)));
  const witness = bech32m.encode('bc', [1, ...bech32m.toWords(new Uint8Array(32))]);
  assert.equal(validateAddress(getNetwork('bitcoin'), btc), btc);
  assert.equal(validateAddress(getNetwork('bitcoin'), witness.toUpperCase()), witness);
  assert.throws(() => validateAddress(getNetwork('bitcoin-testnet'), btc), { status: 400 });
  assert.equal(validateAddress(getNetwork('bitcoin-testnet'), testnet), testnet);
  assert.throws(() => validateAddress(getNetwork('bitcoin'), btc.slice(0, -1) + 'p'), { status: 400 });
  assert.equal(validateAddress(getNetwork('solana'), sol), sol);
  assert.equal(validateAddress(getNetwork('tron'), tron), tron);
  assert.throws(() => validateAddress(getNetwork('tron'), sol), { status: 400 });
  const checksummed = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
  assert.equal(validateAddress(getNetwork('ethereum'), checksummed), checksummed.toLowerCase());
  assert.throws(() => validateAddress(getNetwork('base'), checksummed.replace('Aeb','aeb')), { status: 400 });
});

test('read-only wallet adapter calls account consent and chain ID, never signing or switching', async () => {
  const calls = [];
  const provider = { request: async ({ method }) => {
    calls.push(method); return method === 'eth_chainId' ? '0x2105' : [evm];
  } };
  assert.deepEqual(await readPublicWallet(provider, [getNetwork('base')]), { network: 'base', address: evm });
  assert.deepEqual(calls, ['eth_requestAccounts', 'eth_chainId']);
  await assert.rejects(() => readPublicWallet(provider, [getNetwork('ethereum')]), /unsupported network/i);
  assert.equal(displayUnits('9007199254740993', 18), '0.009007199254740993');
});

test('verifies BIP340 vector 0 and ECDSA using disposable material; rejects modified vectors and invalid points', () => {
  const key = 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9';
  const msg = '00'.repeat(32);
  const signature = 'e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0';
  assert.equal(verifySignature('bip340', key, msg, signature), true);
  assert.equal(verifySignature('bip340', key, '01'.repeat(32), signature), false);
  const { secretKey, publicKey } = secp256k1.keygen();
  const digest = randomBytes(32);
  const compact = secp256k1.sign(digest, secretKey, { prehash: false });
  secretKey.fill(0);
  const hex = d => Buffer.from(d).toString('hex');
  assert.equal(verifySignature('ecdsa', hex(publicKey), hex(digest), hex(compact)), true);
  assert.equal(verifySignature('ecdsa', hex(publicKey), msg, hex(compact)), false);
  assert.throws(() => researchPublicKey('02' + 'ff'.repeat(32)), { status: 400 });
  const result = researchPublicKey(researchCase.publicKey, btc);
  assert.equal(result.valid, true);
  assert.equal(result.comparison.addressType, 'P2SH');
  assert.equal(result.comparison.match, 'P2SH-P2WPKH');
});

const rpcResponse = (request, result) => Response.json({ jsonrpc: '2.0', id: request.id, result });
test('failover validates chain identity, uses fixed read-only EVM methods, and caches attributed exact amounts', async () => {
  let clock = 1_700_000_000_000;
  const calls = [];
  const service = createWalletService(async (url, opts) => {
    const request = JSON.parse(opts.body);
    calls.push([url.hostname, request.method]);
    assert.equal(opts.redirect, 'error');
    if (url.hostname === 'wrong.invalid') return rpcResponse(request, '0x1');
    const result = {
      eth_chainId: '0x2105', eth_blockNumber: '0x12', eth_getBalance: '0x20000000000001',
      eth_getCode: '0x00', eth_getTransactionReceipt: { transactionHash: '0x' + txid, blockNumber: '0x12', status: '0x0' },
    }[request.method];
    if (request.method === 'eth_call') {
      const selector = request.params[0].data.slice(0, 10);
      return rpcResponse(request, '0x' + ({ '0x313ce567': '12', '0xdd62ed3e': '22', '0x70a08231': '01' }[selector]).padStart(64, '0'));
    }
    return rpcResponse(request, result);
  }, { FX1_WALLET_BASE_URL: 'https://wrong.invalid', FX1_WALLET_BASE_FALLBACK_URL: 'https://right.invalid/secret-path' }, () => clock);
  const first = await service.inspect('base', evm, false, evm, evm);
  assert.equal(first.native.amount, '9007199254740993');
  assert.equal(first.tokens[0].allowance.amount, '34');
  assert.match(first.source.provider, /fallback/);
  assert.ok(!JSON.stringify(first).includes('secret-path'));
  const count = calls.length;
  assert.equal(await service.inspect('base', evm, false, evm, evm), first);
  await assert.rejects(() => service.inspect('base', evm, true), { status: 503 });
  assert.equal(calls.length, count);
  clock += 16_000;
  assert.notEqual((await service.inspect('base', evm, false, evm, evm)).source.retrievedAt, first.source.retrievedAt);
  const tx = await service.transaction('base', '0x' + txid, false);
  assert.equal(tx.status, 'confirmed'); assert.equal(tx.success, false);
  assert.deepEqual(calls.filter(([h]) => h === 'wrong.invalid').map(([, method]) => method), Array(3).fill('eth_chainId'));
});

test('Bitcoin, Solana and TRON adapters validate provider identity and normalize provider responses', async () => {
  const service = createWalletService(async (url, opts) => {
    if (url.hostname === 'btc.invalid') {
      if (url.pathname === '/block-height/0') return new Response('000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f');
      if (url.pathname.endsWith('/txs')) return Response.json([{ txid, status: { confirmed: false } }]);
      if (url.pathname.endsWith('/utxo')) return Response.json([{ txid, status: { confirmed: true }, value: 50, vout: 0 }]);
      return Response.json({ chain_stats: { funded_txo_sum: 500, spent_txo_sum: 450 } });
    }
    const req = JSON.parse(opts.body);
    if (url.hostname === 'sol.invalid') {
      if (req.method === 'getBalance') return new Response('{"jsonrpc":"2.0","id":' + req.id + ',"result":{"value":9007199254740993}}');
      return rpcResponse(req, { getGenesisHash: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d',
        getTokenAccountsByOwner: { value: [{ account: { data: { parsed: { info: { owner: sol, mint: sol, tokenAmount: { amount: '42', decimals: 6 } } } } } }] },
        getSignaturesForAddress: [{ signature: base58.encode(new Uint8Array(64).fill(2)), slot: 100 }],
      }[req.method]);
    }
    if (url.pathname === '/jsonrpc') return rpcResponse(req, '0x2b6653dc');
    assert.equal(req.address, tron);
    return Response.json({ address: tron, balance: 42 });
  }, { FX1_WALLET_BITCOIN_URL: 'https://btc.invalid', FX1_WALLET_SOLANA_URL: 'https://sol.invalid', FX1_WALLET_TRON_URL: 'https://tron.invalid' });
  const bitcoin = await service.inspect('bitcoin', btc, false);
  assert.equal(bitcoin.utxos[0].sats, '50'); assert.equal(bitcoin.transactions[0].confirmed, false);
  const solana = await service.inspect('solana', sol, false);
  assert.equal(solana.native.amount, '9007199254740993'); assert.equal(solana.tokens[0].amount, '42');
  assert.equal((await service.inspect('tron', tron, false)).native.amount, '42');
});

test('provider failures do not create balances or expose configuration', async () => {
  const env = { FX1_WALLET_ETHEREUM_URL: 'https://private.invalid/?token=hidden-value' };
  const service = createWalletService(async () => new Response(null, { status: 429 }), env);
  await assert.rejects(() => service.inspect('ethereum', evm, false), { status: 429 });
  assert.match(JSON.stringify(service.status(getNetwork('ethereum'))), /"status":"error"/);
  assert.doesNotMatch(JSON.stringify(service.status(getNetwork('ethereum'))), /private\.invalid|hidden-value/);
  await assert.rejects(() => createWalletService(async () => new Response('broken'), env).inspect('ethereum', evm, false), { status: 502 });
  await assert.rejects(() => createWalletService(async () => { throw new Error('hidden'); }, env).inspect('ethereum', evm, false), { status: 502 });
});

test('tool inventory detects only executable files on an absolute PATH and never runs them', async t => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'fx1-tools-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(path.join(dir, 'slither'), 'throw if executed', { mode: 0o700 });
  await mkdir(path.join(dir, 'frida'), { mode: 0o700 });
  const tools = inspectTools(dir);
  assert.equal(tools.find(t => t.id === 'slither').installed, true);
  assert.equal(tools.find(t => t.id === 'frida').installed, false);
  assert.ok(tools.every(t => t.execution === 'not-enabled'));
});

test('Express enforces wallet access, preserves owner-isolated watchlists and audit through restart', async t => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'fx1-wallet-http-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const now = new Date().toISOString();
  const salt = randomBytes(16).toString('hex');
  const password = randomBytes(24).toString('hex');
  const passwordHash = salt + ':' + scryptSync(password, salt, 64).toString('hex');
  const operators = ['admin','analyst','viewer'].map(role => ({ id: role, username: role + '-fixture', role, createdAt: now, passwordHash }));
  const audit = JSON.stringify({ id: 'prior', timestamp: now, action: 'fixture' }) + '\n';
  await writeFile(path.join(dir,'state.json'), JSON.stringify({ version: 1, operators, settings: { airGapForced: true } }), { mode: 0o600 });
  await writeFile(path.join(dir,'audit.jsonl'), audit, { mode: 0o600 });
  const secret = randomBytes(32).toString('hex');
  let latest;
  async function boot() {
    const server = net.createServer().listen(0, '127.0.0.1');
    await once(server, 'listening');
    const port = server.address().port;
    await new Promise(resolve => server.close(resolve));
    const entry = fileURLToPath(new URL('../server.ts', import.meta.url));
    const child = spawn(process.execPath, [entry], { cwd: dir, stdio: 'ignore',
      env: { PATH: process.env.PATH, NODE_ENV: 'production', PORT: String(port), FX1_OWNER_ID: 'admin', FX1_DATA_DIR: dir, FX1_SESSION_SECRET: secret } });
    const closed = once(child,'close');
    latest = async () => { child.kill(); await closed; };
    const request = (route, token, options = {}) => fetch('http://127.0.0.1:' + port + route, {
      ...options, headers: { 'content-type': 'application/json', 'X-FX1-Client': 'studio', ...(token && { authorization: 'Bearer ' + token }), ...options.headers },
    });
    for (let attempt = 0; attempt < 100; attempt++) {
      try { if ((await request('/livez')).ok) return request; } catch {}
      await new Promise(resolve => setTimeout(resolve, 30));
    }
    throw new Error('Synthetic fixture did not start');
  }
  t.after(async () => { await latest?.(); });
  let request = await boot();
  const login = async role => {
    const response = await request('/api/auth/login', null, { method: 'POST', body: JSON.stringify({ username: role + '-fixture', password }),
      headers: { 'X-FX1-Client': 'test' } });
    assert.equal(response.status, 200);
    return (await response.json()).token;
  };
  const admin = await login('admin'), analyst = await login('analyst'), viewer = await login('viewer');
  const addressBody = { method: 'POST', body: JSON.stringify({ network: 'ethereum', address: evm }) };
  assert.equal((await request('/api/wallets/watchlist', null)).status, 401);
  assert.equal((await request('/api/wallets/watchlist', viewer)).status, 403);
  assert.equal((await request('/api/wallets/watchlist', admin, addressBody)).status, 204);
  assert.equal((await request('/api/wallets/watchlist', admin, addressBody)).status, 204);
  assert.equal((await request('/api/wallets/inspect', admin, addressBody)).status, 503);
  assert.equal((await request('/api/wallets/inspect', admin, { method: 'POST', body: JSON.stringify({ preimage: 'x'.repeat(5000) }) })).status, 413);
  assert.deepEqual((await (await request('/api/wallets/watchlist', analyst)).json()).wallets, []);
  await latest();
  request = await boot();
  const watch = await request('/api/wallets/watchlist', admin);
  assert.equal(watch.headers.get('cache-control'), 'private, no-store');
  assert.equal((await watch.json()).wallets.length, 1);
  for (let i = 0; i < 12; i++) assert.equal((await request('/api/wallets/inspect', admin, addressBody)).status, 503);
  assert.equal((await request('/api/wallets/inspect', admin, addressBody)).status, 429);
  const saved = JSON.parse(await readFile(path.join(dir, 'state.json'), 'utf8'));
  assert.equal(saved.operators[0].passwordHash, passwordHash);
  const contents = await readFile(path.join(dir, 'audit.jsonl'), 'utf8');
  assert.ok(contents.startsWith(audit));
  assert.match(contents, /wallet:watchlist:add/); assert.doesNotMatch(contents, new RegExp(password));
});
