import { base58 } from '@scure/base';
import type { WalletNetwork, WalletObservation, TransactionObservation } from '../../src/types/wallet.ts';
import { getNetwork, validateAddress, WalletError } from './networks.ts';

type JSONObject = Record<string, unknown>;
const bad = () => new WalletError(502, 'Provider returned unverified or malformed data.');
function object(v: unknown): JSONObject {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) throw bad();
  return v as JSONObject;
}
function array(v: unknown): unknown[] { if (!Array.isArray(v)) throw bad(); return v; }
function integer(v: unknown): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) throw bad();
  return v;
}
function units(v: unknown): string {
  if (typeof v === 'string' && /^\d{1,78}$/.test(v)) return BigInt(v).toString();
  return String(integer(v));
}
function hex(v: unknown): bigint {
  if (typeof v !== 'string' || !/^0x(?:0|[1-9a-f][0-9a-f]{0,63})$/i.test(v)) throw bad();
  return BigInt(v);
}
function hash(v: unknown, evm = false): string {
  if (typeof v !== 'string' || !(evm ? /^0x[\da-f]{64}$/i : /^[\da-f]{64}$/i).test(v)) throw bad();
  return v.toLowerCase();
}
function solKey(v: unknown, length: number): string {
  try { if (typeof v === 'string' && v.length <= 88 && base58.decode(v).length === length) return v; } catch {}
  throw bad();
}

const genesis: Record<string, string> = {
  bitcoin: '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f',
  'bitcoin-testnet': '000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943',
  solana: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d',
};
async function finishAll<T extends readonly unknown[]>(promises: { [K in keyof T]: Promise<T[K]> }): Promise<T> {
  const results = await Promise.allSettled(promises);
  for (const r of results) if (r.status === 'rejected') throw r.reason;
  return results.map(r => (r as PromiseFulfilledResult<unknown>).value) as unknown as T;
}
const protocol = { bitcoin: 'Esplora', evm: 'EVM JSON-RPC', solana: 'Solana JSON-RPC', tron: 'TRON Solidity API' };

function endpoint(url: string | undefined): string | undefined {
  if (!url) return;
  try {
    const parsed = new URL(url);
    if (parsed.protocol === 'https:' && !parsed.username && !parsed.password && !parsed.hash) return parsed.href;
  } catch {}
}

export function createWalletService(transport: typeof fetch = fetch, env = process.env, now = Date.now) {
  const cache = new Map<string, { until: number; value: WalletObservation }>();
  const health = new Map<string, { status: 'observed' | 'error'; checkedAt: string }>();
  let active = 0;
  let seq = 0;
  const slots = (network: WalletNetwork) => {
    const prefix = 'FX1_WALLET_' + network.id.toUpperCase().replaceAll('-', '_');
    return ['', '_FALLBACK'].map((suffix, index) => {
      const variable = prefix + suffix + '_URL';
      return { variable, url: endpoint(env[variable]), name: protocol[network.family] + (index ? ' fallback' : ' primary') };
    });
  };
  function status(network: WalletNetwork) {
    return slots(network).map(slot => ({
      provider: slot.name, configuration: slot.variable,
      status: !slot.url ? (env[slot.variable] ? 'invalid_configuration' : 'needs_configuration') :
        health.get(slot.variable)?.status ?? 'configured_not_checked',
      checkedAt: slot.url ? health.get(slot.variable)?.checkedAt ?? null : null,
    }));
  }
  async function request(base: string, route = '', body?: JSONObject, text = false): Promise<unknown> {
    const url = new URL(base);
    if (route) url.pathname = url.pathname.replace(/\/$/, '') + route;
    try {
      const response = await transport(url, {
        method: body ? 'POST' : 'GET', redirect: 'error', signal: AbortSignal.timeout(4000),
        headers: { Accept: text ? 'text/plain' : 'application/json', ...(body && { 'Content-Type': 'application/json' }) },
        body: body ? JSON.stringify(body) : undefined,
      });
      if (!response.ok) {
        await response.body?.cancel();
        if (response.status === 404 && route.startsWith('/tx/'))
          throw new WalletError(404, 'Transaction not found by provider.');
        if (response.status === 429) throw new WalletError(429, 'The provider rate limit was reached. Try again shortly.');
        throw new WalletError(502, 'The blockchain provider could not complete the request.');
      }
      if (!response.body) throw bad();
      const reader = response.body.getReader();
      const decoder = new TextDecoder('utf-8', { fatal: true });
      let size = 0;
      let data = '';
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.byteLength;
          if (size > 1_048_576) throw bad();
          data += decoder.decode(value, { stream: true });
        }
        data += decoder.decode();
      } finally { await reader.cancel(); }
      if (text) return data.trim();
      // Node 24 supplies the original numeric lexeme. Preserve unsigned integers larger than Number.MAX_SAFE_INTEGER.
      type ParseContext = { source?: string };
      const parse = JSON.parse as (s: string, reviver: (k: string, v: unknown, c?: ParseContext) => unknown) => unknown;
      return parse(data, (_k, v, ctx) => typeof v === 'number' && !Number.isSafeInteger(v) &&
        ctx?.source && /^\d{1,78}$/.test(ctx.source) ? ctx.source : v);
    } catch (err) {
      if (err instanceof WalletError) throw err;
      throw new WalletError(502, 'The blockchain provider did not return a usable response.');
    }
  }
  const rpc = async (url: string, method: string, params: unknown[] = [], route = '') => {
    const id = ++seq;
    const output = object(await request(url, route, { jsonrpc: '2.0', id, method, params }));
    if (output.id !== id || output.jsonrpc !== '2.0' || output.error || !('result' in output)) throw bad();
    return output.result;
  };
  async function verify(network: WalletNetwork, url: string): Promise<string> {
    switch (network.family) {
      case 'evm':
        if (String(hex(await rpc(url, 'eth_chainId'))) !== network.chainId) throw bad();
        return 'JSON-RPC chain ID';
      case 'bitcoin':
        if (await request(url, '/block-height/0', undefined, true) !== genesis[network.id]) throw bad();
        return 'Genesis block hash';
      case 'solana':
        if (await rpc(url, 'getGenesisHash') !== genesis.solana) throw bad();
        return 'Genesis block hash';
      case 'tron':
        if (hex(await rpc(url, 'eth_chainId', [], '/jsonrpc')) !== 0x2b6653dcn) throw bad();
        return 'TRON EVM chain ID';
    }
  }
  async function read(network: WalletNetwork, address: string, url: string, token?: string, spender?: string): Promise<Omit<WalletObservation, 'source' | 'network' | 'address'>> {
    const native = (amount: string, finality: string) => ({ amount, finality, symbol: network.symbol, decimals: network.decimals });
    if (network.family === 'evm') {
      const block = await rpc(url, 'eth_blockNumber');
      hex(block);
      const balance = await rpc(url, 'eth_getBalance', [address, block]);
      const coverage = ['Native balance at the observed block; not final. NFT, approvals history, and address transaction indexing are not available.'];
      const result = { native: native(String(hex(balance)), 'Latest block at retrieval; may change before finality'), coverage };
      if (!token) return result;
      const code = await rpc(url, 'eth_getCode', [token, block]);
      if (code === '0x') throw new WalletError(422, 'No contract code exists for this token address at the observed block.');
      if (typeof code !== 'string' || !/^0x(?:[a-f\d]{2})+$/i.test(code)) throw bad();
      const pad = (v: string) => v.slice(2).padStart(64, '0');
      const call = async (data: string) => {
        const value = await rpc(url, 'eth_call', [{ to: token, data, gas: '0x30d40' }, block]);
        if (typeof value !== 'string' || !/^0x[a-f\d]{64}$/i.test(value)) throw bad();
        return BigInt(value);
      };
      const [amount, decimals, allowance] = await finishAll([
        call('0x70a08231' + pad(address)), call('0x313ce567'),
        spender ? call('0xdd62ed3e' + pad(address) + pad(spender)) : Promise.resolve(undefined),
      ]);
      if (decimals > 255n) throw bad();
      coverage.push('Selected contract only. Return values are reported by its code and do not establish token authenticity.');
      return { ...result, tokens: [{ mint: token, amount: String(amount), decimals: Number(decimals),
        ...(spender && allowance !== undefined ? { allowance: { spender, amount: String(allowance) } } : {}) }] };
    }
    if (network.family === 'bitcoin') {
      const path = '/address/' + address;
      const [account, history, outputs] = await finishAll([
        request(url, path), request(url, path + '/txs'), request(url, path + '/utxo'),
      ]);
      const chain = object(object(account).chain_stats);
      const confirmed = BigInt(units(chain.funded_txo_sum)) - BigInt(units(chain.spent_txo_sum));
      if (confirmed < 0n) throw bad();
      const flag = (v: unknown) => {
        const value = object(v).confirmed;
        if (typeof value !== 'boolean') throw bad();
        return value;
      };
      return {
        native: native(String(confirmed), 'Confirmed chain balance; mempool excluded'),
        transactions: array(history).slice(0, 25).map(item => {
          const tx = object(item);
          return { id: hash(tx.txid), confirmed: flag(tx.status) };
        }),
        utxos: array(outputs).slice(0, 50).map(item => {
          const output = object(item);
          return { id: hash(output.txid), index: integer(output.vout), sats: units(output.value), confirmed: flag(output.status) };
        }),
        coverage: ['Up to 25 recent transactions and 50 current outputs; the summary balance is not limited to these rows. Provider calls are not an atomic snapshot.'],
      };
    }
    if (network.family === 'solana') {
      const [balance, history, tokenAccounts] = await finishAll([
        rpc(url, 'getBalance', [address, { commitment: 'finalized' }]),
        rpc(url, 'getSignaturesForAddress', [address, { commitment: 'finalized', limit: 20 }]),
        rpc(url, 'getTokenAccountsByOwner', [address, { programId: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA' }, { encoding: 'jsonParsed', commitment: 'finalized' }]),
      ]);
      return {
        native: native(units(object(balance).value), 'Finalized'),
        transactions: array(history).slice(0, 20).map(item => {
          const tx = object(item);
          return { id: solKey(tx.signature, 64), position: integer(tx.slot), confirmed: true };
        }),
        tokens: array(object(tokenAccounts).value).slice(0, 50).map(item => {
          const account = object(object(item).account);
          const info = object(object(object(account.data).parsed).info);
          if (info.owner !== address) throw bad();
          const balance = object(info.tokenAmount);
          const decimals = integer(balance.decimals);
          if (decimals > 255) throw bad();
          return { mint: solKey(info.mint, 32), amount: units(balance.amount), decimals };
        }),
        coverage: ['Up to 20 finalized signatures referencing the address and 50 classic SPL token accounts. Repeated mints can represent separate accounts. No Token-2022 or NFT classification.'],
      };
    }
    const account = object(await request(url, '/walletsolidity/getaccount', { address, visible: true }));
    if (Object.keys(account).length === 0) throw new WalletError(404, 'The provider found no confirmed TRON account.');
    if (account.address !== address || 'Error' in account || 'error' in account) throw bad();
    return { native: native(units(account.balance ?? 0), 'Confirmed Solidity node state'), coverage: ['Native balance only. TRC token balances and address history are not available.'] };
  }
  async function useProvider<T>(network: WalletNetwork, airGap: boolean,
    query: (url: string) => Promise<T>): Promise<{ data: T; source: WalletObservation['source'] }> {
    if (airGap) throw new WalletError(503, 'Blockchain requests are disabled by Air-Gap mode.');
    const candidates = slots(network).filter(s => s.url);
    if (!candidates.length) throw new WalletError(503, 'No valid server provider is configured for this network.');
    if (active >= 6) throw new WalletError(429, 'Blockchain providers are busy. Try again shortly.');
    active++;
    let last: unknown;
    try {
      for (const slot of candidates) {
        try {
          const networkVerification = await verify(network, slot.url!);
          const data = await query(slot.url!);
          const retrievedAt = new Date(now()).toISOString();
          health.set(slot.variable, { status: 'observed', checkedAt: retrievedAt });
          return { data, source: { provider: slot.name, retrievedAt, networkVerification } };
        } catch (err) {
          last = err;
          const responseIsValid = err instanceof WalletError && (err.status === 404 || err.status === 422);
          health.set(slot.variable, { status: responseIsValid ? 'observed' : 'error', checkedAt: new Date(now()).toISOString() });
          if (responseIsValid) break;
        }
      }
      throw last instanceof WalletError ? last : bad();
    } finally { active--; }
  }
  async function inspect(networkId: unknown, input: unknown, airGap: boolean, tokenInput?: unknown, spenderInput?: unknown): Promise<WalletObservation> {
    const network = getNetwork(networkId);
    const address = validateAddress(network, input);
    if ((tokenInput !== undefined && network.family !== 'evm') || (spenderInput !== undefined && tokenInput === undefined))
      throw new WalletError(400, 'A spender requires a selected EVM contract.');
    const token = tokenInput === undefined ? undefined : validateAddress(network, tokenInput);
    const spender = spenderInput === undefined ? undefined : validateAddress(network, spenderInput);
    if (airGap) throw new WalletError(503, 'Blockchain requests are disabled by Air-Gap mode.');
    const key = [network.id, address, token, spender].join(':');
    const cached = cache.get(key);
    if (cached && cached.until > now()) return cached.value;
    const { data, source } = await useProvider(network, airGap, url => read(network, address, url, token, spender));
    const value = { network: network.id, address, ...data, source };
    if (cache.size >= 256) cache.delete(cache.keys().next().value!);
    cache.set(key, { until: now() + 15_000, value });
    return value;
  }
  async function transaction(networkId: unknown, input: unknown, airGap: boolean): Promise<TransactionObservation> {
    const network = getNetwork(networkId);
    const id = transactionId(network, input);
    type Result = Omit<TransactionObservation, 'network' | 'id' | 'source'>;
    const { data, source } = await useProvider<Result>(network, airGap, async (url) => {
      if (network.family === 'evm') {
        const receipt = await rpc(url, 'eth_getTransactionReceipt', [id]);
        if (receipt === null) {
          const tx = await rpc(url, 'eth_getTransactionByHash', [id]);
          if (tx === null) return { status: 'not_found' };
          if (hash(object(tx).hash, true) !== id) throw bad();
          return { status: 'pending' };
        }
        const result = object(receipt);
        if (hash(result.transactionHash, true) !== id) throw bad();
        if (result.status !== undefined && result.status !== '0x0' && result.status !== '0x1') throw bad();
        return { status: 'confirmed', height: String(hex(result.blockNumber)),
          ...(result.status !== undefined && { success: result.status === '0x1' }) };
      }
      if (network.family === 'bitcoin') {
        let tx;
        try { tx = object(await request(url, '/tx/' + id)); }
        catch (err) {
          if (err instanceof WalletError && err.status === 404) return { status: 'not_found' };
          throw err;
        }
        if (hash(tx.txid) !== id) throw bad();
        const status = object(tx.status);
        if (status.confirmed === false) return { status: 'pending' };
        if (status.confirmed !== true) throw bad();
        return { status: 'confirmed', height: String(integer(status.block_height)) };
      }
      if (network.family === 'solana') {
        const result = object(await rpc(url, 'getSignatureStatuses', [[id], { searchTransactionHistory: true }]));
        const entries = array(result.value);
        if (entries.length !== 1) throw bad();
        if (entries[0] === null) return { status: 'not_found' };
        const status = object(entries[0]);
        if (!['processed', 'confirmed', 'finalized'].includes(String(status.confirmationStatus)) || !('err' in status)) throw bad();
        return { status: status.confirmationStatus === 'processed' ? 'pending' : 'confirmed',
          height: String(integer(status.slot)), ...(status.confirmationStatus !== 'processed' && { success: status.err === null }) };
      }
      const info = object(await request(url, '/walletsolidity/gettransactioninfobyid', { value: id }));
      if (!Object.keys(info).length) return { status: 'not_found' };
      if (hash(info.id) !== id) throw bad();
      const receipt = info.receipt === undefined ? undefined : object(info.receipt);
      const success = info.result === 'FAILED' ? false : receipt?.result === undefined ? undefined : receipt.result === 'SUCCESS';
      return { status: 'confirmed', height: String(integer(info.blockNumber)), ...(success !== undefined && { success }) };
    });
    return { network: network.id, id, ...data, source };
  }
  return { status, inspect, transaction };
}
export const walletService = createWalletService();

export function transactionId(network: WalletNetwork, input: unknown): string {
  try {
    return network.family === 'solana' ? solKey(input, 64) : hash(input, network.family === 'evm');
  } catch { throw new WalletError(400, 'Invalid transaction ID for the selected network.'); }
}
