import { base58, createBase58check, bech32, bech32m } from '@scure/base';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import type { WalletNetwork } from '../../src/types/wallet.ts';

export class WalletError extends Error {
  readonly status: number;
  constructor(status: number, message: string) { super(message); this.status = status; }
}

export const base58check = createBase58check(sha256);
const evm = (id: string, name: string, symbol: string, chainId: number): WalletNetwork =>
  ({ id, name, symbol, chainId: String(chainId), family: 'evm', decimals: 18 });

export const networks: readonly WalletNetwork[] = [
  { id: 'bitcoin', name: 'Bitcoin mainnet', symbol: 'BTC', family: 'bitcoin', decimals: 8 },
  { id: 'bitcoin-testnet', name: 'Bitcoin Testnet3', symbol: 'tBTC', family: 'bitcoin', decimals: 8 },
  evm('ethereum', 'Ethereum', 'ETH', 1), evm('base', 'Base', 'ETH', 8453),
  evm('bsc', 'BNB Smart Chain', 'BNB', 56), evm('polygon', 'Polygon', 'POL', 137),
  evm('arbitrum', 'Arbitrum One', 'ETH', 42161), evm('optimism', 'OP Mainnet', 'ETH', 10),
  evm('avalanche', 'Avalanche C-Chain', 'AVAX', 43114),
  { id: 'solana', name: 'Solana mainnet', symbol: 'SOL', family: 'solana', decimals: 9 },
  { id: 'tron', name: 'TRON mainnet', symbol: 'TRX', family: 'tron', decimals: 6 },
];

export function getNetwork(id: unknown): WalletNetwork {
  const network = networks.find(n => n.id === id);
  if (!network) throw new WalletError(400, 'Select a supported network.');
  return network;
}

export function bitcoinAddress(address: string, testnet: boolean) {
  if (/^(bc|tb)1/i.test(address)) {
    for (const [codec, legacy] of [[bech32, true], [bech32m, false]] as const) {
      try {
        const { prefix, words } = codec.decode(address, 90);
        if (prefix !== (testnet ? 'tb' : 'bc')) continue;
        const [version, ...data] = words;
        const size = codec.fromWords(data).length;
        if (legacy && version === 0 && (size === 20 || size === 32))
          return { address: address.toLowerCase(), type: size === 20 ? 'P2WPKH' : 'P2WSH' };
        if (!legacy && version === 1 && size === 32)
          return { address: address.toLowerCase(), type: 'P2TR' };
      } catch { /* Try the other witness checksum. */ }
    }
  } else {
    const bytes = base58check.decode(address);
    if (bytes.length === 21) {
      if (bytes[0] === (testnet ? 111 : 0)) return { address, type: 'P2PKH' };
      if (bytes[0] === (testnet ? 196 : 5)) return { address, type: 'P2SH' };
    }
  }
  throw new Error('Invalid Bitcoin address');
}

export function validateAddress(network: WalletNetwork, input: unknown): string {
  if (typeof input !== 'string' || input.length > 128) throw new WalletError(400, 'Enter a valid public address.');
  const address = input.trim();
  try {
    switch (network.family) {
      case 'bitcoin': return bitcoinAddress(address, network.id === 'bitcoin-testnet').address;
      case 'solana': if (address.length >= 32 && base58.decode(address).length === 32) return address; break;
      case 'tron': {
        const decoded = base58check.decode(address);
        if (decoded.length === 21 && decoded[0] === 0x41) return address;
        break;
      }
      case 'evm': {
        if (!/^0x[0-9a-fA-F]{40}$/.test(address)) break;
        const raw = address.slice(2);
        const lower = raw.toLowerCase();
        if (raw !== lower && raw !== raw.toUpperCase()) {
          const checksum = Buffer.from(keccak_256(new TextEncoder().encode(lower))).toString('hex');
          if ([...lower].map((ch, i) => parseInt(checksum[i], 16) >= 8 ? ch.toUpperCase() : ch).join('') !== raw) break;
        }
        return '0x' + lower;
      }
    }
  } catch { /* Invalid alphabet/checksum; do not reflect the supplied value. */ }
  throw new WalletError(400, 'Invalid public address for the selected network.');
}
