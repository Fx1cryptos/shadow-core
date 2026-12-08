import { secp256k1, schnorr } from '@noble/curves/secp256k1.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bech32 } from '@scure/base';
import { base58check, bitcoinAddress, WalletError } from './networks.ts';

function bytes(v: unknown, sizes: number[]): Uint8Array {
  if (typeof v !== 'string' || !sizes.includes(v.length / 2) || !/^[a-f\d]+$/i.test(v))
    throw new WalletError(400, 'Input has an invalid hexadecimal encoding or length.');
  return Uint8Array.from(Buffer.from(v, 'hex'));
}
function parsePoint(publicKey: unknown) {
  const key = bytes(publicKey, [33, 65]);
  if (key.length === 33 ? key[0] !== 2 && key[0] !== 3 : key[0] !== 4)
    throw new WalletError(400, 'Use compressed or uncompressed SEC1 public key encoding.');
  try { return secp256k1.Point.fromBytes(key); }
  catch { throw new WalletError(400, 'Public key is not a valid secp256k1 point.'); }
}

const hash160 = (v: Uint8Array) => ripemd160(sha256(v));
export function researchPublicKey(key: unknown, address?: unknown) {
  const point = parsePoint(key);
  const keyHash = hash160(point.toBytes(true));
  const candidates = {
    'P2PKH (compressed)': base58check.encode(Uint8Array.of(0, ...keyHash)),
    'P2PKH (uncompressed)': base58check.encode(Uint8Array.of(0, ...hash160(point.toBytes(false)))),
    P2WPKH: bech32.encode('bc', [0, ...bech32.toWords(keyHash)]),
    'P2SH-P2WPKH': base58check.encode(Uint8Array.of(5, ...hash160(Uint8Array.of(0, 20, ...keyHash)))),
  };
  let comparison: { addressType: string; match: string | null; explanation: string } | undefined;
  if (address !== undefined) {
    if (typeof address !== 'string' || address.length > 90) throw new WalletError(400, 'Enter a valid Bitcoin mainnet address.');
    let parsed: ReturnType<typeof bitcoinAddress>;
    try { parsed = bitcoinAddress(address, false); }
    catch { throw new WalletError(400, 'Invalid or unsupported Bitcoin mainnet address.'); }
    comparison = {
      addressType: parsed.type,
      match: Object.entries(candidates).find(([, derived]) => derived === parsed.address)?.[0] ?? null,
      explanation: 'Compares the four listed single-key templates. A P2SH address identifies a script hash; a mismatch does not rule out this key appearing in some other redeem script.',
    };
  }
  return { curve: 'secp256k1', valid: true, candidates, comparison };
}
export function verifySignature(algorithm: unknown, key: unknown, message: unknown, signature: unknown): boolean {
  const sig = bytes(signature, [64]);
  if (algorithm === 'ecdsa') {
    const point = parsePoint(key);
    return secp256k1.verify(sig, bytes(message, [32]), point.toBytes(true), { format: 'compact', lowS: false, prehash: false });
  }
  if (algorithm === 'bip340') {
    const pub = bytes(key, [32]);
    if (typeof message !== 'string' || !/^(?:[a-f\d]{2}){0,256}$/i.test(message))
      throw new WalletError(400, 'BIP340 message must be at most 256 bytes of hex.');
    return schnorr.verify(sig, Buffer.from(message, 'hex'), pub);
  }
  throw new WalletError(400, 'Select a supported signature scheme.');
}

export const researchCase = {
  address: '34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo',
  publicKey: '02a720e54e39b28434a4c55462718b4584db973331a834141b8cad7e52c317f695',
};
