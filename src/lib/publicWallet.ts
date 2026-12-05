import type { WalletNetwork } from '../types/wallet.ts';

export type PublicProvider = { request(args: { method: 'eth_chainId' | 'eth_requestAccounts' }): Promise<unknown> };

/** Only an explicit UI action calls this. The provider never receives a signature or transaction request. */
export async function readPublicWallet(provider: PublicProvider, networks: WalletNetwork[]) {
  const accounts = await provider.request({ method: 'eth_requestAccounts' });
  const chain = await provider.request({ method: 'eth_chainId' });
  if (typeof chain !== 'string' || !/^0x[\da-f]{1,16}$/i.test(chain)) throw new Error('Wallet did not report a valid network.');
  const network = networks.find(n => n.family === 'evm' && n.chainId === BigInt(chain).toString());
  if (!network) throw new Error('The wallet is on an unsupported network. Switch networks in the wallet or use manual entry.');
  if (!Array.isArray(accounts) || typeof accounts[0] !== 'string' || !/^0x[\da-f]{40}$/i.test(accounts[0]))
    throw new Error('No public account was shared by the wallet.');
  return { network: network.id, address: accounts[0] as string };
}

export function displayUnits(amount: string, decimals: number) {
  const text = amount.padStart(decimals + 1, '0');
  if (!decimals) return text;
  const fraction = text.slice(-decimals).replace(/0+$/, '');
  return text.slice(0, -decimals) + (fraction ? '.' + fraction : '');
}
