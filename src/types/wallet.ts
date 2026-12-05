export interface WalletNetwork {
  id: string;
  name: string;
  family: 'bitcoin' | 'evm' | 'solana' | 'tron';
  symbol: string;
  decimals: number;
  chainId?: string;
}

export interface WalletObservation {
  network: string;
  address: string;
  native: { amount: string; decimals: number; symbol: string; finality: string };
  transactions?: { id: string; position?: number; confirmed: boolean }[];
  utxos?: { id: string; index: number; sats: string; confirmed: boolean }[];
  tokens?: { mint: string; amount: string; decimals: number; allowance?: { spender: string; amount: string } }[];
  source: { provider: string; retrievedAt: string; networkVerification: string };
  coverage: string[];
}

export interface WatchedWallet {
  network: string;
  address: string;
  createdAt: string;
}

export interface ToolInventory {
  id: string;
  name: string;
  executable: string | null;
  installed: boolean | null;
  execution: 'not-enabled';
  checkedAt: string;
}

export interface TransactionObservation {
  network: string;
  id: string;
  status: 'confirmed' | 'pending' | 'not_found';
  success?: boolean;
  height?: string;
  source: WalletObservation['source'];
}
