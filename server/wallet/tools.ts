import fs from 'node:fs';
import path from 'node:path';
import type { ModuleRegistration } from '../../src/types/fx1.ts';
import { networks } from './networks.ts';
import { walletService } from './providers.ts';
import type { ToolInventory } from '../../src/types/wallet.ts';

const tools = [
  ['slither', 'Slither', 'slither'], ['mythril', 'Mythril', 'myth'],
  ['forge', 'Foundry Forge', 'forge'], ['cast', 'Foundry Cast', 'cast'], ['anvil', 'Foundry Anvil', 'anvil'],
  ['hardhat', 'Hardhat', 'hardhat'], ['burp', 'Burp Suite launcher', 'burpsuite'],
  ['frida', 'Frida', 'frida'], ['objection', 'Objection', 'objection'],
  ['tenderly', 'Tenderly', null], ['explorers', 'Block explorer providers', null],
] as const;

export function inspectTools(searchPath = process.env.PATH ?? ''): ToolInventory[] {
  const folders = searchPath.split(path.delimiter).filter(folder => path.isAbsolute(folder));
  const checkedAt = new Date().toISOString();
  return tools.map(([id, name, executable]) => ({
    id, name, executable, checkedAt, execution: 'not-enabled',
    installed: executable ? folders.some(folder => {
      const full = path.join(folder, executable);
      try { fs.accessSync(full, fs.constants.X_OK); return fs.statSync(full).isFile(); }
      catch { return false; }
    }) : null,
  }));
}
export function walletModules(now: string, airGap: boolean): ModuleRegistration[] {
  const providers = networks.flatMap(network => walletService.status(network));
  const checked = providers.filter(p => p.status === 'observed').length;
  const configured = providers.filter(p => ['observed', 'error', 'configured_not_checked'].includes(p.status)).length;
  return [
    { id: 'fx1.wallet.public', organ: 'eyes', name: 'Public Wallet Intelligence', category: 'scanner',
      version: '1.0.0', capabilities: ['public-address-inspection', 'provider-attribution'],
      state: airGap ? 'disabled' : checked ? 'ready' : configured ? 'degraded' : 'offline',
      health: airGap ? 'unknown' : checked ? 'healthy' : configured ? 'unknown' : 'degraded',
      lastCheckedAt: now, metrics: { configuredProviders: configured, lastSuccessfulObservations: checked } },
    ...inspectTools().filter(tool => tool.id !== 'explorers').map((tool): ModuleRegistration => ({
      id: 'fx1.wallet.tool.' + tool.id, name: tool.name, category: 'scanner',
      version: 'unverified', capabilities: [], state: 'offline', health: 'degraded',
      lastCheckedAt: tool.checkedAt, lastError: 'Execution not enabled in ShadowCore.',
      metrics: { installation: tool.installed === null ? 'external' : tool.installed ? 'detected-on-path' : 'not-detected-on-path' },
    })),
  ];
}
