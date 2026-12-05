import { Router, json, type Request, type Response, type NextFunction } from 'express';
import { requireAuth, type AuthenticatedRequest } from '../security.ts';
import { appendAuditLog, loadState, updateState } from '../store.ts';
import { researchCase, researchPublicKey, verifySignature } from './crypto.ts';
import { getNetwork, networks, validateAddress, WalletError } from './networks.ts';
import { walletService, transactionId } from './providers.ts';
import { inspectTools } from './tools.ts';

const actions = new Map<string, { count: number; until: number }>();
function throttle(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const now = Date.now();
  const id = req.operator!.id;
  for (const [key, entry] of actions) if (entry.until <= now) actions.delete(key);
  const current = actions.get(id) ?? { count: 0, until: now + 60_000 };
  if (current.count >= 12 || (!actions.has(id) && actions.size >= 1000)) {
    res.set('Retry-After', '60').status(429).json({ error: 'Too many wallet or research requests. Wait one minute.' });
    return;
  }
  current.count++;
  actions.set(id, current);
  next();
}
function operation(run: (req: AuthenticatedRequest, res: Response) => unknown) {
  return (req: Request, res: Response, next: NextFunction) => {
    Promise.resolve().then(() => run(req, res)).catch(next);
  };
}
function audited(
  req: AuthenticatedRequest, action: string, outcome: 'allowed' | 'success' | 'error',
  detail: string, target?: string
) {
  appendAuditLog({ actor: req.operator!.username, role: req.operator!.role, action: 'wallet:' + action, outcome, detail, target });
}
function only(req: Request, keys: string[]) {
  if (!req.body || Array.isArray(req.body) || Object.keys(req.body).some(key => !keys.includes(key)))
    throw new WalletError(400, 'Invalid request fields.');
}

export function walletRouter() {
  const router = Router();
  router.use((_req, res, next) => { res.set('Cache-Control', 'private, no-store'); next(); });
  router.use(requireAuth(['admin', 'analyst']));
  router.use(json({ limit: '4kb', inflate: false }));
  router.get('/networks', (_req, res) => res.json({ networks: networks.map(n => ({ ...n, providers: walletService.status(n) })) }));
  router.get('/tools', (_req, res) => res.json({ tools: inspectTools() }));
  router.get('/watchlist', operation((req, res) => {
    const state = loadState();
    res.json({ wallets: (state.walletWatchlist ?? []).filter(entry => entry.ownerId === req.operator!.id)
      .map(({ network, address, createdAt }) => ({ network, address, createdAt })) });
  }));
  router.post('/watchlist', throttle, operation((req, res) => {
    only(req, ['network', 'address']);
    const { id: network } = getNetwork(req.body.network);
    const address = validateAddress(getNetwork(network), req.body.address);
    const ownerId = req.operator!.id;
    const entries = (loadState().walletWatchlist ?? []).filter(w => w.ownerId === ownerId);
    if (entries.some(w => w.network === network && w.address === address)) {
      res.status(204).end(); return;
    }
    if (entries.length >= 30) throw new WalletError(409, 'Your watchlist already contains 30 addresses.');
    audited(req, 'watchlist:add', 'allowed', network, address);
    updateState(draft => (draft.walletWatchlist ??= []).push({ ownerId, network, address, createdAt: new Date().toISOString() }));
    res.status(204).end();
  }));
  router.delete('/watchlist', throttle, operation((req, res) => {
    only(req, ['network', 'address']);
    const network = getNetwork(req.body.network);
    const address = validateAddress(network, req.body.address);
    audited(req, 'watchlist:remove', 'allowed', network.id, address);
    updateState(draft => { draft.walletWatchlist = (draft.walletWatchlist ?? []).filter(w =>
      !(w.ownerId === req.operator!.id && w.network === network.id && w.address === address)); });
    res.status(204).end();
  }));
  router.post('/inspect', throttle, operation(async (req, res) => {
    only(req, ['network', 'address', 'token', 'spender']);
    const network = getNetwork(req.body.network);
    const address = validateAddress(network, req.body.address);
    const airGap = loadState().settings.airGapForced;
    audited(req, 'inspect', 'allowed', network.id, address);
    let result;
    try { result = await walletService.inspect(network.id, address, airGap, req.body.token, req.body.spender); }
    catch (err) { audited(req, 'inspect', 'error', network.id, address); throw err; }
    audited(req, 'inspect', 'success', network.id + ': ' + result.source.provider, address);
    res.json(result);
  }));
  router.post('/transaction', throttle, operation(async (req, res) => {
    only(req, ['network', 'id']);
    const network = getNetwork(req.body.network);
    const id = transactionId(network, req.body.id);
    const airGap = loadState().settings.airGapForced;
    audited(req, 'transaction', 'allowed', network.id, id);
    let result;
    try { result = await walletService.transaction(network.id, id, airGap); }
    catch (err) { audited(req, 'transaction', 'error', network.id, id); throw err; }
    audited(req, 'transaction', 'success', network.id + ': ' + result.status, id);
    res.json(result);
  }));
  router.post('/crypto/public-key', throttle, operation((req, res) => {
    only(req, ['publicKey', 'address', 'testCase']);
    const input = req.body.testCase === true ? researchCase : req.body;
    const answer = researchPublicKey(input.publicKey, input.address);
    audited(req, 'crypto:public-key', 'success', 'Public key validated.');
    res.json(answer);
  }));
  router.post('/crypto/verify', throttle, operation((req, res) => {
    only(req, ['algorithm', 'publicKey', 'message', 'signature']);
    const valid = verifySignature(req.body.algorithm, req.body.publicKey, req.body.message, req.body.signature);
    audited(req, 'crypto:signature', 'success', valid ? 'Signature valid.' : 'Signature invalid.');
    res.json({ valid });
  }));
  router.use((_req, res) => res.status(404).json({ error: 'Wallet endpoint not found.' }));
  router.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof WalletError) {
      if (err.status === 429) res.set('Retry-After', '60');
      res.status(err.status).json({ error: err.message }); return;
    }
    const status = (err as { status?: number } | undefined)?.status;
    if (status === 400 || status === 413 || status === 415) {
      res.status(status).json({ error: 'Invalid or oversized JSON request.' }); return;
    }
    res.status(503).json({ error: 'Wallet service or its audit store is unavailable.' });
  });
  return router;
}
