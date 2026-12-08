// Generate a candidate only. Enable Vercel Deployment Protection separately for a private Preview.
import { pathToFileURL } from 'node:url';

const basePaths = ['/api/auth/status', '/api/auth/login', '/api/auth/me'];
const previewPaths = [
  '/api/auth/logout',
  '/api/admin/dashboard',
  '/api/wallets/networks', '/api/wallets/tools', '/api/wallets/watchlist',
  '/api/wallets/inspect', '/api/wallets/transaction',
  '/api/wallets/crypto/public-key', '/api/wallets/crypto/verify',
];
const spaPaths = [
  '/login', '/admin/dashboard', '/admin/users', '/admin/security', '/admin/audit', '/admin/settings',
  '/workspace/admin', '/workspace/analyst', '/workspace/viewer',
];

export function authRouting(origin, profile = 'auth-only') {
  if (profile !== 'auth-only' && profile !== 'private-preview') throw new Error('Unknown routing profile.');
  const url = new URL(origin);
  if (origin !== url.origin || url.protocol !== 'https:' || url.port ||
      !/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/i.test(url.hostname) ||
      url.hostname === 'shadow-core-pi.vercel.app') {
    throw new Error('Specify the verified HTTPS backend origin without credentials, port or path.');
  }
  const paths = profile === 'private-preview' ? [...basePaths, ...previewPaths] : basePaths;
  return {
    $schema: 'https://openapi.vercel.sh/vercel.json',
    rewrites: [
      ...paths.map(source => ({ source, destination: origin + source })),
      ...(profile === 'private-preview' ? spaPaths.map(source => ({ source, destination: '/index.html' })) : []),
    ],
    headers: paths.map(source => ({ source, headers: [
      { key: 'Cache-Control', value: 'private, no-store' },
    ] })),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [, , origin, flag, ...extra] = process.argv;
    if (extra.length || (flag !== undefined && flag !== '--private-preview')) throw new Error('Unknown arguments.');
    console.log(JSON.stringify(authRouting(origin, flag ? 'private-preview' : 'auth-only'), null, 2));
  } catch { console.error('Expected a verified HTTPS backend origin, optionally followed by --private-preview.'); process.exitCode = 1; }
}
