import fs from 'node:fs';

const input = process.argv[2];

if (!input) {
  console.error('Usage: bun scripts/configure-vercel.mjs https://YOUR-RAILWAY-DOMAIN');
  process.exit(1);
}

let backend;
try {
  backend = new URL(input);
} catch {
  console.error('Invalid backend URL.');
  process.exit(1);
}

if (
  backend.protocol !== 'https:' ||
  backend.username ||
  backend.password ||
  backend.port ||
  backend.pathname !== '/' ||
  backend.search ||
  backend.hash ||
  !backend.hostname.endsWith('.up.railway.app')
) {
  console.error('Use the verified HTTPS Railway public domain, without a path or credentials.');
  process.exit(1);
}

const origin = backend.origin;

const config = {
  "$schema": "https://openapi.vercel.sh/vercel.json",
  "installCommand": "bun install --frozen-lockfile",
  "buildCommand": "bun run build",
  "outputDirectory": "dist",
  "rewrites": [
    {
      "source": "/api/:path*",
      "destination": `${origin}/api/:path*`
    },
    {
      "source": "/readyz",
      "destination": `${origin}/readyz`
    },
    {
      "source": "/livez",
      "destination": `${origin}/livez`
    },
    {
      "source": "/(.*)",
      "destination": "/index.html"
    }
  ],
  "headers": [
    {
      "source": "/api/:path*",
      "headers": [
        { "key": "Cache-Control", "value": "private, no-store" }
      ]
    }
  ]
};

fs.writeFileSync('vercel.json', JSON.stringify(config, null, 2) + '\n', {
  flag: 'w'
});

console.log('Created vercel.json for backend:', origin);
