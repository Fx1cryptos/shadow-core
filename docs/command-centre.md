<!-- coderabbit-ai-generated:v1 -->

# Command Centre: staging architecture and release gates

Baseline e5f0ed1 (merged PR #13). The reported fx1-shadowcore-worker assets deployment cannot start Express. No Wrangler entrypoint is tracked here. The live account was not inspected. Preserve the existing Command Centre; never upload build/server.mjs as a static asset.

```mermaid
flowchart LR
  UI[Existing Command Centre] -->|owner session via same origin adapter| WH[WHITE HACKER server]
  WH -->|HTTPS Access service authentication plus signed requests| CF[Cloudflare Access]
  CF --> T[cloudflared restricted tunnel]
  T -->|loopback| N[Node 24 Express HEART]
  N --> F[(Durable state replay and audit)]
  N --> P[(Neon account transactions)]
  N --> B[BRAIN and MIND readiness]
```

This is the proposed staging path. Browser adapter, WHITE HACKER client changes and Access policy are external prerequisites. Never supply signing keys, device tokens or Access credentials to frontend JS. The adapter must enforce owner session, fresh reauthentication for commands, CSRF/origin checks, server-selected account/device and fixed routes; never offer a general signing proxy. No cross-origin browser access to Express. A separate authenticated Worker could proxy signed bytes but duplicates Access/Tunnel for these routes; Workers' [temporary filesystem](https://developers.cloudflare.com/workers/runtime-apis/nodejs/fs/) cannot preserve the current lock, replay ledger and audit. No Worker bundle is required.

## Runtime inventory

server.ts starts Express on 127.0.0.1. Minimal /livez and /readyz precede security headers, HTTPS enforcement, drain gate and raw JSON capture. The remaining routes cover operator setup/login/session, health, settings, operators and grants, scopes/assessments, camera sites, evidence/EYES, EAR consent, BRAIN, reports, queue/sync, worker heartbeat/jobs and audit. Keep these local, including all provisioning. Remote dispatch stays closed. Integration routes use signed service middleware; HEART adds independent owner and device checks. Errors are sanitized. Dev Vite or optional production dist SPA fallback comes last. See [runtime](runtime.md) for drain, restore and lock handling.

## Signed API

Base /api/integrations/white-hacker/v1/. See [HEART](OWNER_SESSION_HEART_CONTRACT.md) for Ed25519 request and owner assertion signing, independent mapping, approval, rotation and revocations. Use a separate key per environment. V1 has no separate audience field. Minimum integration permissions: service:verify, service:status:read, devices:read, brain:query, learning:read, owner:session:revoke. Keep device and grant scopes aligned.

Both new routes require POST application/json without query or extra fields, fresh signed request and X-FX1-Owner-Assertion scoped devices:read, matching service key, owner grant, account and live credential. Use a new nonce and assertion for each request. No caching. Limits per authenticated key in process-local fixed minute windows.

- command-centre/status (30/min) additionally requires service:status:read. Body fields accountId, deviceId, deviceToken. Read-only except replay, audit and authenticated last-seen bookkeeping. Returns overall (ready/degraded for the signed conversation path), mind (storage), brain (conversation readiness, not inference), providers (per-provider available/unavailable/not_configured/disabled/unverified), heart=authorized, device={enrolled:true,authorized:true}, whiteHacker=authenticated (this request only), ear/eyes/mouth/sentinel=unverified (no account probes). Optional components never gate HEART. recent contains up to ten selected events for this service key from the last 500 records, timestamp/action/outcome only. No hardware connection claim. A storage failure preventing device verification fails closed instead of returning a partial snapshot. Use signed GET capabilities for engine-only diagnostics, POST devices/capabilities for target enrollment and approval states.
- command-centre/commands (5/min) same fields plus command exactly "verify-device". Returns {"command":"verify-device","verified":true}. Only verifies the calling credential. No arguments, execution, dispatch or BRAIN authority. Use existing signed brain/query separately with brain:query.
- 400 invalid request, 401 invalid service/device or replay, 403 owner/scope denial, 426 HTTPS required, 429 back off per Retry-After, 5xx unavailable. Do not infer enrollment from denial. Suppress request bodies and authentication headers in logs.

## Build, staging and checks

Use Node 24, Bun 1.4 and an installed trusted peer checkout. From repo root:

```sh
bun install --frozen-lockfile
bun run lint
WHITE_HACKER_CHECKOUT=../Fx1-white-hacker bun run test
bun run build
bun run build:backend
cloudflared tunnel --config deploy/tunnel.example.yml ingress validate
cloudflared tunnel --config deploy/tunnel.example.yml ingress rule https://shadow-api.example.invalid/api/settings
```

Expect a 404 rule for settings. Follow [Cloudflare ingress configuration](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/). On an authorized staging host only, install locked production packages (bun install --production --frozen-lockfile), package.json and build/server.mjs. dist is optional and separate. Supply NODE_ENV=production, PORT=3000, FX1_TRUSTED_PROXY=127.0.0.1, FX1_SESSION_SECRET (32+ random bytes), absolute persistent FX1_DATA_DIR and FX1_HEART_ACCOUNT_OWNERS via protected host configuration. Run one unprivileged process on an isolated host with no other loopback clients. No rolling overlap. Allow more than 15 seconds to stop.

Require approved Neon URL, project, branch and API key per .env.example, schema and restricted runtime role with account RLS. server/neonStore.ts pins target IDs and validates the endpoint; **block staging until an isolated staging target is independently approved and supported**. Never substitute production or enable recovery overrides. No automatic migrations. Leave paid provider keys unset. Deterministic fallback is built in; local Ollama needs model discovery. Configured cloud keys alone are unverified.

```sh
bun run start:backend
# Separate shell on same host
curl -fsS http://127.0.0.1:3000/livez
curl -fsS http://127.0.0.1:3000/readyz
```

Only after staging approval: use a dedicated hostname, preconfigured Access service-only policy, strict HTTPS, edge rate/body limits, no caching or URL/body transforms. Copy the template outside the repo, replace the placeholder host, add tunnel ID and credentials-file path, validate again, then run cloudflared tunnel --config /etc/cloudflared/staging.yml run. Verify trusted HTTPS forwarding and rejection of spoofed headers. Keep settings and probes unreachable externally. No DNS, policy or tunnel changes are made by builds.

Before release run both opt-in disposable PostgreSQL tests per MIGRATION-SAFETY.md and test fixtures. Verify Access denial, signed status, unknown command rejection, replay, cross-account denial and revocation during BRAIN on staging. Confirm redacted audit output and no secrets in logs. Check actual browser adapter and owner workstation separately. Stop ingress on failure; preserve durable state and reconcile before restart.
