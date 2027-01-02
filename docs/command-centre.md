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

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:a25d59b287134d51c7fb433935aac640789d61266870332d87d81968a4521c87 -->

Production exposes minimal probes and signed WHITE HACKER integration routes only. Local setup, login, provisioning, media and the SPA are development-only. Independent production bootstrap and grant administration are release blockers. See [production assessment](production.md) for the current contract, readiness and prerequisites.

<!-- /coderabbit-ai-generated:v1 -->

## Signed API

Base /api/integrations/white-hacker/v1/. See [HEART](OWNER_SESSION_HEART_CONTRACT.md) for Ed25519 request and owner assertion signing, independent mapping, approval, rotation and revocations. Use a separate key per environment. V1 has no separate audience field. Minimum integration permissions: service:verify, service:status:read, devices:read, brain:query, learning:read, owner:session:revoke. Keep device and grant scopes aligned.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:9d1827819c8366871679f31adfdacd87067361740593f2bae7d675097ab83c06 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:4e3ccb28de83a9348d52963d7ee5ccf5345b8720f752a708b295e6c1c61f14d9 -->

Both routes require signed POST application/json without query or extra fields. Send a fresh nonce and nonce-bound X-FX1-Owner-Assertion scoped devices:read, a matching service key, owner grant, account and active deployment credential. Use FX1-COMMAND-CENTRE-V1 and a new UUID per call. IDs correlate responses; they do not authorize a call or deduplicate retries. This explicit envelope is for target verification. Current PR #19 uses the URL-versioned caller-only contract instead; see [exact schemas and deployment gates](production.md). Do not interchange these responses. Use signed GET capabilities for engine diagnostics.

- command-centre/status additionally requires service:status:read. Exact fields: version, requestId, accountId, deviceId, deviceToken. Response: version, echoed requestId, status (available if conversation storage ready, degraded otherwise), commands (only verify-device), checkedAt (UTC ISO). If the deployment cannot be authenticated, fail closed instead of returning a snapshot.
- command-centre/commands requires version, commandId, command (verify-device), accountId, deviceId, deviceToken, targetDeviceId. The target is the WHITE HACKER workstation UUID bound to an independently approved, active grant under the same account, owner and key, with one unambiguous active enrollment, never the SHADOWCORE enrollment UUID. Return version, echoed commandId and command, outcome (verified or rejected), verified boolean, fixed reason and checkedAt. An unmatched workstation returns rejected/false without disclosing registry membership. Revoked grants deny access. Verification proves the deployment credential and approved workstation association only; no physical connectivity, dispatch or BRAIN authority. Check verified and outcome even if the adapter reports accepted.
- Per authenticated service key with devices:read: status 30/min, commands 5/min, separate process-local fixed 60-second windows per route starting on first admission. Invalid owner assertions and malformed envelopes reaching this guard consume budget. Unauthenticated requests and service replays do not. Restart resets counters; keep one persistent Node process. Audit failure prevents success (503).

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->
- 400 invalid request, 401 invalid service/device or replay, 403 owner/scope denial, 426 HTTPS required, 429 back off per Retry-After, 5xx unavailable. Do not infer enrollment from denial. Suppress request bodies and authentication headers in logs.

## Build, staging and checks

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:122af63fde88b5e44d64f0ef2c2173d7924caaa6e2bf947bba06fad500080658 -->

Use Node 24 and Bun 1.4. Install dependencies in two trusted WHITE HACKER checkouts: white-pr18 at ec3db1a for V2 enrollment and wh19 at d9f6d82 for Command Centre. The latter does not include the former's device module. From the SHADOWCORE root:

```sh
bun install --frozen-lockfile
bun run lint
WHITE_HACKER_CHECKOUT=../white-pr18 WHITE_HACKER_COMMAND_CENTRE_CHECKOUT=../wh19 bun run test
bun run build
bun run build:backend
cloudflared tunnel --config deploy/tunnel.example.yml ingress validate
cloudflared tunnel --config deploy/tunnel.example.yml ingress rule https://shadow-api.example.invalid/api/settings
```

<!-- /coderabbit-ai-generated:v1 -->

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
