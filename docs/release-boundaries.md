<!-- coderabbit-ai-generated:v1 -->

# Phase 8 release boundaries

Production is blocked. No HEART activation, privileged owner bootstrap, device issuance or remote dispatch. Existing administration is not evidence of a verified owner. Worker registration, token rotation and script delivery now deny even administrators; retain revocation for existing workers.

## Brain inference

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:741d4f84f146550c0476cffc3e501ead6529219fb4446c67ed8abecd9cbf7c28 -->

The server recognizes an explicit workstation request for `altare`. Live inference is disabled, including when configuration is present. The disconnected createAltareChat adapter implements [Altare chat completions](https://docs.altare.gg/inference/chat) with [Bearer authentication](https://docs.altare.gg/inference/quickstart), one user message and no streaming. Only tests inject a sender. The public catalogue lists deepseek-v4.1-flash, a [gated model](https://docs.altare.gg/inference/limits); this does not establish team access. Signed device requests cannot select this provider. Failure returns 503 without switching providers. No new memory persistence; existing local operator history and signed learning storage are separate pre-existing systems.

Reserved server settings (never frontend variables):

- ALTARE_API_KEY and ALTARE_MODEL: required together, no default. Do not configure for this build.
- ALTARE_REQUESTS_PER_MINUTE: per adapter instance, default 1, maximum 10.
- ALTARE_TIMEOUT_MS: default 2000, maximum 2500.
- ALTARE_MAX_OUTPUT_TOKENS: default 256, maximum 1024.

One attempt; no retries or fallback model. Request limit 8192 bytes; normalized answer limit 32768 bytes. The adapter caps the decoded response at 128 KiB and rejects redirects and model substitutions. usage.total_tokens is a token count, not a charge. Before connecting a sender, verify team entitlement, approved data processing, key-level spend limits, credit spillover policy and durable usage accounting. Never log bodies or credentials. No MIND writes or automatic ingestion. Future memory must require separate verified owner, consent, retention, deletion and audit decisions.

<!-- /coderabbit-ai-generated:v1 -->

## Runtime and Vercel

Linux qualification uses Bun 1.4.2 and Node 24.21.0. Use bun install --frozen-lockfile --ignore-scripts, bun run build, then bun run start with NODE_ENV=production, FX1_SESSION_SECRET and absolute durable FX1_DATA_DIR. Bun runs the package script; Node with tsx owns the listener. PORT is optional. Use FX1_TRUSTED_PROXY only for approved proxies. Keep loopback binding and exactly one writer. See runtime.md and security-recovery.md. FX1_AUTH_RESTORE_HOLD presence blocks startup; the external comparison interface cannot clear it. Require independent evidence for every domain and maintain the external ingress fence even on audit failure. Undeclared restores cannot be identified locally.

The current service refuses VERCEL=1: a static Vite build cannot provide the Node listener, persistent replay and session store, process lock or always-on supervisor. Before any Vercel CLI preview, approve a durable backend architecture, verify account/team with vercel whoami and vercel teams ls, verify the linked project and Git source using vercel project inspect, and check environment names only. Do not link by inference. Qualify protected HTTPS ingress, uncached probes, signed body integrity, grant and RLS separation, redacted logs and recovery before release. No Altare hosting deployment.

## Later owner ceremony

Independently verify the owner and account with a designated identity authority. Require two authorized approvers, a short-lived single-use challenge bound to the deployment and account, proof of possession and MFA. Record approval and redemption independently before issuing a scoped revocable session. Reject replay and missing evidence. Require separately audited recovery with revoked grants reconciled first. Browser state, email and device identifiers grant no authority.