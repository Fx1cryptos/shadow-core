<!-- coderabbit-ai-generated:v1 -->

# SHADOWCORE runtime and recovery

## Start and verify

Install using `bun install --frozen-lockfile`. Run `bun run test`, `bun run lint` (TypeScript), and `bun run build`. The build produces the Vite dashboard. The production package needs the server source, built dashboard, and production dependencies including tsx. Use `bun run start` with explicit production configuration; the package starts Node with the tsx loader.

Production and development listen on IPv4 loopback. Omit `PORT` for 3000; an explicit value must be decimal 1–65535 without whitespace or leading zeros. Use a trusted HTTPS reverse proxy for production traffic and limit trusted proxy addresses to the actual ingress. Strip client-supplied forwarded headers at that proxy. Preserve the signed method, URL, query and body when forwarding WHITE HACKER requests.

Provision the session secret through the deployment secret manager. Use an absolute durable local data path for `FX1_DATA_DIR` and a single active writer. Startup validates settings, claims the process lock and checks persisted state before listening.

## Health and shutdown

Use GET or HEAD on `/livez` and `/readyz` for local infrastructure checks. Only these minimal probes can use HTTP in production. Probe responses are uncached and contain process state only. Readiness is not proof of Neon availability, AI availability, device enrollment, or dashboard assets. Detailed `/api/health` requires an operator session over the normal production transport. Move infrastructure checks off that endpoint as part of adoption.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:9f472388b456c624cba2a9c5aea804c323716ba0a1245241fa0506bf7cfd9dc5 -->

On SIGINT or SIGTERM the server marks readiness false, stops accepting traffic and scheduling supervisor work, and waits for admitted handler promises even if their clients disconnect, and waits for the current supervisor tick before closing the Neon pool. New database checkouts are refused after drain begins, including requests still verifying the target or queued for a connection. Active transactions may settle within the drain budget. Dev middleware also closes. If asynchronous cleanup stalls, the 15-second deadline closes HTTP connections and exits with a failure status. The host needs a longer grace period to account for synchronous filesystem work. HTTP header and request receive limits are separate from handler deadlines. Lock release failure makes a graceful shutdown unsuccessful. Supervisor cancellation reaches supported DNS and HTTP operations; the OS address lookup and synchronous work may need to settle. Startup marks interrupted tasks failed for manual review. Inspect prior effects before authorizing any replacement. Run exactly one writer per state directory; local claims and process locks do not coordinate replicas or restored copies.

<!-- /coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:3f9cb0742721647e26d9b60acdeb4de24d78ff8ff9cdcad834da75a4fbd1e69a -->

## Signed Brain account context

Set the optional server configuration `FX1_WORKSTATION_ACCOUNT_ID` to the approved account identifier before creating scopes that should be visible to signed Brain requests. The server records that immutable association on new scopes; a browser cannot supply it. Unassigned and legacy scopes are local only and are never attributed retroactively. Assessments inherit the owning scope's visibility. Local operator Brain behavior is unchanged. Signed account requests exclude workstation evidence because account and operator identities are not bound.

<!-- /coderabbit-ai-generated:v1 -->

## Recovery and platform checks

Do not overlap instances on different volumes: local session, replay, and lock state is not shared. Check the process and the durable volume before recovering a stale owner record. A forced stop can leave the lock behind; never clear it while a writer may still own it. Preserve state, audit, and claim metadata together. Validate restores in isolation and account for sessions, revoked keys, and replay records before reopening ingress. A failure after file replacement may leave the new state visible even though the write reported an error. Inspect the durable state before retrying.

On Windows 11 verify the service manager forwards a supported graceful stop, validate protected NTFS ACLs, and test forced-stop recovery and the PowerShell durable replacement path. Measure against the unchanged client deadline. Linux signal tests do not qualify the Windows service manager.

No migration runs during startup. The Phase 5 migration procedure and its separate authorization gates are documented in [MIGRATION-SAFETY.md](../MIGRATION-SAFETY.md).