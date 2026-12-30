# WHITE HACKER to SHADOWCORE AI API contract v1

This document describes SHADOWCORE routes implemented for the WHITE HACKER service identity. SHADOWCORE remains the only model runtime. The contract does not define WHITE HACKER human-owner federation. Service authentication proves the WHITE HACKER backend identity; each conversation operation separately validates a registered account/device credential in the account-scoped database.

## Base path and authentication

Base path: `/api/integrations/white-hacker/v1`.

Every route below requires Ed25519 machine-to-machine request authentication. Send these headers:

| Header | Meaning |
| --- | --- |
| `X-FX1-Service-ID` | Literal `white-hacker` |
| `X-FX1-Key-ID` | Active key ID provisioned by a SHADOWCORE administrator |
| `X-FX1-Timestamp` | Unix seconds, decimal, within 60 seconds of server time |
| `X-FX1-Nonce` | Base64url nonce, 22–128 characters, single use during replay retention |
| `X-FX1-Signature` | Base64url Ed25519 signature |

Sign the UTF-8 bytes of the JSON serialization of this array, in this exact order:

```text
["FX1-SERVICE-REQUEST-V1", serviceId, keyId, uppercaseMethod, originalUrl, timestamp, nonce, lowercaseHexSha256OfExactRawBody]
```

For GET requests with no body, hash the empty byte string. `originalUrl` includes the exact path and query string. The body hash covers the exact transmitted bytes; do not parse and reserialize before signing. SHADOWCORE rejects stale timestamps, invalid signatures, expired or revoked keys, reused nonces, and missing permission grants. Authentication decisions fail closed if replay or audit persistence is unavailable.

`service:status:read` is required for status and capability reads. `brain:query` is required for Brain conversation. Learning endpoints require the corresponding `learning:read`, `learning:write`, `learning:review`, `observations:write`, `feedback:write`, or `devices:manage` permission. Effective permissions are the intersection of the service and key grants.

Human SHADOWCORE administrators provision and revoke public keys through their authenticated administrator session. WHITE HACKER holds the matching private key server-side. Do not send it from a browser. Human administrator credentials are not service credentials. The current key lifetime limit is 365 days; rotation is provision a second key, switch the caller, then revoke the old key.

## Routes

### `GET /auth/verify`

Requires `service:verify`. Returns the authenticated service identity and effective grants:

```json
{"authenticated":true,"serviceId":"white-hacker","keyId":"key-2026-01","permissions":["service:verify","service:status:read","brain:query"]}
```

### `GET /status`

Requires `service:status:read`. Returns API process availability, not provider availability:

```json
{"serviceId":"white-hacker","status":"available","checkedAt":"2026-01-01T00:00:00.000Z"}
```

### `GET /capabilities`

Requires `service:status:read`. Reports supported shared-engine capabilities and explicitly unavailable API modules. It is not a provider live probe. The response includes `apiVersion`, `engine`, `capabilities`, and `unavailable`.

### `POST /brain/query`

Requires `brain:query`; JSON content type. Request fields:

```json
{
  "accountId":"fx1_<64 lowercase hex characters>",
  "deviceId":"<UUID>",
  "deviceToken":"<device credential>",
  "requestId":"<UUID>",
  "conversationId":"<optional UUID; omitted creates a conversation>",
  "prompt":"Summarize the approved knowledge relevant to this question.",
  "preferredProvider":"gemini"
}
```

`accountId`, `deviceId`, and `deviceToken` are passed to SHADOWCORE's existing account/device authorization and approved-knowledge retrieval. This API does not establish or infer WHITE HACKER human-owner authority. `prompt` is required, trimmed, and limited to 12,000 characters. `requestId` is required and must be a UUID. `preferredProvider` is optional and must be one of `gemini`, `openai`, `anthropic`, `cerebras`, `ollama`, or `deterministic`. Other fields are rejected.

Success response:

```json
{
  "interactionId":"<server-generated ID>",
  "requestId":"<echoed UUID>",
  "conversationId":"<server-generated or existing conversation UUID>",
  "message":{
    "content":"...",
    "providerUsed":"deterministic",
    "modelUsed":"fx1-rule-correlator-v1",
    "offlineFallback":true,
    "inconsistencies":[],
    "nextSteps":[],
    "proposals":[]
  }
}
```

The message shape is the SHADOWCORE `BrainMessage` result without client message ID, role, or creation timestamp. When a conversation ID is supplied, recent persisted turns are included as untrusted conversation context. Provider failure may fall back to the deterministic engine. Streaming is not supported. Proposals are recommendations and do not execute tools.

`requestId` is the account-scoped idempotency key. HEART reserves it durably before inference. A retry with the same prompt and provider returns the stored completed response without another provider call. Reusing it with a different prompt/provider/conversation returns `409`. An in-progress request returns `409`; a failed or abandoned request is not run again under the same key. Use a new request ID only after the caller decides to continue. If the first request omits `conversationId`, its generated conversation ID is returned in the eventual response and reused for a matching retry.

### `POST /conversations/create`

Requires `brain:query` and a registered account/device credential. Accepts `accountId`, `deviceId`, `deviceToken`, and optional `title` (1–160 characters). Returns `{ "conversation": { "conversationId", "title", "status", "createdAt", "updatedAt", "expiresAt" } }`. IDs are generated by SHADOWCORE.

### `POST /conversations/list`

Requires `brain:query` and a registered account/device credential. Accepts optional `limit` (1–50) and `before: { "updatedAt": "<ISO timestamp>", "conversationId": "<UUID>" }`. Results are ordered by update time and ID descending. A non-null `nextBefore` is the cursor for the next page.

### `POST /conversations/history`

Requires `brain:query` and a registered account/device credential. Accepts `conversationId`, optional `limit` (1–100), and optional `beforeSequence` (positive integer). Messages are returned in ascending sequence order; `nextBeforeSequence` is the cursor for older history. An empty conversation returns an empty `messages` array. Archived conversations remain readable. Possession of a conversation ID alone grants no access.

### `POST /conversations/archive`

Requires `brain:query` and a registered account/device credential. Accepts `conversationId` and archives it without deleting messages. An active Brain request prevents archiving. Archived conversations cannot receive new messages. No conversation TTL or automatic deletion policy is configured; if an `expires_at` is explicitly set in the database, reads and writes fail with `410` after expiry.

All conversation route bodies allow only documented fields. Account IDs are not trusted on their own: SHADOWCORE checks the device ID and token hash against the same account and rejects revoked devices. The signed service request is also checked for key state, permission, timestamp and single-use nonce. The service identity does not grant universal device access.

Conversation messages and Brain interactions are not MIND memories. They are not automatically proposed or approved as knowledge. Only the existing, separate MIND governance workflow can create or review knowledge records.

### Learning routes already exposed by SHADOWCORE

These routes are part of the shared service API, though they are not AI execution endpoints:

| Method and path | Permission | Request/response |
| --- | --- | --- |
| `GET /learning/status` | `service:status:read` | No body; returns learning storage state and check time. |
| `POST /learning/read` | `learning:read` | Body contains account/device credential fields; returns account-scoped learning snapshot. |
| `POST /learning/devices/register` | `devices:manage` | Currently returns `403`; independent account approval is unavailable. |
| `POST /learning/devices/revoke` | `devices:manage` | Credential fields plus `targetDeviceId`; returns revocation result. |
| `POST /learning/records/lesson` | `learning:write` | Credential fields and validated lesson record; creates proposed knowledge. |
| `POST /learning/observations` | `observations:write` | Credential fields and validated observation; creates proposed knowledge. |
| `POST /learning/feedback` | `feedback:write` | Credential fields, category, note, optional correction; records feedback. |
| `POST /learning/records/:recordId/review` | `learning:review` | Credential fields and `decision` (`approve` or `reject`); reviews a record. |

Learning record schema constraints are enforced by SHADOWCORE's current learning validator. Account/device credentials are required where the storage operation requires them. Only approved knowledge is eligible for Brain retrieval; conversations do not become permanent knowledge automatically.

## Errors, limits, and timeouts

JSON errors use `{ "error": "safe message" }`. Current statuses include `400` invalid input, `401` failed service or device authentication, `403` permission or policy denial, `404` missing account-scoped resource, `409` conflict or idempotency mismatch, `410` expired conversation, `429` authentication throttling where applicable, and `503` unavailable storage or service. Do not rely on private provider or database details in error bodies.

The JSON parser currently caps request bodies at 10 MiB; Brain prompts have the stricter 12,000-character limit. Provider requests time out after 15 seconds by default; connectivity probes use 2.2 seconds. There is no general per-service API rate limiter today. Production ingress must enforce request-rate and connection limits until SHADOWCORE adds a durable, documented service quota. Replay protection is not a rate limit.

## Attribution and audit

Successful/denied machine authentication events are attributed to service ID `white-hacker` and key ID. Brain interactions record their request ID, account/device context, selected provider/model, prompt and answer in the account-scoped learning store. Conversation creation, history reads, request starts/failures/completions and archive actions append account-scoped learning audit events. Audit details include IDs, counts, provider/model and a prompt hash; they do not include conversation content. Key provisioning and revocation are attributed to the human administrator who performed them. This API does not provide an audit-summary read endpoint.

## Conversation storage migration

Migration `003_conversations` creates account-scoped conversation, idempotency-request and ordered-message tables with forced RLS and indexes. It is registered in the pinned migration manifest but has **not** been applied to a database. Inspect the exact target and run the read-only migration preflight before any separately authorized apply. Do not infer environment targets or apply the migration during local verification.

Conversation rows are retained and may be archived; no automatic deletion or default expiration is enabled. A processing request older than two minutes is not retried under its existing request ID. Start a new request ID only after the caller explicitly chooses to continue. This favors avoiding duplicate provider calls over transparently retrying uncertain requests after a server failure.

## Environment variable names

SHADOWCORE server-side variables relevant to this integration:

- `GEMINI_API_KEY`
- `OPENAI_API_KEY`
- `ANTHROPIC_API_KEY`
- `CEREBRAS_API_KEY`
- `OLLAMA_BASE_URL`
- `FX1_NEON_DATABASE_URL`
- `FX1_NEON_PROJECT_ID`
- `FX1_NEON_BRANCH_ID`

WHITE HACKER must store its Ed25519 private key in server-side secret storage. No WHITE HACKER key variable name is finalized here because its deployment contract belongs to that repository. No secret values belong in browser bundles, source control, or logs.

## Local integration testing

Run `npx tsx --test server/serviceAuth.test.ts server/whiteHackerBrainRoute.test.ts` for focused coverage, or `npm test` for the repository suite. The tests provision synthetic Ed25519 keys, sign requests using the exact raw-body format above, and use isolated temporary state. A minimal client should make an authenticated `GET /auth/verify`, then `GET /capabilities`, and only call `POST /brain/query` after its operator/account/device authority has been established through the separate identity design.

## Compatibility and unsupported operations

The `/v1` path is the compatibility boundary. Additive response fields may be introduced. Removing fields, changing authentication/signature rules, permissions, or request semantics requires a new versioned path and a migration period. Clients must ignore unknown response fields and must not infer authority from a successful service signature.

Not currently available through this contract: streamed conversation; security or investigation summaries; task status; usage or audit summary reads; public vision/audio endpoints; WHITE HACKER owner federation; independent device enrollment; and remote tool execution. Existing SHADOWCORE sensing modules remain governed by their existing SHADOWCORE operator/session permissions and are not exposed to WHITE HACKER through this API. Cross-device conversation continuity is implemented for registered devices through these signed APIs; a live WHITE HACKER end-to-end integration and independently verified human-owner assertion have not been demonstrated.

## Production readiness gaps

This API is authenticated and permission-gated, but the integration is not production-ready for a WHITE HACKER rollout. It lacks a general service rate limiter, a finalized independent owner/account federation contract, usage/audit read endpoints, summary/task APIs, and a cross-repository deployment/rotation procedure. Provider availability is not a guaranteed health signal. Keep WHITE HACKER dependent features disabled until those contracts and operational controls are implemented and reviewed.
