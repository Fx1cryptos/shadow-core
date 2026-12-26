<!-- coderabbit-ai-generated:v1 -->

# WHITE HACKER → HEART staging runbook

Target: Fx1cryptos/shadow-core. Peer: fx1codes/Fx1-white-hacker PR 17, a0248a8. Use an isolated non-production deployment, single writer with persistent FX1_DATA_DIR, synchronized clocks, HTTPS, and a disposable account database already prepared for the learning schema. No migration in this procedure. Keep paid providers and remote execution disabled.

## Independent authorization and registration

WHITE HACKER remains the human entry point. Use the existing admin bearer through its trusted backend, never a browser form or service credential. No new login is provided. An independent deployment administrator must first verify ownership and supply FX1_HEART_ACCOUNT_OWNERS as a JSON object mapping each exact fx1_ plus 64 lowercase hex account ID to its existing SHADOWCORE admin operator ID. Missing/mismatched policy denies approval. A service cannot set this mapping. Do not trust an email, session reference or device ID as proof. Approval requires the admin to independently verify the current WHITE HACKER session, expiry and device associations. Use a distinct key per environment: V1 has no explicit audience claim.

Send this request through that authenticated backend (replace placeholders; use actual newlines encoded as JSON escapes). Existing requireAuth(['admin']) validates the session and current role. Set an ISO UTC expiry strictly in the future, at most 365 days from registration, e.g. seven days for staging.

```http
POST /api/settings/service-integrations/white-hacker/keys HTTP/1.1
Host: <staging-host>
Authorization: Bearer <existing-admin-session>
Content-Type: application/json

{
  "keyId":"white-hacker-5682645665f0",
  "publicKeyPem":"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAc72cVgBIIXIPpytZ0u2o9tfD+hZpXkjt+EuJsqLPTUk=\n-----END PUBLIC KEY-----",
  "accountId":"<approved-account-id>",
  "expiresAt":"<future-UTC-ISO>",
  "permissions":["service:verify","service:status:read","brain:query","learning:read","owner:session:revoke"]
}
```

201 must contain service.id white-hacker, active status, requested permissions, key.id, createdAt and expiresAt. Check the service:key_provision audit and use WHITE HACKER diagnostics to sign fresh GETs to /api/integrations/white-hacker/v1/auth/verify and /status (same prefix). Expect authenticated:true, matching keyId and permissions, and available status. Only the owner workstation signs. Duplicate ID or public material: 409. Rotate with a new key pair and ID, approve the session for that key, verify, then DELETE /api/settings/service-integrations/white-hacker/keys/:keyId with the admin bearer. Revoked keys cannot be reused. Legacy unscoped keys cannot authorize owner operations.

Service permissions: service:verify for preflight, service:status:read for both status routes, brain:query for BRAIN (including its internal knowledge lookup), learning:read for snapshot. Add learning:write for lesson proposals, observations:write for observations, feedback:write for feedback, learning:review for approve/reject only if needed. devices:manage allows account device revocation with an active credential and grant; omit for ordinary use. owner:session:revoke is exclusively for the signed outbox. No separate assertion permission or admin permission.

## Enroll and grant

Use the same admin bearer and POST JSON under /api/settings/service-integrations/white-hacker/ for all three operations. The service learning/devices/register route stays denied. This independent ceremony supersedes the blanket enrollment freeze in security-recovery.md only for explicitly mapped admins.

1. On the workstation generate a separate Ed25519 device key in secure storage and a random 32-byte device token encoded unpadded base64url. Store the token only in the workstation server secret store (FX1_DEVICE_TOKEN), never browser storage, logs or source. Independently compare the device public key with the owner. POST challenge with {accountId,keyId,publicKeyPem,scopes,expiresAt}; publicKeyPem is the device SPKI with LF newlines, scopes e.g. ["brain:query","learning:read"], expiresAt ISO no later than service key expiry. Check the returned account, scopes, deviceId (new UUID), expiry (Unix milliseconds) and public key.
2. Within five minutes compute tokenHash = lowercase SHA-256 hex of UTF-8 token text. Sign UTF-8 JSON.stringify(["FX1-DEVICE-V1",challenge,accountId,deviceId,scopes,expiresAt,tokenHash]) with the separate device key using the exact challenge response values. POST enroll with {accountId,keyId,challenge,tokenHash,signature} (signature unpadded base64url). Expect 201 and matching deviceId. Save as FX1_DEVICE_ID beside FX1_ACCOUNT_ID. SHADOWCORE stores only the hash in account-scoped fx1_devices; HEART enforces credential expiry. Failed enrollment needs a fresh challenge; no upsert. To revoke an account device use signed POST learning/devices/revoke with {accountId,deviceId,deviceToken,targetDeviceId} and devices:manage. Re-enroll with fresh credentials and ID after expiry or revocation.
3. POST grant with {accountId,keyId,deviceId,sessionRef,workstationId,rememberedDeviceId,scopes,expiresAt}. Use the verified WHITE HACKER session hash prefix (24 lowercase hex), its workstation ID and remembered ID (explicit null when absent). These IDs are distinct from the SHADOWCORE deviceId. Grant only approved device scopes. ISO expiry must be no later than the actual owner session, device and key expiry. Expect 201 approved:true. Repeat for new sessions; never substitute a new mapping for a revoked identity. The live session source and secure storage reside at WHITE HACKER; HEART verifies its local grant and received revocations, not a live cookie introspection API. Deliver pending revocations promptly.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:a775e64589c8a7a7f22c62d58c1bf5fab798ef826aa441c0c80c560fcfc2f144 -->

## Device profiles and rotation

For an owner-approved profile, add profile to the existing challenge body. Example:

```json
{"platform":"windows","declared":["camera","microphone"]}
```

Platform identifiers: windows, kali-wsl2, iphone, itel-android, samsung-ue37d6500. Use a different credential for each installation. Valid declarations are camera, microphone, speaker and tv-control. Declarations describe requested integration only. They never authorize access. Include devices:read in the service key, device scopes and session grant for health checks. The peer signer at a0248a8 needs to allow this new assertion scope.

For profiled challenges use the separate device key to sign this exact UTF-8 JSON array, preserving array order and the numeric Unix millisecond expiry from the challenge. Submit the same enroll body as above.

```js
["FX1-DEVICE-V2", challenge, accountId, deviceId, scopes, expiresAt, tokenHash, profile.platform, profile.declared, replaces ?? null]
```

For rotation supply replaces (the old SHADOWCORE device UUID) on the challenge, a fresh device key and a new random token. The database retires the previous credential and inserts the new one in one transaction. HEART records the new device separately after commit. If that write fails, the new credential cannot authorize requests; reconcile the database and HEART before retrying. A replacement has a new ID and needs a fresh verified owner session and grant. Legacy V1 enrollment has no hardware profile and cannot rotate in place. Keep credentials in protected device storage. A platform unable to protect credentials and sign challenges requires a separately authorized adapter with its own identity.

### Connection and capability API

POST /api/integrations/white-hacker/v1/devices/capabilities with the signed service request and fresh devices:read assertion. JSON body: {accountId,deviceId,deviceToken,targetDeviceId?}. Omitting targetDeviceId checks the caller. A caller with this permission may inspect status for other devices in that same account. Invalid caller credentials or grants are denied before disclosure. The response is uncached and contains status, platform, lastSeenAt (UTC ISO or null) and capabilities keyed by declaration name.

- requires_enrollment: target absent from this account.
- requires_owner_approval: no unexpired, unrevoked target grant for this key.
- not_configured: no device profile or hardware declaration.
- unavailable: expired, retired, revoked or no authenticated contact within five minutes.
- available: recent authenticated contact with a configured and approved identity. This is not proof of an open physical connection.
- unsupported_hardware_or_api: declared hardware has no verified adapter. No hardware operation or remote command is enabled.

Before physical qualification, verify native or companion client credential storage, device challenge signing, owner mapping, token rotation, network connectivity and platform APIs on each installation. Simulated enrollment is not hardware qualification.

## Signed requests

<!-- /coderabbit-ai-generated:v1 -->

Keep FX1-SERVICE-REQUEST-V1 over exact method, original URL, timestamp, nonce and raw body digest. For privileged POSTs and owner preflight GET auth/verify, attach X-FX1-Owner-Assertion: base64url(compact JSON claims).base64url(Ed25519 signature). Use the active service key. Claims are exactly version, serviceId, keyId, sessionRef, accountId, deviceId, scopes (one-element array), requestNonce, issuedAt, expiresAt (integer Unix seconds), jti (16–64 URL-safe characters; peer generates 32). Sign UTF-8 JSON.stringify of:

```js
["FX1-OWNER-SESSION-V1","white-hacker",keyId,sessionRef,accountId,deviceId,scopes[0],requestNonce,String(issuedAt),String(expiresAt),jti]
```

Lifetime 1–120 seconds, up to 10 seconds future skew, no grace after expiry. Use fresh nonces and JTIs for each request. Issuer is serviceId; audience is implicit in the environment-specific registered key, signed service destination path and scope. No aud or owner claim exists; unknown claims are rejected. The operator comes from the independent grant. Body account/device must match, and MIND authenticates deviceToken. A service-only verify GET never grants owner access. Smoke-test signed learning/read (privacy-filtered empty arrays) and brain/query (add UUID requestId, prompt, preferredProvider deterministic). Check HEART audit decisions.

## Revocations

Signed service POST /api/integrations/white-hacker/v1/owner/session/revocations, one record per request with owner:session:revoke. No live owner assertion is needed after sign-out.

```json
{"version":"FX1-OWNER-SESSION-V1","accountId":"<approved-account-id>","subjectType":"owner_session","sessionRef":"0123456789abcdef01234567","deviceId":null,"idempotencyKey":"owner-session:0123456789abcdef01234567","reason":"owner_session_revoked","revokedAt":"2026-12-24T12:00:00.000Z"}
```

Account is mandatory even if the peer can emit null. For remembered_device or device use sessionRef:null, WHITE HACKER deviceId, and remembered-device:<id> or device:<id>. These tombstones deny linked grants, including future approvals; they never update fx1_devices. Reason is a short machine code. Timestamp is UTC ISO with milliseconds. Exact retries preserve original evidence. HTTP 200 {"outcome":"accepted","acceptedAt":"<UTC-ISO>"} or "duplicate" with original acceptance time follows durable state storage. Never acknowledge 400 invalid, 401 authentication failure, 403 denied, 409 conflict or 503 unavailable. Retry transient failures with identical record and fresh service signature. Verify a fresh assertion for the revoked session is denied. Preserve the full state and audit history; follow recovery restrictions before restoring backups.
