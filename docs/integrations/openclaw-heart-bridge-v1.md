# OpenClaw to SHADOWCORE HEART bridge v1

**Status:** development contract only. No OpenClaw service key is provisioned by an HTTP route, and no live bridge is configured or verified.

## Trust boundaries

- WHITE HACKER remains the intended human administrative interface. Its current admin session is not an independently verifiable owner assertion and does not provide the owner federation required for HEART decisions.
- HEART verifies service identity, request signatures, key state, permission intersection, freshness, replay state, and authorization audit before admitting a service request.
- OpenClaw is the subordinate service identity `openclaw`. Its Ed25519 key is distinct from WHITE HACKER service keys, owner assertion keys, and Gateway credentials.
- OpenClaw service authentication does not establish human owner authority or device authorization.
- Tailscale presence, OpenClaw pairing, a Gateway health endpoint, and service `/status` do not establish HEART device enrollment or device operational status.

## Future owner assertion and step-up requirements

The inspected WHITE HACKER admin flow verifies a configured email and password/passphrase, uses scrypt for the configured password hash, and issues a 12-hour HMAC-signed session backed by a durable revocable session record. The inspected flow does **not** implement MFA, WebAuthn, TOTP, or an authentication-assurance claim. This ordinary session cannot be treated as independently verified owner authority.

Before any owner-authorized HEART operation, a separately reviewed contract must define a compact JWS with:

```text
protected header: alg=EdDSA, typ=fx1-owner+jwt, kid=<trusted-owner-assertion-key-id>
claims: ver, iss, aud, sub, account_id, auth_time, acr, amr, scope, nonce, jti, iat, nbf, exp
```

HEART must require an exact configured issuer and deployment audience; an opaque immutable subject explicitly mapped to an SHADOWCORE account; a fixed least-privilege scope; an outstanding single-use HEART nonce; a unique single-use `jti`; bounded clock skew; and a maximum assertion lifetime of five minutes. `auth_time`, `acr`, and `amr` must come from server-side WHITE HACKER authentication state, not browser input. Signature validation, mapping validation, nonce/JTI consumption and authorization audit must fail closed.

Recommended minimum additional assurance for sensitive owner authority is fresh WebAuthn with user verification inside the existing WHITE HACKER session. TOTP fallback is not enabled by this design; whether to permit it and how to recover from lost authenticators require explicit owner approval. Owner approval is also required for the authoritative issuer, immutable subject/account mapping source, initial trust-root custodians, emergency recovery approvers, and which capabilities may be asserted. The assertion key must be separate from WHITE HACKER service signing, SHADOWCORE session signing, OpenClaw service signing and device keys. HEART must pin an approved public-key set, enforce `kid` rotation overlap, and support explicit key and subject revocation.

No issuer, key, owner identity, account mapping, or recovery credential is provisioned by this development bridge.

## First bridge permissions

The first-bridge allowlist is exactly:

```text
service:verify
service:status:read
devices:status:read
```

The current store accepts older OpenClaw permission values for persisted-record compatibility, but the bridge filters effective permissions against this allowlist. Those historical values do not authorize any route in this version.

## Signed request format

All implemented routes require these headers:

| Header | Rule |
| --- | --- |
| `X-FX1-Service-ID` | Literal `openclaw` |
| `X-FX1-Key-ID` | Active registered key ID |
| `X-FX1-Timestamp` | Unix seconds, within 60 seconds of HEART time |
| `X-FX1-Nonce` | Base64url nonce, single use during replay retention |
| `X-FX1-Signature` | Ed25519 signature over the canonical request |

The signed UTF-8 payload is the JSON serialization of:

```text
["FX1-SERVICE-REQUEST-V1", serviceId, keyId, uppercaseMethod, originalUrl, timestamp, nonce, lowercaseHexSha256OfExactRawBody]
```

For a GET with no body, hash the empty byte string. The original URL includes the exact path and query. A replay persistence or authorization audit failure prevents the handler from running.

## Implemented routes

Base path: `/api/integrations/openclaw/v1`.

### `GET /auth/verify`

Requires `service:verify`. Returns the authenticated service/key and effective permissions. It also reports device status as unavailable because there is no verified HEART device registry.

### `GET /status`

Requires `service:status:read`. Reports that this authenticated HEART request was served. It does not assert Gateway health, model inference, or device connectivity.

Both responses are `Cache-Control: no-store`.

## Explicitly unavailable in v1

- Device status read endpoint: unavailable until a distinct HEART registry can authenticate device identity and authorization. No OpenClaw telemetry is accepted as HEART state.
- Device enrollment, pairing, revocation, or capability changes.
- Task assignment, claim, completion, or remote command execution.
- MIND proposal submission, approval, rejection, or memory retrieval.
- Owner assertion, account mapping, or human authorization exchange.
- Gateway pairing or token handling.

This prevents service-key provisioning through SHADOWCORE's local admin API and avoids using a service-key provisioner as a MIND owner. The internal provisioning/revocation helpers are not exposed as HTTP routes; a reviewed WHITE HACKER owner-authority integration is still required before an administrative workflow can be enabled.

## Persistence and failure behavior

Service and replay records use the existing SHADOWCORE state store. Authorization audit uses the existing append-only local audit file. A successful signed request consumes its nonce before the audit decision; if the audit write fails, HEART returns unavailable and does not call the route handler. Provisioning helpers use a write-ahead intent audit and revoke a newly written key if the completion audit cannot be persisted.

This is local persistence, not an independent release checkpoint or tamper-resistant external audit service. Existing release and recovery gates remain in force. Do not use this development bridge for production activation.

## Next integration stages

1. Agree and implement independently verifiable WHITE HACKER owner assertions, including step-up assurance; do not infer MFA from the current admin session.
2. Establish an owner-mapped HEART device registry with per-device keys, explicit capabilities, revocation, durable audit, and real authenticated health tests.
3. Add read-only device status only when it can query that registry and distinguish observations from device-authenticated facts.
4. Design typed task capabilities and MIND proposal provenance as separate permissions. Do not add generic shell execution or service self-approval.
5. OpenClaw currently has no conversation read/write permission or route. Cross-device conversations are exposed only through the separate WHITE HACKER signed service API, with registered-device authorization. Any future OpenClaw conversation capability requires a separate security review and authorization.
6. Add native iPhone Siri/App Intents and platform-specific voice/location clients after their OS permissions and background limits are implemented and tested.

The product is not complete when the service verifies or its status route answers. The WHITE HACKER conversation API persists and scopes text history, but no live WHITE HACKER end-to-end integration, independently verified owner assertion, or voice continuity has been demonstrated. End-to-end user journeys still require authenticated owner and device flows, real capability execution, governed memory, and demonstrated text/voice continuity across authorized devices.
