<!-- coderabbit-ai-generated:v1 -->

# SHADOWCORE owner workflow: independent QA

Use an isolated, durable single-writer test host. Production remains blocked. Follow [production boundaries](production.md) and [HEART enrollment](OWNER_SESSION_HEART_CONTRACT.md). Never put service keys or device tokens into a browser, PWA or shortcut. WHITE HACKER's trusted backend signs each request. These endpoints require peer client work before physical QA.

## Local model

On the host running SHADOWCORE, confirm the existing llama-server is bound only to 127.0.0.1:8080. Verify GET /health returns status ok and /v1/models lists exactly one model with a short non-path ID (use llama-server --alias if necessary). Enable the existing provider policy switch FX1_LLAMACPP_ENABLED=true only for this trusted process. Use preferredProvider llamacpp. The HTTP check proves endpoint readiness, not the identity or attachment of a particular USB drive. Stop the server and confirm the next probe degrades and explicit signed requests fail with 503. Restart and measure the first successful response. Check Ollama separately via /api/tags on its configured loopback origin. No cloud credentials are needed for local models.

## Signed POST operations

Use /api/integrations/white-hacker/v1/ with a fresh service signature, nonce, matching HEART assertion and JSON credentials (accountId, deviceId, deviceToken) for every call. Confirm the account and service are independently approved. Verify a wrong scope, revoked credential and expired grant fail.

- On the selected receiver, POST owner/receive with credentials only and brain:query. Keep the request open. A second wait conflicts (409). Timeout is 204 after 15 seconds; reauthorize before reconnecting. Limit: 64 waits per process and 12 requests per minute per account/device shared with daily reads.
- On a different enrolled device POST brain/query with credentials, requestId, prompt, preferredProvider and replyDeviceId equal to the receiver UUID. Verify the sender gets its normal result and the receiver sees only interactionId and answer. Disconnect or revoke the receiver before completion and check no private response appears. Delivery is best effort, one-shot, same process, without offline replay or delivery receipts.
- POST owner/daily with credentials only and learning:read. Requires reviewed schema 002, not applied by this task. Compare previous UTC day counts, active approved titles (up to 20), current pending count and seven days of review questions with seeded records. An external trusted client must request this report; there is no scheduler. With explicit consent, submit a question answer using learning/records/lesson with learning:write, returned sourceName, title, content and numeric confidence (0–1). Verify the proposal event and that retrieval excludes the answer until separate review. The queue is derived from activity and source labels, not model uncertainty.
- For the workstation UI verify local-only selection, typed chat, push-to-talk permission denial, stop, transcript confirmation, muted text, local playback and stop. Check phone-sized layouts, API navigations, offline shell and update behavior on actual devices. Do not treat an installed shell as an offline model.

## Limits

No continuous location permission. The current HTTP policy denies geolocation. No encrypted home store, routing integration or Siri intent ships here. Public Nominatim has a [one request per second maximum](https://operations.osmfoundation.org/policies/nominatim/) and is not a private routing backend. Do not submit home coordinates there. Prefer a private geocoder and routing engine after a device-specific consent and key-management design. No hosting plan, persistent job service or always-on availability has been verified.
