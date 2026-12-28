<!-- coderabbit-ai-generated:v1 -->

# EYES Phase 1: local still image quality

This is an opt-in signed operation on the persistent SHADOWCORE Node host. It accepts a submitted PNG or JPEG only. It never opens a camera, processes video, sends images to a provider, saves evidence or adds data to MIND/BRAIN. The existing `media/eyes/inspect` PNG-header contract and legacy EYES routes are unchanged.

## Local worker setup

Use a private Python virtual environment on the same approved host. From the SHADOWCORE repository root:

```sh
python3 -m venv .venv-eyes
.venv-eyes/bin/python -m pip install --only-binary=:all: -r tools/eyes/requirements.txt
.venv-eyes/bin/python -B tools/eyes/test_worker.py -v
```

On Windows use `.venv-eyes\\Scripts\\python.exe`. Set `FX1_EYES_PYTHON` to the absolute interpreter path in the persistent service's private host configuration. Without that setting there is no worker, and authorized valid requests return 503. Deploy the checked-in Python worker file along with the Node bundle and launch from the repository root. There is no model or network download at runtime.

The worker uses a separate process with a minimal environment, one OpenCV CPU thread, OpenCL disabled, stdin/stdout only, and a 2-second execution deadline including startup. At most one job is admitted at a time; the slot stays occupied until the process closes. Linux adds a 512 MiB address-space ceiling. On other hosts apply resource limits in the service manager and qualify locally. Process separation isolates a native crash; it is not a privilege sandbox. For deployment, use a least-privilege host account and a host policy denying worker network and hardware access, with code and packages read-only. Do not colocate customer secrets or data with the worker. Headless OpenCV is Apache 2.0; include third-party wheel notices if redistributing. This configuration does not support Vercel Functions or Workers.

## Signed contract

`POST /api/integrations/white-hacker/v1/media/eyes/process`

- Requires signed service request and nonce-bound owner assertion, both covering the existing account/device contract. `eyes:process` must be explicitly granted at service key, V2 enrollment, owner session and assertion; it is not a default and `eyes:inspect` does not imply it. Samsung monitor-only profiles are excluded. No camera declaration is required for a file upload.
- Send JSON with exactly `accountId`, `deviceId`, `deviceToken`, `requestId` (UUID), `consent: true`, `mimeType` (`image/png` or `image/jpeg`), `base64` (canonical standard base64 with padding where needed), and `contentSha256` (lowercase digest of decoded input bytes).
- Maximum compressed bytes: 1,048,576. Maximum decoded pixels: 4,000,000. The route also bounds JSON buffering and rejects compressed HTTP bodies. The worker checks the format, PNG chunk integrity or JPEG framing, and requires successful pixel decode. Dimensions describe the encoded raster; EXIF orientation is ignored.
- Return `requestId`, `contentSha256`, `format` (the validated MIME type), `width`, `height`, and `quality`. `meanBrightness` is mean grayscale level (0–255); `darkFraction` and `brightFraction` are fractions of pixels at or below 16 and at or above 239. `laplacianVariance` is the variance of the grayscale Laplacian after limiting the longest side to 512 px. Higher values usually indicate more detail; noise and scene content affect the metric. There is no universal blur or exposure cutoff.
- 400 for unsupported, malformed or over-pixel-limit images; 413 for oversized compressed bytes or JSON; 415 for compressed request transport; 429 with Retry-After if a job is active; 504 for worker deadline; 503 for unavailable worker, state or required audit. Standard 401/403 authorization failures apply. Responses are not cacheable.
- HEART is checked at admission, before dispatch, periodically during the child process, and immediately before returning. The live database credential is checked in short, separate transactions before and after decoding. The required admission audit precedes dispatch and the required completion audit precedes response. Audit contains only service identity, action, outcome and fixed messages. No image, digest or quality values are written to audit or storage.

Authenticated capabilities add `capabilities.imageQuality` with the endpoint, scope, formats, byte/pixel limits and `mode: "local-cpu"`. `state` is `not_configured` or `unverified` (absolute interpreter configured, worker liveness still unverified). The aggregate semantic vision capability remains unavailable. The presence of a capability does not grant access.

## WHITE HACKER follow-up

Add `eyes:process` as an explicitly opt-in permission to the service configuration, device/enrollment scope allowlists, and owner assertion signer. Add a separately labeled still-image action in the existing operations adapter. Use the already approved same-origin owner flow and require explicit consent on the selected file. Validate MIME and limits before sending, request a fresh signed nonce, and verify echoed UUID, digest, dimensions and finite quality values. Show invalid, busy, timed out and unavailable outcomes distinctly. Do not reinterpret the PNG-header response or add media to BRAIN. Do not surface camera controls from this capability. No peer repository changes are included.

## Qualification

Run `bun run test`, `bun run lint`, `bun run build`, and `bun run build:backend`. For the real signed worker integration set `FX1_EYES_PYTHON` to the same prepared interpreter when running the suite. Exercise non-production account/device approval, expiry, revocation and audit failure before enabling. Use synthetic assets for benchmarks. Proposed laptop targets are 1080p p95 at or below one second, worker peak RSS at or below 256 MiB (including startup), and no increase in HEART handler latency at the same request rate. These are qualification targets, not measured Windows or Android results.
