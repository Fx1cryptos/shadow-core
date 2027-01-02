<!-- coderabbit-ai-generated:v1 -->

# Scanner workstation recovery and release

Use [runtime and recovery](runtime.md) for the service and [EmailOSINT](emailosint.md) for owner mapping. These tools are development-only. Production must reject scanner APIs, including with a workstation token.

## Before changing a workstation

1. Record the revision, lockfile checksum and installed Python, Pillow and Tesseract versions. Use a private, writable data directory, one process and the same workstation account mapping. Reject a mismatched owner or unrecognized backup. Set SHADOWCORE_PYTHON to an executable name or path without arguments, surrounding whitespace or control characters.
2. Drain traffic and send SIGTERM. Wait for exit code zero. The listener_ready, shutdown_started and shutdown_complete JSON events carry no evidence. Allow more than the 15-second hard deadline. Investigate a timeout or cleanup failure before copying anything.
3. Back up the stopped data directory as a consistent encrypted set, including emailosint.sqlite and any sidecars, state, audit and claim metadata. Keep credentials separately under the existing secret policy. Restrict access and verify checksums. Never publish a backup as a test artifact.
4. Rehearse recovery offline into a separate private directory. Check SQLite integrity and foreign keys, owner-only file permissions and original account binding. Startup rejects orphaned investigations or archive records. Quarantine damaged copies; do not discard rows or bypass the restore authorization hold. Reconcile session revocations, grants and replay state independently before any access.

## Candidate and rollback

Build a clean, pinned revision using Bun with the frozen lockfile. Run both test suites, lint, both builds, advisory checks and independent QA. Stage only in an isolated fixture. GET /livez checks the process; /readyz returns 503 with Retry-After during startup or drain. Neither proves storage or provider health. Verify an authenticated synthetic save/read/restart/delete cycle. Do not publish or deploy without separate approval.

On a failed check, keep traffic closed, drain, preserve diagnostics without evidence, and restore the last approved artifact with its matching dependencies. Verify data compatibility before opening the existing database. If restoration is necessary, follow the offline procedure above and reconcile changes made since backup. Repeat probes, access checks and synthetic recovery before reopening.

## Input limits

Screen Reader accepts a single PNG, JPEG or WebP up to 4 MiB, 8 megapixels and 8192 pixels per side. The loopback form allows six uploads per rolling minute, five seconds idle and ten seconds total for body reads. Tesseract has twelve seconds. Only use authorized, non-sensitive screenshots: text masking cannot guarantee recognition of every secret.

Wi-Fi imports remain unverified. Signal bands are heuristic: strong from −60 dBm or 70%, fair from −75 dBm or 40%, otherwise weak. Missing readings stay unknown. Channel numbers can overlap across bands; counts are not interference measurements.
