<!-- coderabbit-ai-generated:v1 -->

# SHADOWCORE | Local defensive investigations

Review candidate only. Branch feature/recon-ip-intelligence, based on feature/real-ai-voice-device-integration at af43f81cedc3929d5fd9e2e9b66188762b91ca60. No changes to FX1-Ai-management. No shared contract negotiated. Do not point another application at these operator endpoints.

## Review and setup

From a clean disposable checkout at the exact base, keep the patch outside the checkout. First run git rev-parse HEAD and git status --short --ignored. If the revision differs or there are changes, stop. On a new isolated review branch only:

    git apply --check /path/to/shadow-investigations.patch
    git apply /path/to/shadow-investigations.patch
    bun install --frozen-lockfile --ignore-scripts
    bun run lint
    bun run build
    bun run test

No dependencies or new environment variables added. Use a disposable FX1_DATA_DIR outside the checkout; never copy live operator state into a test. PostgreSQL tests require FX1_DISPOSABLE_POSTGRES_URL for a fresh isolated local PostgreSQL with schema and role creation privileges, plus FX1_MIGRATION_INTEGRATION_CONFIRM=DISPOSABLE_DATABASE_ONLY. Without these the existing suite skips those checks. No new SQL migration. The existing state file gains caseEvents (defaults to empty); the existing purge covers these by import date, and reads use the current retention window. The global limit is 2,000 retained observations; a full store refuses imports. Secure the state volume, exports and backups separately. Existing audit JSONL records policy decisions, not proof of successful disk commit or immutable history.

## Operator API and controls

Use ScannersWorkspace > Security investigations. Select an existing approved public IP scope with an authorization reference and ip_intel permission. Approval and expiry are evaluated on each request. No DNS, remote fetch, or provider credentials are involved. Stored administrators only; environment-only admin access is excluded. Scopes are shared within the existing workstation account, but events are private to the importing operator, account, scope ID and normalized address. Approval is administrative attestation, not independent proof of ownership. Bearer authorization uses the existing operator API. Budget: 30 authenticated requests per operator per minute per process, including refresh and downloads.

- GET /api/investigations/:scopeId returns {events:[...]} newest import first.
- POST to that path accepts one JSON observation and returns 201 {id}. A case is identified by caseRef within the operator and asset. Do not submit secrets, personal identifiers, raw logs or arbitrary URLs.
- GET /api/investigations/:scopeId/report returns the complete visible JSON report as an attachment, regardless of the current UI filter.
- Expected errors: 400 invalid observation, 401 invalid session, 403 denied scope/role, 409 duplicate source and evidence reference, 429 rate limit, 507 capacity.

Example synthetic observation:

    {"caseRef":"IR-1","reference":"evt-1","source":"internal","observedAt":"2026-01-01T00:00:00.000Z","verdict":"unknown","confidence":0}

Identifiers: 1–64 ASCII letters, digits, underscore or hyphen. Use UTC ISO timestamps with milliseconds. Confidence is an integer from 0 to 100; verdict is unknown, suspicious or benign. Optional metadata: country (two uppercase letters), asn (positive 32-bit integer), isp (up to 80 restricted characters). Internal, Shodan and GreyNoise observations use the exact labels internal, Shodan and GreyNoise. They are unverified operator attributions only. Import only data authorized for local retention and export. No provider account setup is needed.

## Boundaries

InvestigationDesk refreshes once per minute while mounted. A dedicated browser worker flags cases with suspicious events attributed to multiple distinct labels. This is a review hint, not independent corroboration, an AI decision or enforcement. No continuous server queue, AI analysis, maps, provider lookups, new HEART authority or MIND memory writes. Existing scope, operator and retention controls remain in use. Verify browser behavior, session changes, CSP worker availability and local downloads before release.

## Verification

Ubuntu 26.04, Node 24.21.0, Bun 1.4.2. Frozen install passed. TypeScript initially rejected an incomplete fixture; corrected and bun run lint passed. bun run test: 157 passed, none failed or skipped with disposable PostgreSQL 18.7. bun run build: passed, including worker and PWA. Browser acceptance unavailable. No production deployment or live provider setup.
