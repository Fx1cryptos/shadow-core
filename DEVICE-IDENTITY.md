# SHADOWCORE device identity and enrollment

## Administrator enrollment

Device enrollment is a human-administrator action. The WHITE HACKER service key cannot enroll or revoke devices, and the account ID is selected explicitly in the administrator URL. An administrator must confirm that the pseudonymous account ID belongs to the intended owner; this build does not have a verified identity provider or account-recovery link.

After migration `003_device_identity` is reviewed and applied to an approved non-production database, use an authenticated administrator session over HTTPS:

- `GET /api/settings/learning/accounts/{accountId}/devices` lists device metadata for that account.
- `POST /api/settings/learning/accounts/{accountId}/devices` with JSON `{ "label": "Owner Windows workstation", "profile": "windows_workstation" }` issues a server-generated device ID and a 256-bit random device token.
- `POST /api/settings/learning/accounts/{accountId}/devices/{deviceId}/rotate` immediately invalidates the old token and issues a replacement.
- `DELETE /api/settings/learning/accounts/{accountId}/devices/{deviceId}` revokes the device.

Enrollment and rotation return the raw token exactly once with `Cache-Control: no-store`. Save it directly in the authorized device's server-side secret store. Never put it in browser storage, source control, logs, screenshots, or chat. SHADOWCORE stores only its SHA-256 hash. Credentials expire after 90 days; rotate them before expiry. Revocation and rotation create account-scoped learning events and human-attributed SHADOWCORE audit entries. No database migration has been applied by this repository change.

## Least-privilege profiles

| Profile | Permissions |
| --- | --- |
| `windows_workstation` | Brain query, learning read/propose/review/correct/delete |
| `kali_development` | Brain query, learning read/propose |
| `iphone_mobile` | Brain query, learning read/propose/review/correct |

Profiles contain no administrator, service-management, enrollment, or device-revocation privilege. The WHITE HACKER integration remains a separate Ed25519-signed service identity; its service key does not receive device enrollment permission. Each request also requires the device ID and token. The server checks the token hash, account ID, revocation, expiry, and profile permission inside the account-scoped transaction.

## Migration and compatibility

Migration `003_device_identity.sql` adds profile and expiration fields to `fx1_devices`. Existing device rows receive the `legacy` profile and expire at migration time, so they fail closed and must be re-enrolled by an administrator. This migration is source-only until an isolated non-production database, migration history, connection role and RLS bypass attributes are verified and separately approved.

The application scopes every learning and Brain query by account ID and sets `app.fx1_account_id` inside its transaction. Composite account keys and PostgreSQL RLS policies remain defense in depth. This code review cannot confirm the privileges of a live database runtime role; verify that it is not a superuser or `BYPASSRLS` role before any staging acceptance test.
