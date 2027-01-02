<!-- coderabbit-ai-generated:v1 -->

# EmailOSINT workstation guide

Open **Scanners → EmailOSINT** from the SHADOWCORE workstation dashboard. Analysts and administrators can save targets, run investigations, and export JSON reports. Listings, mutations, and reports are scoped to both the server's workstation account and the operator identity. The HTTP routes are available only in the existing development workstation mode. Production still only exposes probes and the signed WHITE HACKER integration.

## Checks and authorization

- **Domain:** Enter an email address to inspect its domain. The check covers exact-domain MX, SPF and DMARC records and up to five specified DKIM selectors. It does not check mailbox existence, try SMTP, evaluate SPF includes or redirects, discover parent DMARC policies, or verify signatures on messages. A Null MX explicitly advertises no mail service.
- **Permission:** Confirm each external investigation. Breach and header checks require an administrator mapped by HEART. Set `FX1_WORKSTATION_ACCOUNT_ID` to the existing account ID (`fx1_` plus 64 lowercase hex characters) and `FX1_HEART_ACCOUNT_OWNERS` to a JSON object mapping that ID to the existing admin operator ID, not a display name. Restart the workstation. Unmapped admins retain ordinary access but cannot run sensitive checks or open sensitive reports. Binding an account changes the storage scope; records in the local-workstation scope are not transferred. Back up first.
- **Breach intelligence:** Keep `FX1_EMAIL_OSINT_HIBP_KEY` on the server. [Range](https://haveibeenpwned.com/API/v3#BreachesForHashRange) sends six SHA-1 characters and requires k-anonymity access. Check IncludesKAnon in the subscription status. If unavailable, explicitly choose [Direct](https://haveibeenpwned.com/API/v3#BreachesForAccount) to send the full email address in the HTTPS request path. Never enable request URL or header logging on this traffic. There is no automatic fallback. Reports include names and available dates and data categories. Authorization failures and rate limits are not negative results.
- **Public profile:** Enter a known GitHub handle. An existing profile without a matching public email has low confidence; a matching, self-reported public email has medium confidence. Email addresses are never sent to GitHub, and EmailOSINT does not enumerate usernames or test account recovery.
- **Headers:** Paste the headers of a message you own or have permission to analyze. The same owner control as for breaches applies. Reports retain bounded hop observations, parsed timestamps, relay candidates and unverified authentication verdicts. Do not infer a private device IP, verify identity, or treat an Authentication-Results header as trusted without an independent trust boundary.
- **IP reputation:** Set `FX1_EMAIL_OSINT_ABUSEIPDB_KEY` on the server. Enter a public IPv4 or IPv6 address explicitly. The provider receives only that IP and the analysis window. Header candidates do not trigger provider calls.
- **Pwned Passwords:** Confirm the separate five-character SHA-1 prefix lookup before submitting. The browser hashes the input after submission and compares it with the padded range response. Neither plaintext nor the complete hash leaves the browser. The server stores no prefix, suffix, or result. Web Crypto requires a secure browser context such as the loopback workstation.

## Storage and operation

EmailOSINT uses a private SQLite database, `emailosint.sqlite`, under the existing `FX1_DATA_DIR` (default `.fx1-data`). It runs with the existing single process lock. Back up the file under the same controls as the workstation state, with the application stopped or with a consistent SQLite backup. No Neon migration is required. Deleting a target removes its investigation history from the active database; previously downloaded reports and backups must be managed separately.

The workstation permits up to 100 targets per operator and 100 investigations per target. Targets can be relabelled or deleted. Importing a report adds its target only. Search history by date or ID, compare reports, archive, restore or delete runs. Archives count toward the limit. On Unix the database must be a private regular file owned by the service user (0600); inspect ownership and permissions before upgrading. On Windows restrict the data directory via ACLs. Reports mark DNS and provider findings as observations and retain caveats. Sensitive operations and exports are audited without provider keys, headers, input passwords or their hashes. No investigation records are sent to generative providers or enrolled in MIND learning. Existing air-gap settings block network checks; authorized header analysis remains available locally.

For live checks, configure only approved service keys. Provider requests go to fixed HTTPS hosts, reject redirects and time out; a provider outage is shown as unavailable while other evidence remains usable. Do not use live personal data to test the integrations.

## Provider transport and verification

The socket resolves the fixed provider hostname once per connection and checks every address before returning the requested callback shape. A single disallowed answer rejects the set. TLS uses the original provider hostname. No redirect is followed. Errors, missing credentials and rate limits do not establish absence of breaches. Check provider access independently before relying on live results.

Use Node 24 with the existing Bun lockfile on a compatible workstation. Run the following from the repository root:

```sh
node --import tsx --test server/emailOsint/*.test.ts src/lib/pwnedPassword.test.ts src/components/EmailOsintPanel.test.tsx
bun run test
bun run lint
bun run build
bun run build:backend
```

On 32-bit Android with Node 24, use only the dependency-free check below before moving full validation to a supported workstation. This check does not confirm live provider access or release readiness.

```sh
node --test --test-concurrency=1 server/emailOsint/intelligence.test.ts
```
