<!-- coderabbit-ai-generated:v1 -->

# EmailOSINT workstation guide

Open **Scanners → EmailOSINT** from the SHADOWCORE workstation dashboard. Analysts and administrators can save targets, run investigations, and export JSON reports. Listings, mutations, and reports are scoped to both the server's workstation account and the operator identity. The HTTP routes are available only in the existing development workstation mode. Production still only exposes probes and the signed WHITE HACKER integration.

## Checks and authorization

- **Domain:** Enter an email address to inspect its domain. The check covers exact-domain MX, SPF and DMARC records and up to five specified DKIM selectors. It does not check mailbox existence, try SMTP, evaluate SPF includes or redirects, discover parent DMARC policies, or verify signatures on messages. A Null MX explicitly advertises no mail service.
- **Breach intelligence:** Set `FX1_EMAIL_OSINT_HIBP_KEY` on the server with a subscription that supports HIBP's breached-account range endpoint. The admin must confirm permission on each run. If an account is bound to the workstation, existing HEART account ownership must also match. Only a six-character SHA-1 prefix goes to HIBP. Matching is done on the server, and reports retain breach names only. [Have I Been Pwned](https://haveibeenpwned.com/API/v3#BreachesForHashRange) has coverage and plan limits.
- **Public profile:** Enter a known GitHub handle. An existing profile without a matching public email has low confidence; a matching, self-reported public email has medium confidence. Email addresses are never sent to GitHub, and EmailOSINT does not enumerate usernames or test account recovery.
- **Headers:** Paste the headers of a message you own or have permission to analyze. The same owner control as for breaches applies. Only relay candidates and unverified authentication verdicts survive parsing. Do not infer a private device IP, verify identity, or treat an Authentication-Results header as trusted without an independent trust boundary.
- **IP reputation:** Set `FX1_EMAIL_OSINT_ABUSEIPDB_KEY` on the server. Enter a public IPv4 or IPv6 address explicitly. The provider receives only that IP and the analysis window. Header candidates do not trigger provider calls.
- **Pwned Passwords:** The browser hashes the input after submission and compares it with the padded range response. Neither plaintext nor the complete hash leaves the browser. The server stores no prefix, suffix, or result. Web Crypto requires a secure browser context such as the loopback workstation.

## Storage and operation

EmailOSINT uses a private SQLite database, `emailosint.sqlite`, under the existing `FX1_DATA_DIR` (default `.fx1-data`). It runs with the existing single process lock. Back up the file under the same controls as the workstation state, with the application stopped or with a consistent SQLite backup. No Neon migration is required. Deleting a target removes its investigation history from the active database; previously downloaded reports and backups must be managed separately.

The workstation permits up to 100 targets per operator and 100 investigations per target. Targets can be relabelled or deleted. Reports mark DNS and provider findings as observations and retain caveats. Sensitive operations and exports are audited without provider keys, headers, input passwords or their hashes. No investigation records are sent to generative providers or enrolled in MIND learning. Existing air-gap settings block network checks; authorized header analysis remains available locally.

For live checks, configure only approved service keys. Provider requests go to fixed HTTPS hosts, reject redirects and time out; a provider outage is shown as unavailable while other evidence remains usable. Do not use live personal data to test the integrations.
