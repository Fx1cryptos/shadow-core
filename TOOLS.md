<!-- coderabbit-ai-generated:v1 -->

# Security Tools Centre

Open **Scanners → Security Tools** on the development workstation. Admins and analysts can review aggregate counts. Nothing launches a scanner, connects to a host or determines whether a product is installed.

## Prepare a summary locally

Use Python 3 from the checkout root. No pip packages are required for report preparation. On Linux (including Kali or a Linux host you administer) and Termux:

```sh
python3 -m shadow_core.tools list
python3 -m shadow_core.tools snort < tests/fixtures/snort.txt
python3 -m shadow_core.tools ossec < tests/fixtures/ossec.txt
```

In Windows PowerShell with Python installed:

```powershell
py -3 -m shadow_core.tools list
Get-Content tests/fixtures/snort.txt | py -3 -m shadow_core.tools snort
Get-Content tests/fixtures/ossec.txt | py -3 -m shadow_core.tools ossec
```

Replace the synthetic fixtures with authorized local exports. Use UTF-8, at most 1 MiB, 5,000 lines and 16,384 characters per line. A malformed line rejects the batch. Counts reflect input rows, not unique incidents.

| Source IDs | Input |
| --- | --- |
| snort | Single-line fast alerts with [**] markers. Priorities 1, 2, 3, 4 map to high, medium, low, info. |
| ossec | Wazuh JSON lines with integer rule.level. Levels 12–15 high, 7–11 medium, 1–6 low, 0 info. |
| tshark, autopsy, nmap, metasploit, burp, openvas, nikto, hashcat, sqlmap, aircrack, john, maltego, set | Manually summarized counts only. |

Paste only a summary into the panel, confirm permission and select **Import summary**. Example:

```json
{"source":"snort","counts":{"high":1,"medium":0,"low":0,"info":0}}
```

## Workstation API

Use the existing operator session. GET /api/shadowtools/security-reports returns the catalog and up to 20 recent reports. POST the JSON above with Content-Type application/json and X-FX1-Report-Consent: yes. Use four nonnegative integer counts totaling 1–1,000,000, no extra fields, at most 1024 bytes. DELETE clears only your history. Exports include additional metadata and are not import files.

Reports are unverified. History is in memory per workstation router, filtered by operator, expires from view after one hour, and is pruned on access. At 256 entries the oldest is evicted. Restart clears history. Audit records use operation names without alert contents. For HTTP 429 wait a minute; limits are shared with other workstation tools. A production route is intentionally unavailable.