<!-- coderabbit-ai-generated:v1 -->

# WiFi Tools

Requires Python 3.10 or newer. This reads the operating system's available network inventory without changing interface mode. Only run discovery on networks you are allowed to inspect.

| Platform | Setup and limitations |
| --- | --- |
| Kali / Linux | `sudo apt install python3 network-manager`. Requires a running NetworkManager service and Wi-Fi adapter. Reads cached results using `nmcli`; readings may be stale or empty. |
| Termux | `pkg install python termux-api`. Install the matching Termux:API add-on and grant the applicable Android Wi-Fi/location permissions. Android may restrict or throttle discovery. |
| Windows PowerShell | Use Python 3 and built-in `netsh`. Enable WLAN and grant location access if required. Parsing currently supports English output. |

```sh
python -m shadow_core.tools.wifitool info
python -m shadow_core.tools.wifitool scan --json
```

Use `python3` where `python` is unavailable. A scan returns `platform`, `capabilities`, `networks`, `count` and `error`, with diagnostics on success. Signal uses dBm on Termux and percent on Linux and Windows; these units aren't interchangeable. Duplicate names are possible on normal multi-AP networks. Channel counts describe observations, not interference measurements.

Save JSON from the scan, then import it in **Scanners → WiFi Tools**. The authenticated workstation route `POST /api/shadowtools/wifitool/inventory` validates the report, treats its observations as unverified, and does not start a hardware scan.

Synthetic smoke: `sh scripts/wifitool_smoke.sh` or `.\scripts\wifitool_smoke.ps1` from the repository root.
