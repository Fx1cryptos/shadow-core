"""Inventory only: read OS-provided access-point lists."""
import json
import re
import subprocess

from .platform_guard import backend, get_wifi_capabilities

MAC = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")


def integer(value, lo, hi):
    try:
        number = int(str(value))
        return number if lo <= number <= hi else None
    except (ValueError, TypeError):
        return None


def row(ssid, bssid, channel, encryption, signal, unit):
    if not isinstance(bssid, str) or not MAC.fullmatch(bssid):
        return None
    def clean(value, limit):
        return "".join(c for c in value[:limit] if c.isprintable()) if isinstance(value, str) else ""
    return {"ssid": clean(ssid, 128), "bssid": bssid.upper(),
            "channel": integer(channel, 1, 233), "encryption": clean(encryption, 80) or "Unknown",
            "signal": integer(signal, -127 if unit == "dBm" else 0, 0 if unit == "dBm" else 100),
            "signal_unit": unit}


def frequency_channel(value):
    f = integer(value, 2400, 7115)
    if not f:
        return None
    if f == 2484:
        return 14
    for start, end, base in [(2412, 2472, 2407), (5160, 5885, 5000), (5955, 7115, 5950)]:
        if start <= f <= end and (f-base) % 5 == 0:
            return (f-base)//5
    return 2 if f == 5935 else None


def parse(text, platform):
    if platform == "termux":
        records = json.loads(text)
        if not isinstance(records, list):
            raise ValueError("Expected a scan list")
        return [row(item.get("ssid"), item.get("bssid"), frequency_channel(item.get("frequency_mhz", item.get("frequency"))),
                    item.get("capabilities"), item.get("rssi", item.get("level")), "dBm")
                for item in records if isinstance(item, dict)]
    if platform == "linux":
        result = []
        for line in text.splitlines():
            values = [re.sub(r"\\(.)", r"\1", part)
                      for part in re.findall(r"((?:\\.|[^:\\])*)(?::|$)", line)[:5]]
            if len(values) == 5:
                ssid, bssid, channel, sec, signal = values
                result.append(row(ssid, bssid, channel, "Open" if sec in ("", "--") else sec, signal, "percent"))
        return result
    result = []
    ssid, auth, entry = "", "", None
    for line in text.splitlines():
        if match := re.fullmatch(r"\s*(SSID|BSSID)\s+\d+\s*:\s*(.*)", line, re.I):
            if entry:
                result.append(row(*entry, "percent"))
                entry = None
            if match[1].upper() == "SSID":
                ssid, auth = match[2], ""
            else:
                entry = [ssid, match[2], None, auth, None]
        elif match := re.fullmatch(r"\s*(Authentication|Encryption|Signal|Channel)\s*:\s*(.*)", line, re.I):
            key, value = match[1].lower(), match[2]
            if key == "authentication":
                auth = value
            elif key == "encryption":
                if value.upper() not in ("NONE", "NO ENCRYPTION"):
                    auth = f"{auth} {value}".strip()
            elif entry:
                entry[2 if key == "channel" else 4] = value.rstrip("% ")
    if entry:
        result.append(row(*entry, "percent"))
    return result


def diagnostics(networks):
    ssids, channels = {}, {}
    for n in networks:
        if n["ssid"]:
            ssids.setdefault(n["ssid"], set()).add(n["bssid"])
        if n["channel"] is not None:
            channels.setdefault(n["channel"], set()).add(n["bssid"])
        signal = n["signal"]
        good, fair = (-60, -75) if n["signal_unit"] == "dBm" else (70, 40)
        n["signal_quality"] = ("unknown" if signal is None else "strong" if signal >= good
                               else "fair" if signal >= fair else "weak")
        sec = n["encryption"].upper()
        if re.search(r"(?:^|[^A-Z0-9])(?:WEP(?:40|104)?|TKIP|WPA1?)(?![A-Z0-9])", sec):
            n["security"] = "legacy"
        elif "OWE_TRANSITION" in sec:
            n["security"] = "unknown"
        elif re.search(r"\bOWE\b", sec):
            n["security"] = "encrypted_without_authentication"
        elif sec == "OPEN" or sec in ("[ESS]", "[WPS][ESS]"):
            n["security"] = "open"
        elif "WPA3" in sec or "SAE" in sec:
            n["security"] = "wpa3_advertised"
        elif "WPA2" in sec or "RSN" in sec:
            n["security"] = "wpa2_or_rsn_advertised"
        else:
            n["security"] = "unknown"
    return {"duplicate_ssids": sorted(k for k, v in ssids.items() if len(v) > 1),
            "channel_counts": {k: len(v) for k, v in channels.items()},
            "recommendations": ["Prefer WPA3 or WPA2 with AES; avoid open networks, WEP and TKIP.",
                                "Duplicate names and crowded channels are observations, not attack evidence."]}


def scan_wifi():
    report = {**get_wifi_capabilities(), "networks": [], "count": 0, "error": None}
    platform, _, executable = backend()
    if not executable:
        report["error"] = report["capabilities"]["reason"] or "Scan utility unavailable."
        return report
    args = {"linux": ["-t", "--escape", "yes", "-f", "SSID,BSSID,CHAN,SECURITY,SIGNAL",
                      "device", "wifi", "list", "--rescan", "no"],
            "termux": [], "windows": ["wlan", "show", "networks", "mode=bssid"]}
    try:
        result = subprocess.run([executable, *args[platform]], capture_output=True, text=True,
                                errors="replace", timeout=30, check=False)
        if result.returncode or len(result.stdout) > 500_000:
            report["error"] = "Wi-Fi inventory unavailable. Check adapter, service and OS scan permissions."
            return report
        if platform == "windows" and not re.search(r"^\s*(?:SSID\s+\d+|There are 0 networks)", result.stdout, re.M):
            report["error"] = "Windows WLAN output was unavailable or used an unsupported language."
            return report
        report["networks"] = [n for n in parse(result.stdout, platform) if n][:256]
        report["count"] = len(report["networks"])
        report["diagnostics"] = diagnostics(report["networks"])
    except subprocess.TimeoutExpired:
        report["error"] = "Wi-Fi inventory timed out."
    except (OSError, ValueError, RecursionError):
        report["error"] = "Wi-Fi inventory could not be read."
    return report
