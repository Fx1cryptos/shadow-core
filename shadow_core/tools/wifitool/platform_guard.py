"""Report available scan backends without probing hardware."""
import os
import shutil
import sys


def backend():
    if sys.platform == "win32":
        return "windows", "netsh", shutil.which("netsh")
    if sys.platform.startswith("linux"):
        if os.getenv("TERMUX_VERSION"):
            return "termux", "termux-wifi-scaninfo", shutil.which("termux-wifi-scaninfo")
        return "linux", "nmcli", shutil.which("nmcli")
    return sys.platform, None, None


def get_wifi_capabilities():
    platform, utility, executable = backend()
    return {"platform": platform, "capabilities": {
        "scan_only": True, "scan_available": bool(executable), "monitor_mode": False,
        "reason": None if executable else (
            f"{utility} unavailable on this workstation." if utility else "Unsupported platform."
        ),
    }}
