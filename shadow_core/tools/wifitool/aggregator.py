from .platform_guard import get_wifi_capabilities
from .scanner import scan_wifi


def run_wifi_action(action, **kwargs):
    if not kwargs and action == "scan":
        return scan_wifi()
    if not kwargs and action == "info":
        return {**get_wifi_capabilities(), "error": None}
    return {**get_wifi_capabilities(), "error": "Unsupported Wi-Fi action."}
