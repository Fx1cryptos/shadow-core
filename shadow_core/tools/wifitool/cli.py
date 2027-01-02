import argparse
import json

from .aggregator import run_wifi_action


def main():
    parser = argparse.ArgumentParser(description="Read the OS Wi-Fi inventory.")
    parser.add_argument("action", choices=("info", "scan"))
    parser.add_argument("--json", action="store_true", help="Output is always JSON.")
    args = parser.parse_args()
    report = run_wifi_action(args.action)
    print(json.dumps(report))
    return int(bool(report["error"]))
