"""Offline report preparation. Never forward alert contents to the dashboard."""
import argparse
import json
from pathlib import Path
import re
import sys

MAX_BYTES = 1024 * 1024


def summarize(source, data):
    if len(data) > MAX_BYTES:
        raise ValueError
    lines = data.decode("utf-8-sig").splitlines()
    if not 1 <= len(lines) <= 5000:
        raise ValueError
    counts = dict(high=0, medium=0, low=0, info=0)
    for line in lines:
        if len(line) > 16384:
            raise ValueError
        if source == "ossec":
            level = json.loads(line)["rule"]["level"]
            if type(level) is not int or not 0 <= level <= 15:
                raise ValueError
            bucket = "high" if level >= 12 else "medium" if level >= 7 else "low" if level else "info"
        elif source == "snort":
            priorities = re.findall(r"\[Priority: (\d+)\]", line)
            if len(priorities) != 1 or "[**]" not in line:
                raise ValueError
            bucket = {"1": "high", "2": "medium", "3": "low", "4": "info"}[priorities[0]]
        else:
            raise ValueError
        counts[bucket] += 1
    return {"source": source, "counts": counts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["list", "snort", "ossec"])
    parser.add_argument("--json", action="store_true", help="Always emit JSON")
    args = parser.parse_args()
    try:
        if args.action == "list":
            catalog = json.loads(Path(__file__).with_name("catalog.json").read_text("utf8"))
            result = [{"source": key, "name": name, "platform": sys.platform,
                       "alert_parser": key in ("ossec", "snort"), "execution": False}
                      for key, name in catalog.items()]
        else:
            result = summarize(args.action, sys.stdin.buffer.read(MAX_BYTES + 1))
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print(json.dumps({"error": "Invalid or oversized offline alert input."}), file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
