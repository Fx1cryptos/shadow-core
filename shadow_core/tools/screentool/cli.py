import argparse
import json
from pathlib import Path
import os
import sys

from .aggregator import run_screen_action
from .file_server import serve
from .ocr import MAX_BYTES, extract_bytes, failure


def main():
    parser = argparse.ArgumentParser(description="Read user-provided images with numeric data redacted.")
    subs = parser.add_subparsers(dest="action", required=True)
    image = subs.add_parser("image")
    image.add_argument("path")
    folder = subs.add_parser("directory")
    folder.add_argument("dir_path", nargs="?", default=os.getenv("SHADOWCORE_SCREEN_DROPS_DIR") or "screen_drops")
    for sub in (image, folder):
        sub.add_argument("--json", action="store_true", help="Output is always JSON.")
    subs.add_parser("stdin", help=argparse.SUPPRESS)
    subs.add_parser("serve").add_argument("--port", type=int, default=8089)
    args = parser.parse_args()
    try:
        if args.action == "serve":
            if not 1 <= args.port <= 65535:
                report = failure("Choose a valid TCP port.")
            else:
                serve(args.port)
                return 0
        elif args.action == "stdin":
            report = extract_bytes(sys.stdin.buffer.read(MAX_BYTES + 1))
        elif args.action == "image":
            report = run_screen_action("image", path=Path(args.path))
        else:
            report = run_screen_action("directory", dir_path=Path(args.dir_path))
    except KeyboardInterrupt:
        return 130
    except OSError:
        report = failure("Local screen operation failed.")
    print(json.dumps(report))
    return int(bool(report["error"]))
