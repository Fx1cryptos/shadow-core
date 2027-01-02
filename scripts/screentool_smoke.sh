#!/bin/sh
set -eu
"${SHADOWCORE_PYTHON:-python3}" -m unittest discover -s tests -p 'test_screentool.py' -v
