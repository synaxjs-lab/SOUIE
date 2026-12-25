#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
if [ -x .venv/bin/python ]; then
  exec .venv/bin/python -B desktop_launcher.py --auto
fi
exec python3 -B desktop_launcher.py --auto
