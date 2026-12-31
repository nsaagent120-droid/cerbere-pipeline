#!/usr/bin/env bash
# Tick unique pour les missions watch (à planifier via cron).
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -x .venv/bin/python ]; then
  .venv/bin/python -m cerbere argus watch
else
  python3 -m cerbere argus watch
fi
