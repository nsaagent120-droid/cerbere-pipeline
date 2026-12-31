#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if ! tmux has-session -t argus 2>/dev/null; then
  tmux new-session -d -s argus -n "ARGUS // R&D RADAR" \
    ".venv/bin/python -c 'from cerbere.argus.tui import ArgusApp; ArgusApp().run()'"
fi
tmux attach -t argus
