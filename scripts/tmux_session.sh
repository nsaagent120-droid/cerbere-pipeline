#!/usr/bin/env bash
# Salle de contrôle CERBÈRE : 6 volets tmux synchronisés sur un run.
set -euo pipefail

cd "$(dirname "$0")/.."
RUN="${1:-$(python3 -c 'from cerbere.config import root_dir; from cerbere.state import Run; print(Run.latest(root_dir()).run_id)')}"

if [[ ! -f "runs/$RUN/state.json" ]]; then
  echo "Run introuvable : $RUN" >&2
  exit 1
fi

touch "runs/$RUN/events.log"

if ! tmux has-session -t cerbere 2>/dev/null; then
  tmux new-session -d -s cerbere -n "CERBÈRE::$RUN" \
    "while true; do clear; python3 -m cerbere status '$RUN'; echo; python3 -m cerbere gate '$RUN' || true; sleep 3; done"

  tmux split-window -v -t cerbere:0 "tail -n 50 -f 'runs/$RUN/events.log'"
  tmux split-window -h -t cerbere:0.1 "tail -n 50 -f 'runs/$RUN/events.log' | grep --line-buffered -E '\[(dev|test)\]'"
  tmux split-window -h -t cerbere:0.2 "tail -n 50 -f 'runs/$RUN/events.log' | grep --line-buffered -E '\[(critic|review)\]'"
  tmux split-window -v -t cerbere:0.1 "tail -n 50 -f 'runs/$RUN/events.log' | grep --line-buffered -E '\[(sast_secrets|sca_sbom|triage|patch|verify)\]'"
  tmux split-window -v -t cerbere:0.4 "while true; do clear; echo 'Artefacts :'; ls -1 'runs/$RUN' 2>/dev/null; echo; echo 'Gate :'; python3 -m cerbere gate '$RUN' || true; sleep 5; done"
  tmux select-layout -t cerbere:0 tiled
fi

tmux attach -t cerbere
