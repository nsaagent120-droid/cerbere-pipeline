#!/usr/bin/env bash
# Lance un agent ou une commande CERBÈRE dans un conteneur durci non-privilégié.
# Exemples :
#   ./scripts/run_sandbox.sh build
#   ./scripts/run_sandbox.sh status
#   ./scripts/run_sandbox.sh critic status
#   ./scripts/run_sandbox.sh dev run --until-gate
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ $# -eq 0 ]]; then
  echo "Usage: $0 {status|build|<agent> [args...]}" >&2
  exit 1
fi

case "$1" in
  status)
    shift
    exec python3 -m cerbere sandbox status "$@"
    ;;
  build)
    shift
    exec python3 -m cerbere sandbox build "$@"
    ;;
  *)
    AGENT="$1"
    shift
    exec python3 -m cerbere sandbox exec "$AGENT" -- "$@"
    ;;
esac
