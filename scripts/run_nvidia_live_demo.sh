#!/usr/bin/env bash
# Démo live CERBÈRE avec l'API NVIDIA (clé lue depuis un fichier local, jamais affichée).
# Usage:
#   ./scripts/run_nvidia_live_demo.sh [/chemin/vers/file2_api.txt]
set -euo pipefail

cd "$(dirname "$0")/.."
KEY_FILE="${1:-/home/pentagone/file2_api.txt}"

if [ ! -f "$KEY_FILE" ]; then
  echo "Fichier de clé introuvable: $KEY_FILE" >&2
  echo "Passe le chemin en argument: ./scripts/run_nvidia_live_demo.sh /chemin/cle.txt" >&2
  exit 1
fi

export CERBERE_LLM_TOKEN="$(tr -d '\r\n' < "$KEY_FILE")"

python3 -u - <<'PY'
import os, pathlib, shutil, yaml, json
from cerbere.config import root_dir, load_config, load_agents
from cerbere.state import Run
from cerbere import orchestrator, llm, gates

root = root_dir()
# Construire une config NVIDIA temporaire (sans toucher config/cerbere.yaml)
cfg = load_config(root)
nv = yaml.safe_load((root / 'config/cerbere.nvidia.yaml').read_text(encoding='utf-8'))
cfg['llm'].update(nv['llm'])

print('== Backend LLM ==')
print(json.dumps(llm.provider_info(cfg), ensure_ascii=False))

# Smoke test completion
pong = llm.complete('Tu es concis.', 'Réponds exactement: CERBERE_NVIDIA_OK', cfg)
print('smoke_test =', repr(pong))

# On exécute la boucle en pilotant l'orchestrateur avec la config NVIDIA.
# Pour ne pas modifier la config globale, on monkeypatch load_config.
import cerbere.config as cfgmod
_orig = cfgmod.load_config
cfgmod.load_config = lambda r=None: cfg
try:
    run = Run.create(root, 'Démo live NVIDIA: ajouter un endpoint /version avec tests')
    result = orchestrator.run_to_gate(root, run.run_id)
finally:
    cfgmod.load_config = _orig

print('\n== Résultat ==')
print('run_id   =', run.run_id)
print('decision =', result['decision'])
print('stage    =', result['run']['stage'])
print('status   =', result['run']['status'])
print('blockers =', result.get('blockers', []))
print('artefacts=', sorted(p.name for p in run.directory.iterdir()))
# Afficher un extrait du plan généré par le LLM
plan = (run.directory / 'plan.md').read_text(encoding='utf-8')
print('\n== Extrait plan.md (généré par le LLM) ==')
print(plan[:1200])
PY
