#!/usr/bin/env bash
# Démo live de bout en bout sur le projet pilote CERBÈRE (dans un dossier temporaire isolé).
# N'altère jamais le dépôt principal.
# Usage : ./scripts/run_pilot_demo.sh [chemin-cible-optionnel]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORKDIR="${1:-$(mktemp -d -t cerbere-pilot-XXXXXX)}"
KEEP_WORKDIR="${1:+1}"

echo "=== CERBÈRE — Démo pilote de bout en bout ==="
echo "Workspace isolé : $WORKDIR"

mkdir -p "$WORKDIR/config"
cp -r "$REPO_ROOT/examples/pilot_api/." "$WORKDIR/"
cp "$REPO_ROOT/config/agents.yaml" "$WORKDIR/config/agents.yaml"

# Config autonome offline-safe (désactive scanners externes lents pour une démo rapide)
python3 - "$REPO_ROOT/config/cerbere.yaml" "$WORKDIR/config/cerbere.yaml" <<'PY'
import sys, yaml
from pathlib import Path
cfg = yaml.safe_load(Path(sys.argv[1]).read_text(encoding="utf-8"))
cfg.setdefault("security", {})["use_external_scanners"] = False
Path(sys.argv[2]).write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
PY

# Initialise un vrai dépôt Git isolé
git -C "$WORKDIR" init -b main >/dev/null
git -C "$WORKDIR" config user.name "CERBERE Demo"
git -C "$WORKDIR" config user.email "demo@localhost"
git -C "$WORKDIR" add .
git -C "$WORKDIR" commit -m "init: pilot api propre" >/dev/null

cerbere_cmd() {
  PYTHONPATH="$REPO_ROOT" python3 -m cerbere --root "$WORKDIR" "$@"
}

echo
echo "[1/9] Initialisation, création du run et branche agent/"
cerbere_cmd init
cerbere_cmd new-run "Durcir /calc et vérifier l'absence de secrets"
RUN_ID="$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); from pathlib import Path; from cerbere.state import Run; print(Run.latest(Path(sys.argv[2])).run_id)' "$REPO_ROOT" "$WORKDIR")"
cerbere_cmd branch "$RUN_ID"

echo
echo "[2/9] Injection contrôlée d'une vulnérabilité (eval) et d'un secret factice"
python3 - "$WORKDIR/app.py" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
fake_key = "sk-" + "x" * 24  # généré à l'exécution : jamais committé dans le dépôt
p.write_text(
    p.read_text(encoding="utf-8")
    + f'\nAPI_KEY_DEMO = "{fake_key}"\n\ndef unsafe_eval_demo(expr: str):\n    return eval(expr)\n',
    encoding="utf-8",
)
PY
git -C "$WORKDIR" add app.py
git -C "$WORKDIR" commit -m "chore: inject demo vuln & fake secret" >/dev/null

echo
echo "[3/9] Boucle complète jusqu'au gate (attendu : NO-GO)"
set +e
cerbere_cmd run "$RUN_ID" --until-gate
RC=$?
set -e
if [[ "$RC" -ne 2 ]]; then
  echo "ÉCHEC : le gate aurait dû retourner NO-GO (exit 2), obtenu $RC" >&2
  exit 1
fi

echo
echo "[4/9] Patch sans correction réelle -> toujours NO-GO"
set +e
cerbere_cmd patch "$RUN_ID"
RC=$?
set -e
if [[ "$RC" -ne 2 ]]; then
  echo "ÉCHEC : un patch non vérifié ne doit jamais ouvrir le gate (obtenu $RC)" >&2
  exit 1
fi

echo
echo "[5/9] Verify avant correction réelle -> findings réouverts, toujours NO-GO"
set +e
cerbere_cmd verify "$RUN_ID"
RC=$?
set -e
if [[ "$RC" -ne 2 ]]; then
  echo "ÉCHEC : verify aurait dû réouvrir les findings encore présents (obtenu $RC)" >&2
  exit 1
fi

echo
echo "[6/9] Remédiation contrôlée via patch-llm (dry-run puis --apply + pytest auto)"
python3 - "$WORKDIR/app.py" "$REPO_ROOT/examples/pilot_api/app.py" "$WORKDIR/fix.diff" <<'PY'
import difflib, sys
from pathlib import Path
old = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines(keepends=True)
new = Path(sys.argv[2]).read_text(encoding="utf-8").splitlines(keepends=True)
diff = "".join(difflib.unified_diff(old, new, fromfile="a/app.py", tofile="b/app.py"))
Path(sys.argv[3]).write_text(diff, encoding="utf-8")
PY
cerbere_cmd patch-llm "$RUN_ID" --diff-file "$WORKDIR/fix.diff"
cerbere_cmd patch-llm "$RUN_ID" --diff-file "$WORKDIR/fix.diff" --apply
rm -f "$WORKDIR/fix.diff"
git -C "$WORKDIR" add app.py
git -C "$WORKDIR" commit -m "fix: remove hardcoded secret and unsafe eval via patch-llm" >/dev/null

echo
echo "[7/9] Vérification réelle post-patch (verify -> GO)"
cerbere_cmd verify "$RUN_ID"

echo
echo "[8/9] Brouillon de PR, intégrité SHA-256 et release v0.2.0 --tag"
cerbere_cmd pr-draft "$RUN_ID"
cerbere_cmd verify-evidence "$RUN_ID"
cerbere_cmd release "$RUN_ID" --version 0.2.0 --tag

echo
echo "[9/9] Aperçu de l'exécution isolée en sandbox (critic : ro, net=none)"
cerbere_cmd sandbox plan critic -- status

echo
echo "=== DÉMO RÉUSSIE : cycle NO-GO -> reopen -> fix -> GO -> manifest -> release v0.2.0 ==="
if [[ -z "$KEEP_WORKDIR" ]]; then
  echo "Artefacts conservés dans : $WORKDIR/runs/$RUN_ID"
  echo "Changelog                : $WORKDIR/CHANGELOG.md"
fi
