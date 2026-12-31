# CERBÈRE

Pipeline DevSecOps en boucle, piloté par agents IA spécialisés.

> « Trois têtes, une seule porte : construire, remettre en question, sécuriser. »

Cahier des charges : `../cerbere/Cahier_des_Charges_CERBERE.pdf`.

## Démarrage rapide

```bash
cd cerbere-pipeline
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

cerbere init
cerbere new-run "Ajouter un endpoint /health avec test"
cerbere branch                           # crée agent/<run_id>
cerbere run --until-gate                 # plan -> dev -> test -> critic -> review -> sast -> sca -> triage -> gate
cerbere status                           # état courant
cerbere gate                             # GO / NO-GO
cerbere pr-draft                         # génère runs/<id>/pr_body.md
cerbere verify-evidence                  # vérifie l'intégrité SHA-256 (manifest.json)
cerbere patch-llm --diff-file fix.diff   # valide un diff unifié (dry-run; --apply pour appliquer + pytest/rollback)
cerbere release --version 1.2.0          # note de version + CHANGELOG (gate GO requis)
cerbere sandbox status                   # vérifie podman/docker et l'image durcie
cerbere sandbox build                    # construit localhost/cerbere-sandbox:1.1
cerbere sandbox plan critic -- status    # prévisualise la commande isolée (ro, net=none)
cerbere dashboard                        # tableau de bord web lecture seule (127.0.0.1:8787)
./scripts/tmux_session.sh                # salle de contrôle tmux (6 volets)
./scripts/run_sandbox.sh critic status   # exécution d'un agent en conteneur non-privilégié
./scripts/run_pilot_demo.sh              # démo live complète (NO-GO -> reopen -> fix -> GO -> release)
```

Tests : `pytest`

## Boucle de remédiation vérifiée

```
plan -> dev -> test -> critic -> review -> sast(SARIF 2.1.0) / sca(CycloneDX 1.5) -> triage -> gate
                                                                                                 |
                                                      objection / finding / zone sensible -> blocked
                                                                          patch -> verify (re-test + re-scan) -> GO
```

Un finding passé en `patched` reste **bloquant** tant que `cerbere verify` n'a pas réellement re-exécuté les tests et re-scanné le workspace pour confirmer sa disparition.

## Configuration LLM & Sécurité

`config/cerbere.yaml` :
- `provider: offline` (défaut, zéro appel réseau, artefacts déterministes)
- `provider: local` (Ollama sur `http://localhost:11434`)
- `provider: api` (endpoint OpenAI-compatible, token via `CERBERE_LLM_TOKEN`)

Les secrets sont masqués avant tout appel externe et dans les rapports SARIF (`cerbere/llm.py`). Les scanners externes (`gitleaks`, `syft`, `trivy`) sont utilisés en mode offline-safe lorsqu'ils sont installés (`cerbere scanners`).

Les tests actifs (`dast`, `pentest`) ne sont **jamais** exécutés automatiquement : `cerbere scope-check <target>` vérifie `allow_active_tests`, `authorized_scope` et l'approbation humaine.

## ARGUS — veille et recherche R&D (onglets)

Couche de veille/recherche pilotée par agents IA, intégrée au projet CERBÈRE.

```bash
# Lister les onglets (missions)
python -m cerbere argus tabs

# Ouvrir une mission
python -m cerbere argus open "Qu'est-ce que le carver pour données perdues?"

# Exécuter une étape
python -m cerbere argus step <mission_id>

# HUD interactif (Textual, style "nav" à onglets) dans tmux
./scripts/argus_tmux.sh

# Bridge : transforme une mission avec synthèse en run CERBÈRE
python -m cerbere argus bridge <mission_id>

# Loop "jusqu'à trouver" (deep)
python -m cerbere argus deepen <mission_id>

# Mission liée à un projet ARGUS + veille
python -m cerbere argus open "Améliorer le SBOM CycloneDX" --project sbom
python -m cerbere argus open "veille supply chain SBOM" --project sbom --watch
python -m cerbere argus watch                 # tick de toutes les missions watch
python -m cerbere argus watch --mission <id>  # tick d'une seule mission

# Connecteur GitHub : une mission par module d'un dépôt
python -m cerbere argus github list
python -m cerbere argus github import nsaagent120-droid/sbom-tool --project sbom
```

Détails : `docs/OPERATIONS.md` section « ARGUS ».

Note : si une mission a une synthèse, le moteur la transforme automatiquement en run CERBÈRE (auto-bridge).
