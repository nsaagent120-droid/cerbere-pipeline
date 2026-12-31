# Exploitation de CERBÈRE

## 1. Initialisation
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cerbere init
cerbere scanners
```

## 2. Lancer une boucle
```bash
cerbere new-run "Ajouter un endpoint /health"
cerbere branch
cerbere run --until-gate
cerbere status
cerbere gate
cerbere pr-draft
cerbere verify-evidence
cerbere release --version 1.2.0 --tag
./scripts/tmux_session.sh
```
Chaque étape écrit un artefact traçable dans `runs/<id>/` (avec sauvegarde atomique de `state.json` et journal horodaté `events.log`).

## 3. Critic, findings, exceptions et remédiation vérifiée
```bash
cerbere objection <run> "Le contrat d'API n'est pas spécifié" --blocking --category design
cerbere objection <run> --resolve OBJ-001 --note "Contrat OpenAPI ajouté dans docs/"

cerbere finding <run> high "CORS permissif sur /api"
cerbere patch <run>        # passe en `patched` (toujours NO-GO tant que non vérifié)
cerbere verify <run>       # re-exécute pytest + SAST/secrets -> `verified` ou réouverture

# Exception de risque datée (uniquement avec justification + expiration future)
cerbere exception <run> VULN-001 --reason "Mesure compensatoire WAF" --until 2027-01-31

# Zones sensibles (auth/, crypto/, payment/, infra/, .github/workflows/)
cerbere approve <run>
```

## 4. Garde-fou des tests actifs (DAST / Pentest)
- Les rôles `dast` et `pentest` exigent `human_approval: true` et un document RoE signé (`templates/roe_template.md`).
- Vérifier avant toute action manuelle :
```bash
cerbere scope-check <run> https://staging.example.invalid
```

## 5. Tableau de bord web (lecture seule)
```bash
cerbere dashboard --host 127.0.0.1 --port 8787
```
Endpoints JSON lecture seule : `/api/runs`, `/api/runs/<id>`. Aucune action critique n'est exposée depuis l'interface web.

## 6. Basculer le LLM
- `offline` : aucun appel réseau, gabarits déterministes (défaut).
- `local` : Ollama (`config/cerbere.yaml` → `local_url`, `local_model`).
- `api` : endpoint OpenAI-compatible, token dans `CERBERE_LLM_TOKEN`.
`cerbere llm` vérifie la disponibilité. En cas d'indisponibilité, l'orchestrateur retombe automatiquement sur les gabarits offline.

## 7. Intégration GitHub
1. Activer la protection de branche sur `main` : PR obligatoire, check requis (`build-test-scan`), `CODEOWNERS` requis sur les zones sensibles.
2. Chaque agent travaille sur `agent/<run_id>` et ouvre une PR à partir de `runs/<id>/pr_body.md`.
3. Les rapports `semgrep.sarif` sont publiés en Security tab et `sbom.json` / `runs/` sont archivés en artefacts CI.

## 8. Sandbox conteneurisé (`podman` / `docker`)
Chaque agent peut être exécuté dans un conteneur non-privilégié durci (`Containerfile`, UID/GID `10001`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--network=none`, limites CPU/RAM/PIDs, variables secrètes filtrées) :
```bash
cerbere sandbox status
cerbere sandbox build
cerbere sandbox plan critic -- status        # workspace monté en :ro, egress coupé
cerbere sandbox exec dev -- run --until-gate # workspace monté en :rw (--userns=keep-id sur podman rootless)
./scripts/run_sandbox.sh critic status
```
- Les agents `workspace:ro` (`critic`, `reviewer`, `sast_secrets`, `sca_sbom`, `triage`) sont **toujours** montés en lecture seule (élévation `ro -> rw` refusée).
- Les agents à approbation humaine (`dast`, `pentest`) sont refusés tant que `security.allow_active_tests`, `security.authorized_scope` et `cerbere approve <run>` ne sont pas tous réunis.
- Les variables sensibles (`TOKEN`, `SECRET`, `PASSWORD`, `KEY`, `AWS_*`, `GITHUB_*`, `SSH_*`, etc.) ne sont jamais transmises au conteneur.

## 9. Projet pilote & démo complète de bout en bout
`examples/pilot_api/` fournit une mini API HTTP Python (`/health`, `/calc`). Pour rejouer tout le cycle (`init → branch → run NO-GO → patch → verify reopen → fix réel → patch → verify GO → pr-draft → verify-evidence → release v0.2.0 --tag → sandbox plan`) dans un dépôt Git temporaire isolé :
```bash
./scripts/run_pilot_demo.sh
```

## 10. Boucle Dev/Patch LLM contrôlée (`patch-llm`)
```bash
# Dry-run depuis un diff proposé par le LLM (ollama ou API OpenAI-compatible)
cerbere patch-llm <run> --files app.py

# Ou depuis un fichier diff unifié existant
cerbere patch-llm <run> --diff-file fix.diff

# Application réelle sur branche agent/<run_id> avec pytest auto + rollback si échec
cerbere patch-llm <run> --diff-file fix.diff --apply
cerbere verify <run>    # re-scan SAST/secrets requis pour ouvrir le gate
```
Garde-fous actifs (`patch_guard` dans `config/cerbere.yaml`) : blocage du path traversal, des fichiers interdits (`.git/`, `runs/`, `.env`, `*.key`, `*.pem`), des patches binaires/symlinks, des secrets ajoutés, des zones sensibles sans `cerbere approve`, des diffs trop volumineux (`max_files: 5`, `max_changed_lines: 200`) et de l’application directe sur `main`/`master`.

## 6. Test live avec l'API NVIDIA (optionnel)

Une clé NVIDIA NIM (format `nvapi-...`) peut être utilisée via l'endpoint OpenAI-compatible.

```bash
export CERBERE_LLM_TOKEN="$(cat /chemin/vers/ta_cle.txt)"
cp config/cerbere.nvidia.yaml config/cerbere.yaml
python -m cerbere llm
python -m cerbere new-run "Ma tâche"
python -m cerbere run --until-gate
# remettre offline après le test :
git -C . checkout -- config/cerbere.yaml
```

Démo automatisée (ne modifie pas `config/cerbere.yaml`) :
```bash
./scripts/run_nvidia_live_demo.sh /chemin/vers/ta_cle.txt
```

Notes :
- Le secret n'est jamais écrit dans le repo (utiliser une variable d'env ou un fichier hors repo).
- Le provider `api` est automatiquement rétrogradé vers `local`/`offline` si la tâche est sensible ou si un secret est détecté (routage hybride).
- Pour les modèles reasoning Nemotron, le profil NVIDIA désactive `enable_thinking` afin d'obtenir une réponse directe.

## 7. MCP servers (outillage agent, optionnel)

Des serveurs MCP de référence peuvent être installés pour des tests d'outillage :
```bash
mkdir -p ~/mcp-servers && cd ~/mcp-servers
npm init -y
npm install --save-dev @modelcontextprotocol/server-filesystem @modelcontextprotocol/server-memory @modelcontextprotocol/server-sequential-thinking
ls node_modules/.bin/mcp-server-*
```

## 8. ARGUS — veille et recherche R&D (onglets)

ARGUS est la couche de veille/recherche intégrée au projet CERBÈRE (même CLI, même config, même bridge vers les runs Cerberre).

```bash
# Lister les onglets (missions)
python -m cerbere argus tabs

# Ouvrir une mission (question + projet ARGUS défini dans config/projects.yaml)
python -m cerbere argus open "Qu'est-ce que le carver pour données perdues?"
python -m cerbere argus open "Comment améliorer un outil SBOM CycloneDX ?" --project sbom
python -m cerbere argus open "veille supply chain SBOM" --project sbom --watch

# Connecteur GitHub : liste les dépôts du compte, importe un dépôt en missions par module
python -m cerbere argus github list
python -m cerbere argus github import nsaagent120-droid/sbom-tool --project sbom

# Exécuter le moteur (planner -> collect -> screener -> analyst -> threat_model -> critic -> synthesizer)
python -m cerbere argus step <mission_id>

# HUD interactif (onglets type "nav", bindings Ctrl+T/Ctrl+W/Ctrl+Tab)
./scripts/argus_tmux.sh

# Bridge : une mission avec synthèse devient un run CERBÈRE
python -m cerbere argus bridge <mission_id>

# Boucle deep ("jusqu'à trouver") sur une mission
python -m cerbere argus deepen <mission_id>

# Veille : tick unique sur toutes les missions watch (ou une seule)
python -m cerbere argus watch
python -m cerbere argus watch --mission <mission_id>
```

Composants (dossier `cerbere/argus/`) :
- `store.py` : persistance des missions (onglets), index SQLite FTS5 ; déduplication par mission `(mission_id, source)` (une même source peut nourrir plusieurs onglets).
- `collectors.py` : adaptateurs (fixture, arxiv, osv) ; nettoyage des questions en mots-clés avant requête API ; config `collectors:` dans `config/argus.yaml`.
- `agents.py` : planner, screener, analyst, threat_model, critic, synthesizer (LLM réel si dispo, gabarits offline sinon) ; les requêtes du planner sont orientées par les tags du projet ARGUS.
- `engine.py` : boucles `research` (bornée), `deep` et `watch` (tick).
- `github_connect.py` : connecteur GitHub (`gh`) — `list`, `import <owner/repo> --project <id>` (missions par module, contexte projet).
- `bridge.py` : transforme une synthèse en run CERBÈRE.
- **Auto-bridge** : quand `execute_mission` termine une mission avec synthèse, le run CERBÈRE est créé automatiquement et l'id est stocké dans la mission (`cerbere_run_id`).
- Veille : `./scripts/argus_watch.sh` (tick unique pour les missions `watch`).
- `tui.py` : HUD Textual (onglets missions).

Légende des findings/items : `kind` = source|paper|advisory|vuln.
