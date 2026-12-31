# Projet pilote CERBÈRE (`pilot_api`)

Mini API HTTP Python (bibliothèque standard uniquement : `/health`, `/calc`) servant de banc d'essai complet pour exécuter toute la boucle CERBÈRE sans risque sur le dépôt principal.

Lancement de la démo de bout en bout (dans un dossier temporaire isolé avec dépôt Git réel) :

```bash
./scripts/run_pilot_demo.sh
```

La démo rejoue automatiquement :
1. `cerbere init` + `new-run` + `branch` (`agent/<run_id>`)
2. Injection d'un **secret factice** (généré à l'exécution) et d'un appel **`eval()`**
3. `cerbere run --until-gate` → **NO-GO** (SAST + secrets détectés)
4. `cerbere patch` puis `cerbere verify` *avant* correction → findings **réouverts** (preuve anti-rubber-stamping)
5. Remédiation réelle (`safe_calc` via `ast` + lecture via `os.environ.get`) → `patch` → `verify` → **GO**
6. `cerbere pr-draft` + `cerbere verify-evidence` (SHA-256) + `cerbere release --version 0.2.0 --tag`
7. `cerbere sandbox plan critic -- status` (aperçu isolation `:ro, net=none`)
