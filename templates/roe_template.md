# Rules of Engagement (RoE) — Test actif autorisé

> Ce document doit être signé/validé par un humain avant toute exécution `dast` ou `pentest`.

- **Run / Projet :** `<run_id>`
- **Environnement :** staging éphémère / lab isolé (jamais production sans mandat explicite)
- **Périmètre autorisé (URL / hôtes / plages IP) :**
  - `https://staging.example.invalid`
- **Hors périmètre strict :**
  - Production, données clients réelles, infrastructure tierce
- **Actions interdites :**
  - Déni de service, actions destructives, exfiltration de données réelles, élévation hors scope
- **Fenêtre autorisée :** `YYYY-MM-DD HH:MM -> YYYY-MM-DD HH:MM UTC`
- **Contact d'escalade / kill-switch :** `<nom / contact>`
- **Approbation humaine :** `[ ] Approuvé par : <nom> le <date>`
