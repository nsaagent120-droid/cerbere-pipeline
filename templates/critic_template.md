# Critique — Objections structurées

Chaque objection du **Critic** suit ce format :

- `ID` : `OBJ-XXX`
- `Catégorie` : `proof | scope | security | design`
- `Criticité` : `blocking | info`
- `Hypothèse attaquée` : affirmation ou choix remis en cause
- `Critère de résolution vérifiable` : preuve attendue pour lever l'objection

Résolution (traceable) :
```bash
python -m cerbere objection <run_id> --resolve OBJ-XXX --note "Preuve / lien commit ou test"
```
