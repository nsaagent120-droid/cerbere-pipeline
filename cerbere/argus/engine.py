"""Moteur ARGUS : exécute les missions (research | deep | watch) et met à jour l'état.

Pipeline d'une mission research :
  planner -> collect (search_all sur chaque requête) -> screener -> analyst ->
  threat_model -> critic -> synthesizer -> done

Budget: max_sources (items indexés) et max_iterations (boucles de deep).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from . import agents
from .collectors import search_all as search_all_fn
from .config import load_argus_config
from .store import ArgusStore, now

from .bridge import bridge_mission


def _queries_from_planner(store: ArgusStore, mission: dict[str, Any]) -> list[str]:
    text = agents.run_planner(store, mission)
    queries = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("-")]
    if not queries:
        queries = [mission["question"], mission["question"] + " solutions"]
    return queries


def execute_mission(store: ArgusStore, mission_id: str) -> dict[str, Any]:
    mission = store.load_mission(mission_id)
    if mission["status"] in {"done", "blocked", "paused"}:
        return {"mission": mission, "status": mission["status"], "note": "mission déjà terminale"}
    cfg = load_argus_config(store.root)
    budget = cfg.get("budget", {})
    max_sources = int(budget.get("max_sources", 12))

    # 1. planner
    queries = _queries_from_planner(store, mission)
    mission["last_queries"] = queries
    store.save_mission(mission)
    store.log(mission_id, "planner", f"requêtes générées: {queries}")

    # 2. collect + screener
    seen: set[str] = set()
    count = 0

    for q in queries:
        for item in search_all_fn(q, limit=5, config=cfg):
            if item["url"] in seen:
                continue
            seen.add(item["url"])
            if store.add_item(mission_id, item):
                count += 1
                if count >= max_sources:
                    break
        if count >= max_sources:
            break

    # 3. screener, 4. analyst
    agents.run_screener(store, mission)
    agents.run_analyst(store, mission)

    # 5. threat model
    tm = agents.run_threat_model(store, mission)
    (store.mission_dir(mission_id) / "threat_model.md").write_text(tm, encoding="utf-8")

    # 6. critic
    critic = agents.run_critic(store, mission)

    # 7. synthesizer
    synth = agents.run_synthesizer(store, mission)

    # 8. status final
    mission["status"] = "done"
    mission["iteration"] = 1
    store.save_mission(mission)
    store.log(mission_id, "orchestrateur", f"mission terminée ({count} sources indexées)")

    # Auto-bridge : la synthèse devient un run CERBÈRE (si synthèse générée)
    try:
        result = bridge_mission(store, mission_id)
        mission["cerbere_run_id"] = result["run"].run_id
        store.save_mission(mission)
        store.log(mission_id, "bridge", f"run CERBère créé: {mission['cerbere_run_id']}")
    except FileNotFoundError:
        pass  # pas de synthèse encore (cas critique)

    return {"mission": store.load_mission(mission_id), "status": "done"}


def watch_tick(store: ArgusStore, mission_id: str) -> dict[str, Any]:
    """Ajoute les sources jamais vues pour une mission watch."""
    mission = store.load_mission(mission_id)
    if mission["kind"] != "watch":
        raise ValueError("watch_tick uniquement pour les missions kind=watch")
    before = len(store.items_for(mission_id))
    cfg = load_argus_config(store.root)

    seen: set[str] = set()
    added = 0
    for item in search_all_fn(mission["question"], limit=20, config=cfg):
        if item["url"] in seen:
            continue
        seen.add(item["url"])
        if store.add_item(mission_id, item):
            added += 1
    mission["last_tick"] = now()
    store.save_mission(mission)
    store.log(mission_id, "watchdog", f"tick: {added} nouvelle(s), total={len(store.items_for(mission_id))}")
    return {"added": added, "total": len(store.items_for(mission_id))}


def _refinement_queries(store: ArgusStore, mission: dict[str, Any]) -> list[str]:
    """Requêtes de raffinement dérivées de la synthèse (si présente) ou de la question."""
    synth = ""
    try:
        synth = store.read_synthesis(mission["id"])
    except Exception:
        synth = ""
    base = mission["question"]
    queries = [base + " solutions", base + " meilleures pratiques"]
    if synth and not synth.startswith("_(synthèse non générée)_"):
        terms = re.findall(r"\b([a-z]{4,})\b", synth.lower())
        terms = [t for t in terms if t not in base.lower().split()][:5]
        if terms:
            queries.append(" ".join(terms))
    return queries


def run_deep(store: ArgusStore, mission_id: str, max_refinements: int | None = None) -> dict[str, Any]:
    """Boucle 'jusqu'à trouver' : raffine avec de nouvelles requêtes jusqu'à
    max_refinements itérations ou qu'aucune nouvelle source ne soit trouvée."""
    cfg = load_argus_config(store.root)
    budget = cfg.get("budget", {})
    max_ref = int(budget.get("max_query_refinements", max_refinements or 2))

    mission = store.load_mission(mission_id)
    iterations_done = 0
    while iterations_done < max_ref:
        queries = _refinement_queries(store, mission)
        before = len(store.items_for(mission_id))
        cfg_coll = cfg
        seen: set[str] = set()
        added = 0
        for q in queries:
            for item in search_all_fn(q, limit=5, config=cfg_coll):
                if item["url"] in seen:
                    continue
                seen.add(item["url"])
                if store.add_item(mission_id, item):
                    added += 1
        if added == 0:
            break
        # re-screener/analyst/synthèse
        agents.run_screener(store, mission)
        agents.run_analyst(store, mission)
        agents.run_synthesizer(store, mission)
        mission = store.load_mission(mission_id)
        mission["iteration"] = mission.get("iteration", 0) + 1
        store.save_mission(mission)
        store.log(mission_id, "deep", f"itération {mission['iteration']}: +{added} source(s)")
        iterations_done += 1

    return {"mission": store.load_mission(mission_id), "iterations": iterations_done}
