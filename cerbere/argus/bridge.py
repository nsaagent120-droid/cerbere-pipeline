"""Pont ARGUS -> CERBÈRE : transforme une synthèse en run de pipeline
(ouverte sur le dossier de la mission), en réutilisant l'orchestrateur existant."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..config import root_dir
from ..state import Run
from .store import ArgusStore


def bridge_mission(store: ArgusStore, mission_id: str) -> dict[str, Any]:
    mission = store.load_mission(mission_id)
    synth_path = store.mission_dir(mission_id) / "synthesis.md"
    if not synth_path.exists():
        raise FileNotFoundError(f"Aucune synthèse pour {mission_id} (run le moteur d'abord).")
    root = store.root  # même racine que la store (intégration directe au projet CERBÈRE)
    run = Run.create(root, f"Analyse R&D ARGUS: {mission['question']}")
    # On copie la synthèse comme artefact du run
    run.write_artifact("argus_synthesis.md", synth_path.read_text(encoding="utf-8"))
    return {"run": run, "mission": mission}
