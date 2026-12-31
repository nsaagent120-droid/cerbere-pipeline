"""Configuration d'ARGUS (projet registry + budgets + adapters actifs)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def root_dir() -> Path:
    from ..config import root_dir as _root

    return _root()


def load_argus_config(root: Path | None = None) -> dict[str, Any]:
    base = root or root_dir()
    return yaml.safe_load((base / "config" / "argus.yaml").read_text(encoding="utf-8"))


def load_project_registry(root: Path | None = None) -> dict[str, dict[str, Any]]:
    base = root or root_dir()
    path = base / "config" / "projects.yaml"
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    # Le fichier a une racine `projects:` ; on retourne le mapping id -> projet.
    return data.get("projects", data) if isinstance(data, dict) else {}
