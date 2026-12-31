"""Chargement de la configuration et des définitions d'agents."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml


def root_dir() -> Path:
    override = os.environ.get("CERBERE_ROOT")
    return Path(override).resolve() if override else Path(__file__).resolve().parent.parent


def load_yaml(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return data or {}


def load_config(root: Path | None = None) -> dict[str, Any]:
    base = root or root_dir()
    return load_yaml(base / "config" / "cerbere.yaml")


def load_agents(root: Path | None = None) -> dict[str, dict[str, Any]]:
    base = root or root_dir()
    return load_yaml(base / "config" / "agents.yaml").get("agents", {})
