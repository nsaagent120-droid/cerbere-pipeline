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


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(root: Path | None = None) -> dict[str, Any]:
    base = root or root_dir()
    config = load_yaml(base / "config" / "cerbere.yaml")
    # Profil explicite fusionné par-dessus la config de base
    # (ex: CERBERE_CONFIG=config/cerbere.nvidia.yaml)
    override = os.environ.get("CERBERE_CONFIG")
    if override:
        path = Path(override)
        if not path.is_absolute():
            path = base / path
        config = _deep_merge(config, load_yaml(path))
    return config


def load_agents(root: Path | None = None) -> dict[str, dict[str, Any]]:
    base = root or root_dir()
    return load_yaml(base / "config" / "agents.yaml").get("agents", {})
