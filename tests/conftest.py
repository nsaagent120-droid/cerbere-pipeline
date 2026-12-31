"""Isolation des tests vis-à-vis de l'environnement CERBÈRE de l'hôte."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_cerbere_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Les tests ne doivent pas hériter d'un profil ou d'un token exportés."""
    for var in ("CERBERE_CONFIG", "CERBERE_LLM_TOKEN", "CERBERE_ROOT"):
        monkeypatch.delenv(var, raising=False)
