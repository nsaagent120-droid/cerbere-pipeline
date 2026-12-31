"""Connecteur GitHub pour ARGUS : liste les repos du compte et découpe un repo
en modules (top-level dirs avec manifest connexe ou fichiers clés).

Utilise la CLI `gh` (authentifiée) — aucune API key à gérer.
"""

from __future__ import annotations

import json
import subprocess
from typing import Any

from .store import ArgusStore


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def list_repos(limit: int = 50) -> list[str]:
    """Retourne la liste des repos du compte (format owner/repo)."""
    proc = _run(["gh", "repo", "list", "--limit", str(limit), "--json", "nameWithOwner"])
    if not proc or proc.returncode != 0:
        return []
    try:
        data = json.loads(proc.stdout)
        return [d["nameWithOwner"] for d in data]
    except Exception:
        return []


def repo_files(slug: str) -> list[str]:
    """Liste les paths du dépôt (recursive)."""
    proc = _run(["gh", "api", f"repos/{slug}/git/trees/HEAD?recursive=1", "--jq", ".tree[].path"])
    if not proc or proc.returncode != 0:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


MANIFEST_NAMES = {
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "package.json",
    "go.mod",
    "Cargo.toml",
    "requirements.txt",
    "pom.xml",
    "build.gradle",
    "Gemfile",
}


def extract_modules(paths: list[str]) -> list[dict[str, Any]]:
    """Découpe les paths en modules : top-level dirs (hors racine).

    Un module est retourné si son dossier contient au moins un fichier
    ou un manifest (pyproject, setup.py, package.json, go.mod, etc.).
    """
    root_files = set()
    dirs: dict[str, set[str]] = {}
    for p in paths:
        p = p.strip()
        if not p or p.startswith("."):
            continue
        if "/" not in p:
            root_files.add(p)
            continue
        top = p.split("/")[0]
        if top in (".git", "node_modules", "target", ".venv", "__pycache__"):
            continue
        dirs.setdefault(top, set()).add(p)

    modules: list[dict[str, Any]] = []
    for top, files in sorted(dirs.items()):
        has_manifest = any(f.split("/")[-1] in MANIFEST_NAMES for f in files)
        if has_manifest or len(files) >= 1:
            modules.append(
                {
                    "path": top,
                    "files": sorted(files),
                    "has_manifest": has_manifest,
                    "description": f"Dossier {top} ({len(files)} fichiers)",
                }
            )
    return modules


def import_repo(store: ArgusStore, slug: str, project_id: str = "default") -> dict[str, Any]:
    """Crée des missions (une par module) pour le repo `slug` (owner/repo)."""
    from .config import load_project_registry

    files = repo_files(slug)
    modules = extract_modules(files)
    project = load_project_registry(store.root).get(project_id) or {}
    tags = " ".join(str(t) for t in (project.get("tags") or [])[:4])
    created = []
    for mod in modules:
        question = f"Améliorer le module {mod['path']} du dépôt {slug}"
        if tags:
            question += f" (contexte : {tags})"
        mission = store.create_mission(question, project_id=project_id, kind="research")
        created.append({"module": mod["path"], "mission_id": mission["id"]})
    return {"repo": slug, "modules": modules, "missions": created}
