"""Scellement SHA-256 des preuves (manifest.json) et vérification d'intégrité."""

from __future__ import annotations

import hashlib
import json
import platform
from pathlib import Path
from typing import Any

from .state import Run, now

MANIFEST_FILE = "manifest.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_manifest(run: Run, gate: dict[str, Any]) -> Path:
    """Génère runs/<id>/manifest.json contenant les empreintes SHA-256 et métadonnées du run."""
    artifacts: dict[str, dict[str, Any]] = {}
    for name in sorted(set(run.data.get("evidence", []))):
        if name == MANIFEST_FILE:
            continue
        path = run.directory / name
        if path.is_file():
            artifacts[name] = {
                "sha256": sha256_file(path),
                "size": path.stat().st_size,
            }

    manifest = {
        "schema": "cerbere.manifest.v1",
        "run_id": run.run_id,
        "generated_at": now(),
        "python_version": platform.python_version(),
        "git_branch": run.data.get("git_branch"),
        "git_commit": run.data.get("git_commit"),
        "llm_meta": run.data.get("llm_meta", {}),
        "scanners": run.data.get("scanners", {}),
        "gate_decision": gate.get("decision"),
        "blockers": gate.get("blockers", []),
        "artifacts": artifacts,
    }
    target = run.directory / MANIFEST_FILE
    target.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    run.log(f"manifest d'intégrité généré ({len(artifacts)} artefacts scellés)", "audit")
    return target


def verify_manifest(run: Run) -> dict[str, Any]:
    """Vérifie que les artefacts du run correspondent toujours aux empreintes de manifest.json."""
    target = run.directory / MANIFEST_FILE
    if not target.is_file():
        return {"ok": False, "error": "manifest.json absent", "verified": [], "tampered": [], "missing": []}

    data = json.loads(target.read_text(encoding="utf-8"))
    verified: list[str] = []
    tampered: list[str] = []
    missing: list[str] = []

    for name, info in sorted((data.get("artifacts") or {}).items()):
        path = run.directory / name
        if not path.is_file():
            missing.append(name)
            continue
        actual = sha256_file(path)
        if actual == info.get("sha256"):
            verified.append(name)
        else:
            tampered.append(name)

    ok = not tampered and not missing
    return {
        "ok": ok,
        "generated_at": data.get("generated_at"),
        "gate_decision": data.get("gate_decision"),
        "verified": verified,
        "tampered": tampered,
        "missing": missing,
    }
