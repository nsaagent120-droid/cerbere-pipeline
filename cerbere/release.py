"""Génération de release sémantique, note de version et mise à jour de CHANGELOG.md."""

from __future__ import annotations

import re
from datetime import date
from typing import Any

from . import audit, git_ops
from .config import load_config
from .gates import evaluate
from .state import Run

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")


def validate_semver(version: str) -> str:
    clean = version.strip().lstrip("v")
    if not SEMVER_RE.match(clean):
        raise ValueError(f"Version sémantique invalide (attendu X.Y.Z) : {version}")
    return clean


def create_release(
    root,
    run_id: str,
    version: str,
    *,
    create_tag: bool = False,
) -> dict[str, Any]:
    """Prépare une release traçable uniquement si le gate CERBÈRE est GO."""
    clean_ver = validate_semver(version)
    cfg = load_config(root)
    run = Run.load(root, run_id)
    gate = evaluate(run, cfg)

    if gate["decision"] != "GO":
        return {
            "ok": False,
            "error": "Release refusée : le gate CERBÈRE est NO-GO.",
            "blockers": gate["blockers"],
        }

    verified = [f for f in run.data.get("findings", []) if f.get("status") == "verified"]
    exceptions = [f for f in run.data.get("findings", []) if f.get("status") == "exception"]
    release_date = date.today().isoformat()

    lines = [
        f"# Release v{clean_ver} ({release_date})",
        "",
        f"- Run CERBÈRE : `{run.run_id}`",
        f"- Tâche : {run.data['task']}",
        f"- Gate : **GO**",
        f"- Branche : `{run.data.get('git_branch') or 'non définie'}`",
        f"- Commit : `{run.data.get('git_commit') or 'aucun'}`",
        f"- SBOM : `runs/{run.run_id}/sbom.json`",
        f"- Rapport SAST : `runs/{run.run_id}/sast.sarif.json`",
        "",
        "## Correctifs vérifiés",
    ]
    if verified:
        for f in verified:
            lines.append(f"- **{f['id']}** [{f['severity']}] : corrigé dans `{clean_ver}` — {f['text']}")
    else:
        lines.append("- Aucun finding sécurité vérifié dans ce cycle.")

    if exceptions:
        lines.extend(["", "## Exceptions actives documentées"])
        for f in exceptions:
            exc = f.get("exception") or {}
            lines.append(
                f"- **{f['id']}** [{f['severity']}] : jusqu'au `{exc.get('expires_at', '?')}` — {exc.get('reason', '')}"
            )

    note_path = run.write_artifact("release_note.md", "\n".join(lines))
    run.set_agent("release", "release_note.md", f"release v{clean_ver} préparée")
    run.data["release_version"] = clean_ver
    run.save()

    changelog_path = root / "CHANGELOG.md"
    entry_lines = [
        f"## [{clean_ver}] - {release_date}",
        f"- {run.data['task']} (run `{run.run_id}`)",
    ]
    for f in verified:
        entry_lines.append(f"- Sécurité : corrigé `{f['id']}` ({f['severity']}) — {f['text']}")
    entry_block = "\n".join(entry_lines) + "\n"

    if changelog_path.is_file():
        existing = changelog_path.read_text(encoding="utf-8")
        if existing.startswith("# Changelog"):
            parts = existing.split("\n", 2)
            header = parts[0] + "\n\n"
            rest = parts[2].lstrip() if len(parts) > 2 else ""
            new_content = header + entry_block + ("\n" + rest if rest else "")
        else:
            new_content = "# Changelog\n\n" + entry_block + "\n" + existing
    else:
        new_content = "# Changelog\n\n" + entry_block
    changelog_path.write_text(new_content.rstrip() + "\n", encoding="utf-8")

    manifest_path = audit.write_manifest(run, gate)
    tag_result = None
    if create_tag:
        if git_ops.is_git_repo(root):
            tag_name = f"v{clean_ver}"
            proc = git_ops._git(root, "tag", "-a", tag_name, "-m", f"CERBÈRE release {tag_name} ({run.run_id})")
            if proc and proc.returncode == 0:
                tag_result = tag_name
                run.log(f"tag Git créé : {tag_name}", "release")
            else:
                err = (proc.stderr if proc else "git indisponible").strip()
                tag_result = f"ERREUR: {err}"
        else:
            tag_result = "ERREUR: pas un dépôt Git"

    return {
        "ok": True,
        "version": clean_ver,
        "release_note": str(note_path),
        "changelog": str(changelog_path),
        "manifest": str(manifest_path),
        "tag": tag_result,
    }
