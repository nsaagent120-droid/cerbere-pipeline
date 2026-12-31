"""Intégration Git traçable pour CERBÈRE (sans force-push ni auto-merge)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from .state import Run


def _git(root: Path, *args: str, timeout: int = 10) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def is_git_repo(root: Path) -> bool:
    proc = _git(root, "rev-parse", "--is-inside-work-tree")
    return bool(proc and proc.returncode == 0 and proc.stdout.strip() == "true")


def current_branch(root: Path) -> str | None:
    proc = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
    if proc and proc.returncode == 0:
        return proc.stdout.strip() or None
    return None


def head_commit(root: Path) -> str | None:
    proc = _git(root, "rev-parse", "--short", "HEAD")
    if proc and proc.returncode == 0:
        return proc.stdout.strip() or None
    return None


def changed_files(root: Path, base_branch: str = "main") -> list[str]:
    """Liste les fichiers modifiés (working tree + diff vs branche de base si dispo)."""
    if not is_git_repo(root):
        return []
    files: set[str] = set()

    status = _git(root, "status", "--porcelain")
    if status and status.returncode == 0:
        for line in status.stdout.splitlines():
            if len(line) >= 4:
                entry = line[3:].strip()
                if " -> " in entry:
                    entry = entry.split(" -> ", 1)[1].strip()
                if entry:
                    files.add(entry.strip('"'))

    branch = current_branch(root)
    if branch and branch != base_branch and head_commit(root):
        diff = _git(root, "diff", "--name-only", f"{base_branch}...HEAD")
        if diff and diff.returncode == 0:
            for line in diff.stdout.splitlines():
                if line.strip():
                    files.add(line.strip())

    return sorted(files)


def match_sensitive_paths(files: list[str], patterns: list[str]) -> list[str]:
    """Retourne les motifs sensibles réellement touchés par la liste de fichiers."""
    matched: set[str] = set()
    for rel in files:
        norm = rel.replace("\\", "/").removeprefix("./")
        for pat in patterns:
            clean = pat.replace("\\", "/").removeprefix("./")
            if clean.endswith("/"):
                if norm.startswith(clean) or f"/{clean}" in f"/{norm}":
                    matched.add(clean)
            elif norm == clean or norm.endswith(f"/{clean}"):
                matched.add(clean)
    return sorted(matched)


def create_agent_branch(root: Path, run_id: str, config: dict[str, Any]) -> dict[str, Any]:
    """Crée et bascule sur une branche dédiée agent/<run_id>."""
    if not is_git_repo(root):
        return {"ok": False, "error": "Le répertoire n'est pas un dépôt Git."}

    prefix = config.get("git", {}).get("branch_prefix", "agent/")
    branch_name = f"{prefix}{run_id}"

    existing = _git(root, "show-ref", "--verify", f"refs/heads/{branch_name}")
    if existing and existing.returncode == 0:
        switch = _git(root, "checkout", branch_name)
        if switch and switch.returncode == 0:
            return {"ok": True, "branch": branch_name, "created": False}
        err = (switch.stderr if switch else "checkout impossible").strip()
        return {"ok": False, "error": err}

    proc = _git(root, "checkout", "-b", branch_name)
    if proc and proc.returncode == 0:
        return {"ok": True, "branch": branch_name, "created": True}
    err = (proc.stderr if proc else "git indisponible").strip()
    return {"ok": False, "error": err}


def render_pr_body(run: Run, gate: dict[str, Any]) -> str:
    """Génère le corps de PR pré-rempli avec preuves et état du gate."""
    d = run.data
    evidence = d.get("evidence", [])
    files = d.get("changed_files", [])
    sensitive = d.get("sensitive_paths", [])
    blockers = gate.get("blockers", [])
    warnings = gate.get("warnings", [])
    open_objs = [o for o in d.get("objections", []) if not o.get("resolved")]
    open_findings = [f for f in d.get("findings", []) if f.get("status") == "open"]

    lines = [
        "## Contexte",
        f"- Run CERBÈRE : `{d['id']}`",
        f"- Tâche : {d['task']}",
        f"- Branche : `{d.get('git_branch') or 'non définie'}`",
        f"- Commit : `{d.get('git_commit') or 'aucun commit'}`",
        "",
        "## Changements",
    ]
    if files:
        lines.extend(f"- `{f}`" for f in files[:40])
    else:
        lines.append("- (aucun fichier suivi détecté via `git status`/`git diff`)")

    lines.extend(
        [
            "",
            "## Preuves d'exécution",
            f"- [{'x' if d.get('tests_passed') is True else ' '}] Tests : `tests_passed={d.get('tests_passed')}` (`runs/{d['id']}/tests.md`)",
            f"- [{'x' if not any(o.get('blocking') for o in open_objs) else ' '}] Objections Critic : {len(open_objs)} ouverte(s) (`runs/{d['id']}/critic.md`)",
            f"- [{'x' if 'sast.sarif.json' in evidence else ' '}] SAST / Secrets : `runs/{d['id']}/sast.sarif.json`",
            f"- [{'x' if 'sbom.json' in evidence else ' '}] SCA / SBOM : `runs/{d['id']}/sbom.json`",
            f"- [{'x' if not open_findings else ' '}] Findings ouverts : {len(open_findings)}",
            "",
            "## Risques et zone sensible",
            f"- [{'x' if not sensitive else ' '}] Aucune zone sensible ({', '.join(sensitive) if sensitive else 'aucune'})",
            f"- [{'x' if (not sensitive or d.get('human_approved')) else ' '}] Approbation humaine : `{bool(d.get('human_approved'))}`",
            "",
            "## Gate CERBÈRE",
            f"- Décision : **{gate['decision']}**",
        ]
    )
    if blockers:
        lines.append("- Bloquants :")
        lines.extend(f"  - {b}" for b in blockers)
    if warnings:
        lines.append("- Avertissements :")
        lines.extend(f"  - {w}" for w in warnings)
    return "\n".join(lines)
