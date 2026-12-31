"""Boucle Dev/Patch LLM avec écriture de diff contrôlée, tests auto et rollback."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import git_ops, llm
from .config import load_agents, load_config
from .state import Run, now

DIFF_BLOCK_RE = re.compile(r"```(?:diff|patch)\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
HEADER_RE = re.compile(r"^(?:---|\+\+\+)\s+(.+)$")
DIFF_GIT_RE = re.compile(r"^diff --git\s+a/(.+?)\s+b/(.+?)$")
RENAME_COPY_RE = re.compile(r"^(?:rename|copy) (?:from|to)\s+(.+)$")
HUNK_RE = re.compile(r"^@@\s+-\d+(?:,(\d+))?\s+\+\d+(?:,(\d+))?\s+@@")
SECRET_SUFFIXES = (".secret", ".pem", ".key", ".p12", ".pfx")


def _guard_cfg(config: dict[str, Any]) -> dict[str, Any]:
    return config.get("patch_guard") or {}


def extract_unified_diff(text: str) -> str:
    """Extrait un diff unifié depuis une réponse LLM (bloc ```diff ou brut)."""
    if not text:
        return ""
    m = DIFF_BLOCK_RE.search(text)
    if m:
        candidate = m.group(1).strip()
        if candidate:
            return candidate + "\n"

    lines = text.splitlines()
    start = None
    for idx, line in enumerate(lines):
        if line.startswith("diff --git ") or line.startswith("--- "):
            start = idx
            break
    if start is None:
        return ""
    return "\n".join(lines[start:]).strip() + "\n"


def _normalize_diff_path(raw: str) -> str:
    clean = raw.strip().split("\t", 1)[0].strip('"')
    if clean == "/dev/null":
        return clean
    if clean.startswith(("a/", "b/")):
        clean = clean[2:]
    return clean.replace("\\", "/")


def parse_diff_stats(diff_text: str) -> dict[str, Any]:
    """Analyse les fichiers touchés, lignes modifiées et marqueurs dangereux d'un diff."""
    files: list[str] = []
    seen: set[str] = set()
    added_lines: list[str] = []
    removed_lines = 0
    has_binary = False
    has_mode_or_symlink = False

    def _add_file(path: str) -> None:
        if path and path != "/dev/null" and path not in seen:
            seen.add(path)
            files.append(path)

    hunk_old = 0
    hunk_new = 0

    for line in diff_text.splitlines():
        if hunk_old > 0 or hunk_new > 0:
            if line.startswith("\\ No newline at end of file"):
                continue
            if line.startswith("+"):
                added_lines.append(line[1:])
                hunk_new = max(0, hunk_new - 1)
                continue
            if line.startswith("-"):
                removed_lines += 1
                hunk_old = max(0, hunk_old - 1)
                continue
            if line.startswith(" "):
                hunk_old = max(0, hunk_old - 1)
                hunk_new = max(0, hunk_new - 1)
                continue
            hunk_old = 0
            hunk_new = 0

        m_hunk = HUNK_RE.match(line)
        if m_hunk:
            hunk_old = 1 if m_hunk.group(1) is None else int(m_hunk.group(1))
            hunk_new = 1 if m_hunk.group(2) is None else int(m_hunk.group(2))
            continue
        if line.startswith("GIT binary patch") or line.startswith("Binary files "):
            has_binary = True
            continue
        if line.startswith(("old mode ", "new mode ", "deleted file mode ", "new file mode 120000", "index ")):
            if "120000" in line or line.startswith(("old mode ", "new mode ")):
                has_mode_or_symlink = True
            continue
        m_rc = RENAME_COPY_RE.match(line)
        if m_rc:
            _add_file(_normalize_diff_path(m_rc.group(1)))
            continue
        m_git = DIFF_GIT_RE.match(line)
        if m_git:
            _add_file(_normalize_diff_path(m_git.group(1)))
            _add_file(_normalize_diff_path(m_git.group(2)))
            continue
        m_hdr = HEADER_RE.match(line)
        if m_hdr:
            _add_file(_normalize_diff_path(m_hdr.group(1)))
            continue
        if line.startswith("+") and not line.startswith("+++"):
            added_lines.append(line[1:])
        elif line.startswith("-") and not line.startswith("---"):
            removed_lines += 1

    return {
        "files": files,
        "added_lines": added_lines,
        "added_count": len(added_lines),
        "removed_count": removed_lines,
        "changed_lines": len(added_lines) + removed_lines,
        "has_binary": has_binary,
        "has_mode_or_symlink": has_mode_or_symlink,
    }


def validate_diff(
    diff_text: str,
    config: dict[str, Any],
    *,
    run: Run | None = None,
) -> dict[str, Any]:
    """Valide qu'un diff respecte toutes les barrières de sécurité avant application."""
    errors: list[str] = []
    if not diff_text.strip():
        return {"ok": False, "errors": ["Diff unifié vide."], "stats": {}}

    stats = parse_diff_stats(diff_text)
    if not stats["files"]:
        errors.append("Aucun fichier valide détecté dans le diff (format unifié attendu).")
    if stats["has_binary"]:
        errors.append("Patch binaire refusé par la politique patch_guard.")
    if stats["has_mode_or_symlink"]:
        errors.append("Changement de mode fichier ou lien symbolique refusé par la politique patch_guard.")

    guard = _guard_cfg(config)
    max_files = int(guard.get("max_files", 5))
    max_lines = int(guard.get("max_changed_lines", 200))
    forbidden_prefixes = [str(p).replace("\\", "/") for p in guard.get("forbidden_paths", [".git/", "runs/", ".env"])]
    sensitive_patterns = list(config.get("gates", {}).get("sensitive_paths", []))

    if len(stats["files"]) > max_files:
        errors.append(f"Trop de fichiers modifiés ({len(stats['files'])} > max {max_files}).")
    if stats["changed_lines"] > max_lines:
        errors.append(f"Diff trop volumineux ({stats['changed_lines']} lignes > max {max_lines}).")

    for path in stats["files"]:
        if path.startswith("/") or re.match(r"^[A-Za-z]:", path):
            errors.append(f"Chemin absolu refusé : {path}")
            continue
        parts = Path(path).parts
        if ".." in parts:
            errors.append(f"Path traversal refusé : {path}")
            continue
        for prefix in forbidden_prefixes:
            clean = prefix.removeprefix("./")
            if (clean.endswith("/") and (path.startswith(clean) or f"/{clean}" in f"/{path}")) or (
                not clean.endswith("/") and (path == clean or path.endswith(f"/{clean}"))
            ):
                errors.append(f"Chemin interdit modifié : {path}")
        if path.lower().endswith(SECRET_SUFFIXES):
            errors.append(f"Fichier sensible/secret refusé : {path}")

    # Zones sensibles (auth/, crypto/, etc.) : approbation humaine requise
    touched_sensitive = git_ops.match_sensitive_paths(stats["files"], sensitive_patterns)
    if touched_sensitive and not (run and run.data.get("human_approved")):
        errors.append(
            f"Zone sensible touchée sans approbation humaine : {', '.join(touched_sensitive)} (exécuter `cerbere approve`)"
        )

    # Détection de secrets dans les lignes ajoutées
    added_blob = "\n".join(stats["added_lines"])
    secret_hits = llm.detect_secrets(added_blob) if added_blob else []
    if secret_hits:
        errors.append(f"Secret potentiel introduit dans le diff : {', '.join(secret_hits)}")

    return {"ok": not errors, "errors": errors, "stats": {k: v for k, v in stats.items() if k != "added_lines"}}


def _run_pytest(root: Path, timeout: int = 300) -> tuple[bool | None, str]:
    try:
        # -B / PYTHONDONTWRITEBYTECODE : évite les .pyc périmés quand un patch
        # réécrit un fichier dans la même seconde avec la même taille.
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "pytest", "-q"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
        )
        lines = (proc.stdout + proc.stderr).strip().splitlines()
        summary = "\n".join(lines[-15:]) if lines else "(aucune sortie)"
        if proc.returncode == 5:
            return None, summary
        return proc.returncode == 0, summary
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"Exécution indisponible : {exc}"


def _build_llm_patch_prompt(root: Path, run: Run, target_files: list[str] | None = None) -> str:
    open_findings = [f for f in run.data.get("findings", []) if f.get("status") == "open"]
    lines = [
        f"Tâche : {run.data['task']}",
        f"Run : {run.run_id}",
        "Contraintes :",
        "- Produis UNIQUEMENT un diff unifié valide (`diff --git a/... b/...` / `--- a/...` / `+++ b/...`) dans un bloc ```diff.",
        "- Modification minimale, aucun secret codé en dur, aucun `eval()`/`exec()`/`shell=True`.",
        "",
        "Findings ouverts :",
    ]
    if open_findings:
        for f in open_findings:
            loc = f"{f.get('file')}:{f.get('line')}" if f.get("file") else "n/a"
            lines.append(f"- {f['id']} [{f['severity']}] ({loc}) : {llm.redact(f['text'])}")
    else:
        lines.append("- (aucun finding ouvert)")

    chosen = list(target_files or [])
    if not chosen:
        chosen = sorted({f["file"] for f in open_findings if f.get("file")})
    if not chosen:
        chosen = list(run.data.get("changed_files", []))[:5]

    for rel in chosen[:5]:
        p = (root / rel).resolve()
        try:
            p.relative_to(root.resolve())
        except ValueError:
            continue
        if p.is_file() and p.stat().st_size <= 32768:
            content = llm.redact(p.read_text(encoding="utf-8", errors="replace"))
            lines.extend(["", f"### Fichier : {rel}", "```python", content, "```"])

    return "\n".join(lines)


def propose_diff_from_llm(
    root: Path,
    run: Run,
    config: dict[str, Any],
    *,
    target_files: list[str] | None = None,
) -> dict[str, Any]:
    """Interroge le LLM routé (respectant le blocage API sur zones sensibles) pour obtenir un diff."""
    sensitive = bool(run.data.get("sensitive_paths"))
    has_secrets = bool(run.data.get("secrets_detected"))
    routed = llm.route_provider(config, sensitive=sensitive, has_secrets=has_secrets)
    run.data["llm_meta"] = routed
    run.save()

    if routed["provider"] == "offline":
        return {
            "ok": False,
            "error": "Backend LLM en mode offline (configurez `local` Ollama ou `api` + token pour générer un diff).",
            "llm_meta": routed,
        }

    agents = load_agents(root)
    sys_prompt = agents.get("patch", {}).get(
        "system_prompt",
        "Tu es l'agent Patch. Retourne uniquement un diff unifié minimal et sécurisé.",
    )
    user_prompt = _build_llm_patch_prompt(root, run, target_files=target_files)
    routed_config = {
        **config,
        "llm": {**config.get("llm", {}), "provider": routed["provider"]},
    }
    raw = llm.complete(
        sys_prompt,
        user_prompt,
        routed_config,
        allow_external=not routed.get("downgraded", False),
    )
    if not raw:
        return {
            "ok": False,
            "error": f"LLM indisponible ou réponse vide ({routed['provider']} / {routed['model']}).",
            "llm_meta": routed,
        }

    diff_text = extract_unified_diff(raw)
    if not diff_text:
        return {
            "ok": False,
            "error": "La réponse LLM ne contient pas de diff unifié exploitable.",
            "llm_meta": routed,
        }
    return {"ok": True, "diff": diff_text, "llm_meta": routed}


def apply_controlled_patch(
    root: Path,
    run_id: str,
    *,
    diff_text: str | None = None,
    target_files: list[str] | None = None,
    apply: bool = False,
    allow_protected: bool = False,
    rollback_on_failure: bool | None = None,
    auto_test: bool | None = None,
) -> dict[str, Any]:
    """Valide, teste l'applicabilité et (si --apply) applique un diff avec tests auto + rollback."""
    config = load_config(root)
    run = Run.load(root, run_id)
    guard = _guard_cfg(config)

    eff_auto_test = bool(guard.get("auto_test", True) if auto_test is None else auto_test)
    eff_rollback = bool(guard.get("rollback_on_failure", True) if rollback_on_failure is None else rollback_on_failure)
    block_protected = bool(guard.get("block_protected_branches", True))

    if diff_text is None:
        proposal = propose_diff_from_llm(root, run, config, target_files=target_files)
        if not proposal["ok"]:
            run.log(f"patch-llm interrompu : {proposal['error']}", "patch")
            return {"ok": False, "stage": "propose", "error": proposal["error"], "llm_meta": proposal.get("llm_meta")}
        diff_text = proposal["diff"]
        llm_meta = proposal.get("llm_meta")
    else:
        llm_meta = {"provider": "diff-input", "model": "manual"}

    validation = validate_diff(diff_text, config, run=run)
    # Archive la proposition (redactée si un secret avait été détecté)
    stored_diff = diff_text if validation["ok"] else llm.redact(diff_text)
    diff_path = run.write_artifact("proposed_patch.diff", stored_diff)

    if not validation["ok"]:
        run.log(f"patch-llm rejeté : {'; '.join(validation['errors'])}", "patch")
        run.write_artifact(
            "patch_llm.md",
            "\n".join(
                [
                    "# Patch LLM — REJETÉ",
                    "",
                    f"- Date : {now()}",
                    f"- Diff : `{diff_path.name}`",
                    "- Erreurs de validation :",
                    *[f"  - {e}" for e in validation["errors"]],
                ]
            ),
        )
        run.set_agent("patch_llm", "patch_llm.md", "diff rejeté par patch_guard")
        return {
            "ok": False,
            "stage": "validate",
            "errors": validation["errors"],
            "stats": validation["stats"],
            "diff_path": str(diff_path),
            "llm_meta": llm_meta,
        }

    if not git_ops.is_git_repo(root):
        return {
            "ok": False,
            "stage": "git",
            "error": "Un dépôt Git est requis pour vérifier/appliquer un diff contrôlé.",
            "diff_path": str(diff_path),
        }

    branch = git_ops.current_branch(root) or ""
    protected = set(config.get("git", {}).get("protected_branches", ["main", "master"]))
    if apply and block_protected and not allow_protected and branch in protected:
        msg = f"Application directe refusée sur la branche protégée '{branch}' (utilisez `cerbere branch`)."
        run.log(f"patch-llm bloqué : {msg}", "patch")
        return {
            "ok": False,
            "stage": "branch",
            "error": msg,
            "diff_path": str(diff_path),
            "stats": validation["stats"],
        }

    # Vérification non destructive d'applicabilité
    check = subprocess.run(
        ["git", "apply", "--check", "--whitespace=nowarn", str(diff_path)],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if check.returncode != 0:
        err = (check.stderr or check.stdout or "git apply --check a échoué").strip()
        run.log(f"patch-llm inapplicable : {err}", "patch")
        return {
            "ok": False,
            "stage": "check",
            "error": err,
            "diff_path": str(diff_path),
            "stats": validation["stats"],
        }

    if not apply:
        run.write_artifact(
            "patch_llm.md",
            "\n".join(
                [
                    "# Patch LLM — DRY-RUN VALIDÉ",
                    "",
                    f"- Date : {now()}",
                    f"- Source : `{llm_meta.get('provider')}` / `{llm_meta.get('model')}`",
                    f"- Branche : `{branch}`",
                    f"- Fichiers : {', '.join(validation['stats']['files'])}",
                    f"- Lignes modifiées : {validation['stats']['changed_lines']}",
                    f"- Diff : `{diff_path.name}`",
                    "- Statut : validé et applicable (`git apply --check` OK). Relancer avec `--apply` pour appliquer.",
                ]
            ),
        )
        run.set_agent("patch_llm", "patch_llm.md", "diff validé en dry-run")
        return {
            "ok": True,
            "applied": False,
            "dry_run": True,
            "diff_path": str(diff_path),
            "stats": validation["stats"],
            "llm_meta": llm_meta,
        }

    # Application réelle
    app = subprocess.run(
        ["git", "apply", "--whitespace=nowarn", str(diff_path)],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if app.returncode != 0:
        err = (app.stderr or app.stdout or "git apply a échoué").strip()
        return {"ok": False, "stage": "apply", "error": err, "diff_path": str(diff_path)}

    tests_passed: bool | None = None
    test_summary = "(auto_test désactivé)"
    rolled_back = False

    if eff_auto_test:
        tests_passed, test_summary = _run_pytest(root)
        run.data["tests_passed"] = tests_passed
        if tests_passed is False and eff_rollback:
            rev = subprocess.run(
                ["git", "apply", "-R", "--whitespace=nowarn", str(diff_path)],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            rolled_back = rev.returncode == 0
            run.log(f"patch-llm tests FAIL -> rollback={'OK' if rolled_back else 'ÉCHEC'}", "patch")

    ok = tests_passed is not False
    status_label = "APPLIQUÉ" if ok else ("ROLLBACK EFFECTUÉ (tests FAIL)" if rolled_back else "APPLIQUÉ (tests FAIL)")
    run.write_artifact(
        "patch_llm.md",
        "\n".join(
            [
                f"# Patch LLM — {status_label}",
                "",
                f"- Date : {now()}",
                f"- Source : `{llm_meta.get('provider')}` / `{llm_meta.get('model')}`",
                f"- Branche : `{branch}`",
                f"- Fichiers : {', '.join(validation['stats']['files'])}",
                f"- Lignes modifiées : {validation['stats']['changed_lines']}",
                f"- Tests auto : `{tests_passed}`",
                f"- Rollback : `{rolled_back}`",
                f"- Diff : `{diff_path.name}`",
                "",
                "```",
                test_summary,
                "```",
            ]
        ),
    )
    run.set_agent("patch_llm", "patch_llm.md", status_label)
    if ok:
        for f in run.data.get("findings", []):
            if f.get("status") == "open":
                f["status"] = "patched"
                f["patched_at"] = now()
        run.log("patch-llm appliqué avec succès ; exécuter `cerbere verify` pour re-scanner et ouvrir le gate", "patch")
        run.save()

    return {
        "ok": ok,
        "applied": not rolled_back,
        "rolled_back": rolled_back,
        "tests_passed": tests_passed,
        "test_summary": test_summary,
        "diff_path": str(diff_path),
        "stats": validation["stats"],
        "llm_meta": llm_meta,
    }
