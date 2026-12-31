"""Évaluation des gates de la boucle CERBÈRE."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

from .llm import detect_secrets
from .state import Run


def _is_exception_valid(finding: dict[str, Any]) -> tuple[bool, str]:
    exc = finding.get("exception") or {}
    expires = exc.get("expires_at")
    if not expires:
        return False, "date d'expiration manquante"
    try:
        exp_date = date.fromisoformat(expires)
    except ValueError:
        return False, f"date d'expiration invalide ({expires})"
    if exp_date < date.today():
        return False, f"expirée depuis le {expires}"
    return True, f"valide jusqu'au {expires}"


def evaluate(run: Run, config: dict[str, Any]) -> dict[str, Any]:
    """Retourne la décision GO / NO-GO, les bloquants et les avertissements."""
    policy = config.get("gates", {})
    blockers: list[str] = []
    warnings: list[str] = []

    secrets = set(run.data.get("secrets_detected", []))
    for name in run.data.get("evidence", []):
        path: Path = run.directory / name
        if path.is_file() and path.suffix in {".md", ".json", ".txt", ".yaml"}:
            try:
                secrets.update(detect_secrets(path.read_text(encoding="utf-8")))
            except OSError:
                continue
    if policy.get("block_on_secrets", True) and secrets:
        blockers.append(f"Secret détecté : {', '.join(sorted(secrets))}")

    blocking_open = 0
    if policy.get("block_on_blocking_objection", True):
        for obj in run.data.get("objections", []):
            if obj.get("blocking") and not obj.get("resolved"):
                blocking_open += 1
                blockers.append(f"Objection bloquante non résolue : {obj['id']} ({obj['text']})")

    severity_cfg = {
        "critical": policy.get("block_on_critical_finding", True),
        "high": policy.get("block_on_high_finding", True),
        "medium": policy.get("block_on_medium_finding", False),
    }
    block_unverified = policy.get("block_on_unverified_patch", True)

    open_findings = 0
    patched_unverified = 0
    for finding in run.data.get("findings", []):
        sev = finding.get("severity", "low")
        status = finding.get("status", "open")
        must_block_sev = severity_cfg.get(sev, False)

        if status == "open":
            open_findings += 1
            if must_block_sev:
                blockers.append(f"Finding {sev} ouvert : {finding['id']} ({finding['text']})")
        elif status == "patched":
            patched_unverified += 1
            if block_unverified and must_block_sev:
                blockers.append(
                    f"Patch non vérifié sur {finding['id']} [{sev}] : exécuter `cerbere verify {run.run_id}`"
                )
        elif status == "exception":
            valid, detail = _is_exception_valid(finding)
            if not valid and must_block_sev:
                blockers.append(f"Exception invalide sur {finding['id']} [{sev}] : {detail}")
            elif valid:
                warnings.append(f"Exception active sur {finding['id']} [{sev}] ({detail})")

    tests_passed = run.data.get("tests_passed")
    if policy.get("block_on_test_failure", True) and tests_passed is False:
        blockers.append("Échec des tests : corriger avant merge")
    elif tests_passed is None:
        warnings.append("Aucun test exécuté automatiquement (tests_passed=None)")

    sensitive = set(run.data.get("sensitive_paths", []))
    if policy.get("block_on_sensitive_without_approval", True) and sensitive and not run.data.get("human_approved"):
        blockers.append(
            f"Zone sensible touchée sans approbation humaine : {', '.join(sorted(sensitive))}"
        )

    return {
        "decision": "NO-GO" if blockers else "GO",
        "blockers": blockers,
        "warnings": warnings,
        "summary": {
            "secrets": len(secrets),
            "blocking_objections_open": blocking_open,
            "findings_open": open_findings,
            "findings_patched_unverified": patched_unverified,
            "tests_passed": tests_passed,
            "sensitive_paths": len(sensitive),
            "human_approved": bool(run.data.get("human_approved")),
        },
        "checked_at": run.data.get("updated_at"),
    }
