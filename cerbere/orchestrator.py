"""Orchestrateur de la boucle CERBÈRE : délégation, preuves, gates, remédiation et vérification."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import audit, git_ops, llm, scanners
from .config import load_agents, load_config
from .gates import evaluate
from .state import Run, now

PIPELINE = [
    "spec_planner",
    "dev",
    "test",
    "critic",
    "review",
    "sast_secrets",
    "sca_sbom",
    "triage",
]

SENSITIVE_KEYWORDS = {
    "auth": "auth/",
    "authentification": "auth/",
    "login": "auth/",
    "crypto": "crypto/",
    "chiffrement": "crypto/",
    "paiement": "payment/",
    "payment": "payment/",
    "infra": "infra/",
    "workflow": ".github/workflows/",
    "ci/cd": ".github/workflows/",
}

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_SCORE = {"critical": 9.0, "high": 7.5, "medium": 5.0, "low": 2.5}


def _sensitive_paths_for_run(run: Run, config: dict[str, Any]) -> list[str]:
    low = run.data["task"].lower()
    from_keywords = {path for kw, path in SENSITIVE_KEYWORDS.items() if kw in low}
    base_branch = config.get("git", {}).get("base_branch", "main")
    changed = git_ops.changed_files(run.root, base_branch=base_branch)
    run.data["changed_files"] = changed
    patterns = config.get("gates", {}).get("sensitive_paths", list(SENSITIVE_KEYWORDS.values()))
    from_files = set(git_ops.match_sensitive_paths(changed, patterns))
    return sorted(from_keywords | from_files)


def _prompt_for(role: str, run: Run) -> str:
    task = run.data["task"]
    prior = ", ".join(run.data.get("agents", {})) or "aucun"
    return (
        f"Tâche : {task}\n"
        f"Run : {run.run_id}\n"
        f"Branche Git : {run.data.get('git_branch') or 'non définie'}\n"
        f"Agents déjà passés : {prior}\n"
        f"Objections ouvertes : {sum(1 for o in run.data['objections'] if not o['resolved'])}\n"
        f"Findings ouverts : {sum(1 for f in run.data['findings'] if f['status'] == 'open')}\n"
        "Produis uniquement l'artefact attendu pour ton rôle, sans inventer de preuve d'exécution."
    )


def _sla_for(severity: str, config: dict[str, Any]) -> str:
    defaults = {"critical": "24–72 h", "high": "1 semaine", "medium": "1 mois", "low": "au fil"}
    sla_cfg = config.get("sla", {})
    return str(sla_cfg.get(severity.lower(), defaults.get(severity.lower(), "à définir")))


def _plan(run: Run, llm_text: str | None) -> str:
    cfg = load_config(run.root)
    task = run.data["task"]
    sensitive = _sensitive_paths_for_run(run, cfg)
    run.data["sensitive_paths"] = sensitive
    run.data["git_branch"] = git_ops.current_branch(run.root)
    run.data["git_commit"] = git_ops.head_commit(run.root)
    run.data["llm_meta"] = llm.provider_info(cfg)
    run.save()

    return llm_text or "\n".join(
        [
            f"# Plan — {task}",
            "",
            f"- Run : `{run.run_id}`",
            f"- Date : {now()}",
            f"- Branche Git : `{run.data.get('git_branch') or 'aucune'}`",
            f"- Commit de base : `{run.data.get('git_commit') or 'aucun'}`",
            f"- Fichiers modifiés détectés : {len(run.data.get('changed_files', []))}",
            "",
            "## Critères d'acceptation",
            "- [ ] Comportement attendu décrit et vérifiable",
            "- [ ] Tests unitaires / d'intégration ajoutés et exécutés",
            "- [ ] Aucun secret ni motif dangereux dans le diff",
            "- [ ] Revue qualité et objections du Critic traitées",
            "- [ ] Scans SAST (SARIF 2.1.0) / SCA (CycloneDX 1.5) exécutés",
            "",
            "## Découpage en tranches",
            "1. Spécifier les entrées/sorties et les cas limites",
            "2. Implémenter la plus petite tranche utile sur `agent/<run_id>`",
            "3. Ajouter les tests de non-régression",
            "4. Passer le Critic, la revue qualité et les gates sécurité",
            "",
            f"## Zones sensibles détectées : {', '.join(sensitive) if sensitive else 'aucune'}",
            "## Mode LLM : " + ("modèle" if llm_text else "offline (gabarit déterministe)"),
        ]
    )


def _dev(run: Run, llm_text: str | None) -> str:
    files = run.data.get("changed_files", [])
    file_lines = [f"  - `{f}`" for f in files[:25]] or ["  - (aucun fichier suivi modifié)"]
    return llm_text or "\n".join(
        [
            "# Journal Dev",
            "",
            f"- Tâche : {run.data['task']}",
            f"- Branche : `{run.data.get('git_branch') or 'non définie'}`",
            "- Stratégie : tranche minimale, changements traçables en PR",
            "- Fichiers détectés :",
            *file_lines,
            "- Vérification : exécuter les tests réels avant de déclarer la tranche terminée",
            "- Mode LLM : " + ("modèle" if llm_text else "offline (aucune génération de code fabriquée)"),
        ]
    )


def _run_tests(root: Path, timeout: int = 300) -> tuple[bool | None, str, str]:
    try:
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
        output = (proc.stdout + proc.stderr).strip().splitlines()
        summary = "\n".join(output[-12:]) if output else "(aucune sortie)"
        if proc.returncode == 5:
            return None, summary, "pytest : aucun test collecté"
        passed = proc.returncode == 0
        return passed, summary, f"pytest {'PASS' if passed else 'FAIL'}"
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"Exécution indisponible : {exc}", "pytest indisponible"


def _test(run: Run, llm_text: str | None) -> str:
    cfg = load_config(run.root)
    timeout = int(cfg.get("tests_timeout", 300))
    passed, summary, note = _run_tests(run.root, timeout=timeout)
    run.data["tests_passed"] = passed
    run.save()
    lines = [
        "# Résultats des tests",
        "",
        f"- Statut : `{run.data['tests_passed']}`",
        f"- Commande : `python -m pytest -q` ({note})",
        "",
        "```",
        summary,
        "```",
        "",
        "> En CI, les résultats réels font foi ; ce document est une preuve d'exécution horodatée.",
    ]
    if llm_text:
        # Le texte LLM ne remplace jamais la preuve d'exécution réelle.
        lines.extend(["", "## Propositions de tests (LLM — non exécutées)", "", llm_text])
    return "\n".join(lines)


def _critic(run: Run, llm_text: str | None) -> str:
    if llm_text:
        blocking = False
        for line in llm_text.splitlines():
            if "[BLOCKING]" in line.upper():
                run.add_objection(
                    line.strip(),
                    source="critic",
                    blocking=True,
                    category="review",
                    criteria="Répondre avec preuve vérifiable (test, diff ou référence) avant résolution.",
                )
                blocking = True
        if not blocking:
            run.add_objection(
                "Vérifier les preuves d'exécution avant merge",
                source="critic",
                blocking=False,
                category="proof",
                criteria="Tests verts et artefacts présents.",
            )
        return llm_text

    if run.data.get("tests_passed") is None:
        run.add_objection(
            "Aucun test automatisé n'a été collecté pour vérifier la tranche",
            source="critic",
            blocking=False,
            category="proof",
            criteria="Ajouter au moins un test unitaire ou d'intégration exécutable par pytest.",
        )
    else:
        run.add_objection(
            "Confirmer que chaque critère d'acceptation est couvert par un test réel (pas une affirmation)",
            source="critic",
            blocking=False,
            category="proof",
            criteria="Associer chaque critère du plan à un test exécuté.",
        )

    return "\n".join(
        [
            "# Critic — remise en question",
            "",
            "Questions posées avant merge :",
            "1. Les critères d'acceptation sont-ils tous vérifiés par une exécution réelle ?",
            "2. Le périmètre du changement est-il minimal et réversible ?",
            "3. Des données sensibles ou secrets apparaissent-ils dans le diff ou les artefacts ?",
            "4. Les zones sensibles (auth/crypto/paiement/infra) ont-elles une revue humaine ?",
            "",
            "Ajouter une objection bloquante :",
            "`python -m cerbere objection <run> '<texte>' --blocking --category security`",
            "",
            "Résoudre une objection avec preuve :",
            "`python -m cerbere objection <run> --resolve OBJ-001 --note '<preuve>'`",
        ]
    )


def _review(run: Run, llm_text: str | None) -> str:
    return llm_text or "\n".join(
        [
            "# Revue qualité",
            "",
            "- [ ] Conventions du dépôt respectées",
            "- [ ] Contrats d'interface stables et documentés",
            "- [ ] Pas de code mort ni de complexité inutile",
            "- [ ] Artefacts de preuve présents : " + ", ".join(run.data.get("evidence", [])),
        ]
    )


def _execute_sast(run: Run, cfg: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    sec_cfg = cfg.get("security", {})
    excludes = sec_cfg.get("exclude_paths", [])
    timeout = int(sec_cfg.get("scanner_timeout", 30))

    hits, secret_patterns = scanners.scan_workspace_local(run.root, excludes)
    run.data.setdefault("scanners", {})["cerbere.local_sast"] = {
        "status": "ok",
        "hits": len(hits),
        "ts": now(),
    }

    if sec_cfg.get("use_external_scanners", True):
        gl = scanners.run_gitleaks(run.root, timeout=timeout)
        run.data["scanners"]["gitleaks"] = {k: v for k, v in gl.items() if k != "findings"}
        if gl.get("status") == "ok":
            existing_fp = {h.get("fingerprint") for h in hits}
            for item in gl.get("findings", []):
                if item.get("fingerprint") not in existing_fp:
                    hits.append(item)
                    secret_patterns = sorted(set(secret_patterns) | {"gitleaks"})

        sg = scanners.run_semgrep_offline(run.root, exclude_paths=excludes, timeout=timeout)
        run.data["scanners"]["semgrep"] = {k: v for k, v in sg.items() if k != "findings"}
        if sg.get("status") == "ok":
            existing_fp = {h.get("fingerprint") for h in hits}
            for item in sg.get("findings", []):
                if item.get("fingerprint") not in existing_fp:
                    hits.append(item)

    return hits, secret_patterns


def _sast(run: Run, llm_text: str | None) -> str:
    cfg = load_config(run.root)
    hits, secret_patterns = _execute_sast(run, cfg)

    for h in hits:
        sev = h.get("severity", "high")
        run.add_finding(
            sev,
            h["message"],
            source="sast_secrets",
            rule_id=h.get("rule_id", ""),
            file=h.get("file", ""),
            line=h.get("line"),
            fingerprint=h.get("fingerprint", ""),
            cvss=SEVERITY_SCORE.get(sev),
            sla=_sla_for(sev, cfg),
        )

    sarif = scanners.build_sarif(hits, tool_name="cerbere.sast_secrets", tool_version=str(cfg.get("version", "1.1")))
    run.data["secrets_detected"] = secret_patterns
    run.save()
    if llm_text:
        run.write_artifact("sast_llm.md", llm_text)
    # sast.sarif.json reste toujours un SARIF 2.1.0 structuré exploitable.
    return json.dumps(sarif, ensure_ascii=False, indent=2)


def _sca(run: Run, llm_text: str | None) -> str:
    cfg = load_config(run.root)
    sec_cfg = cfg.get("security", {})
    timeout = int(sec_cfg.get("scanner_timeout", 30))

    bom: dict[str, Any] | None = None
    if sec_cfg.get("use_external_scanners", True):
        syft_res = scanners.run_syft_sbom(run.root, timeout=timeout)
        run.data.setdefault("scanners", {})["syft"] = {k: v for k, v in syft_res.items() if k != "bom"}
        if syft_res.get("status") == "ok":
            bom = syft_res["bom"]

        trivy_res = scanners.run_trivy_offline(run.root, timeout=timeout)
        run.data["scanners"]["trivy"] = {k: v for k, v in trivy_res.items() if k != "findings"}
        if trivy_res.get("status") == "ok":
            for item in trivy_res.get("findings", []):
                sev = item.get("severity", "medium")
                run.add_finding(
                    sev,
                    item["message"],
                    source="sca_sbom",
                    rule_id=item.get("rule_id", ""),
                    file=item.get("file", ""),
                    fingerprint=item.get("fingerprint", ""),
                    cvss=SEVERITY_SCORE.get(sev),
                    sla=_sla_for(sev, cfg),
                )

        osv_res = scanners.run_osv_offline(run.root, timeout=timeout)
        run.data["scanners"]["osv-scanner"] = {k: v for k, v in osv_res.items() if k != "findings"}
        if osv_res.get("status") == "ok":
            for item in osv_res.get("findings", []):
                sev = item.get("severity", "high")
                run.add_finding(
                    sev,
                    item["message"],
                    source="sca_sbom",
                    rule_id=item.get("rule_id", ""),
                    file=item.get("file", ""),
                    fingerprint=item.get("fingerprint", ""),
                    cvss=SEVERITY_SCORE.get(sev),
                    sla=_sla_for(sev, cfg),
                )

    if bom is None:
        components = scanners.collect_components_local(run.root)
        bom = scanners.build_cyclonedx(components, project_name=run.root.name)
        run.data.setdefault("scanners", {})["cerbere.local_sbom"] = {
            "status": "ok",
            "components": len(components),
            "ts": now(),
        }

    run.save()
    if llm_text:
        run.write_artifact("sca_llm.md", llm_text)
    # sbom.json reste toujours un CycloneDX JSON structuré exploitable.
    return json.dumps(bom, ensure_ascii=False, indent=2)


def _triage(run: Run, llm_text: str | None) -> str:
    cfg = load_config(run.root)
    findings = sorted(
        [f for f in run.data["findings"] if f["status"] in {"open", "patched", "exception"}],
        key=lambda f: (SEVERITY_RANK.get(f.get("severity", "low"), 9), f.get("id", "")),
    )
    rows = [
        "| ID | Sévérité | Score | Statut | Source | Description | SLA cible |",
        "|---|---|---|---|---|---|---|",
    ]
    for f in findings:
        sev = f.get("severity", "low")
        score = f.get("cvss")
        score_str = f"{score:.1f}" if isinstance(score, (int, float)) else "—"
        sla = f.get("sla") or _sla_for(sev, cfg)
        rows.append(
            f"| {f['id']} | {sev} | {score_str} | {f['status']} | {f['source']} | {f['text']} | {sla} |"
        )
    if not findings:
        rows.append("| — | — | — | — | — | Aucun finding actif | — |")

    scanner_lines = [
        f"- `{name}` : **{info.get('status')}**" + (f" ({info['detail']})" if info.get("detail") else "")
        for name, info in sorted(run.data.get("scanners", {}).items())
    ]
    if llm_text:
        run.write_artifact("triage_llm.md", llm_text)
    return "\n".join(
        [
            "# Triage / Risque",
            "",
            *rows,
            "",
            "## État des scanners",
            *(scanner_lines or ["- Aucun scanner enregistré"]),
        ]
    )


HANDLERS = {
    "spec_planner": ("plan.md", _plan),
    "dev": ("dev.md", _dev),
    "test": ("tests.md", _test),
    "critic": ("critic.md", _critic),
    "review": ("review.md", _review),
    "sast_secrets": ("sast.sarif.json", _sast),
    "sca_sbom": ("sbom.json", _sca),
    "triage": ("triage.md", _triage),
}


def step(root: Path, run_id: str) -> dict[str, Any]:
    """Avance la boucle d'une étape. Retourne l'état + la décision de gate si atteinte."""
    config = load_config(root)
    agents = load_agents(root)
    run = Run.load(root, run_id)

    if run.data["status"] == "done":
        gate = evaluate(run, config)
        return {"run": run.data, **gate, "note": "run déjà terminé"}

    cursor = run.data["cursor"]
    if cursor >= len(PIPELINE):
        gate = evaluate(run, config)
        run.data["status"] = "done" if gate["decision"] == "GO" else "blocked"
        run.transition("gate", f"décision {gate['decision']}")
        return {"run": run.data, **gate}

    role = PIPELINE[cursor]
    filename, handler = HANDLERS[role]
    prompt = _prompt_for(role, run)
    routed = llm.route_provider(
        config,
        sensitive=bool(run.data.get("sensitive_paths")),
        has_secrets=bool(run.data.get("secrets_detected")),
    )
    run.data["llm_meta"] = routed
    if routed.get("downgraded"):
        run.log(f"routage LLM : {routed['provider']} ({routed['reason']})", "llm")
    routed_config = {
        **config,
        "llm": {**config.get("llm", {}), "provider": routed["provider"]},
    }
    llm_text = llm.complete(
        agents.get(role, {}).get("system_prompt", ""),
        prompt,
        routed_config,
        allow_external=not routed.get("downgraded", False),
    )
    content = handler(run, llm_text)
    run.write_artifact(filename, content)
    run.set_agent(role, filename, agents.get(role, {}).get("title", role))

    run.data["cursor"] = cursor + 1
    run.data["stage"] = role
    run.save()

    if run.data["cursor"] >= len(PIPELINE):
        gate = evaluate(run, config)
        run.data["status"] = "done" if gate["decision"] == "GO" else "blocked"
        run.transition("gate", f"décision {gate['decision']}")
        audit.write_manifest(run, gate)
        return {"run": run.data, **gate}

    return {"run": run.data, "decision": "PENDING", "blockers": [], "warnings": [], "next": PIPELINE[run.data["cursor"]]}


def run_to_gate(root: Path, run_id: str, max_steps: int = 20) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for _ in range(max_steps):
        result = step(root, run_id)
        if result["decision"] in {"GO", "NO-GO"}:
            break
    return result


def resume(root: Path, run_id: str) -> dict[str, Any]:
    """Réévalue le gate après résolution manuelle ou vérification, puis met à jour le statut."""
    config = load_config(root)
    run = Run.load(root, run_id)
    gate = evaluate(run, config)
    if gate["decision"] == "GO":
        run.data["status"] = "done"
        run.transition("gate", "reprise validée : GO")
        audit.write_manifest(run, gate)
        return {"run": run.data, **gate}
    run.data["status"] = "blocked"
    run.transition("gate", "toujours bloqué")
    audit.write_manifest(run, gate)
    return {"run": run.data, **gate}


def patch(root: Path, run_id: str) -> dict[str, Any]:
    """Agent Patch : documente la remédiation et passe les findings en `patched` (vérification requise)."""
    run = Run.load(root, run_id)
    open_findings = [f for f in run.data["findings"] if f["status"] == "open"]
    lines = ["# Patch / Remediation", "", f"- Run : {run.run_id}", ""]
    if not open_findings:
        lines.append("Aucun finding ouvert à corriger.")
    for f in open_findings:
        lines.append(f"## {f['id']} [{f['severity']}] ({f['source']})")
        lines.append(f"- Problème : {f['text']}")
        lines.append("- Action : supprimer la cause racine, ajouter un test de non-régression, puis lancer `cerbere verify`.")
        lines.append("- Statut : `patched` — **en attente de vérification réelle** (`cerbere verify`).")
        lines.append("")
    filename = "patch.md"
    run.write_artifact(filename, "\n".join(lines))
    for f in open_findings:
        f["status"] = "patched"
        f["patched_at"] = now()
    run.set_agent("patch", filename, "remédiation préparée, vérification requise")
    run.log("patch préparé ; exécuter `verify` pour re-tester et re-scanner", "patch")
    return resume(root, run_id)


def verify(root: Path, run_id: str) -> dict[str, Any]:
    """Vérifie réellement les correctifs : re-exécute les tests et re-scanne SAST/secrets."""
    cfg = load_config(root)
    run = Run.load(root, run_id)

    passed, test_summary, test_note = _run_tests(root, timeout=int(cfg.get("tests_timeout", 300)))
    run.data["tests_passed"] = passed
    run.write_artifact(
        "tests.md",
        "\n".join(
            [
                "# Résultats des tests (vérification)",
                "",
                f"- Statut : `{passed}`",
                f"- Commande : `python -m pytest -q` ({test_note})",
                "",
                "```",
                test_summary,
                "```",
            ]
        ),
    )

    hits, secret_patterns = _execute_sast(run, cfg)
    still_present_fps = {h.get("fingerprint") for h in hits if h.get("fingerprint")}
    run.data["secrets_detected"] = secret_patterns
    sarif = scanners.build_sarif(hits, tool_name="cerbere.sast_secrets", tool_version=str(cfg.get("version", "1.1")))
    run.write_artifact("sast.sarif.json", json.dumps(sarif, ensure_ascii=False, indent=2))

    verified_ids: list[str] = []
    reopened_ids: list[str] = []
    held_ids: list[str] = []

    for f in run.data["findings"]:
        if f.get("status") != "patched":
            continue
        fp = f.get("fingerprint", "")
        if fp and fp in still_present_fps:
            f["status"] = "open"
            reopened_ids.append(f["id"])
        elif passed is False:
            held_ids.append(f["id"])
        else:
            f["status"] = "verified"
            f["verified_at"] = now()
            verified_ids.append(f["id"])

    lines = [
        "# Vérification de remédiation",
        "",
        f"- Date : {now()}",
        f"- Tests : `{passed}` ({test_note})",
        f"- Secrets encore détectés : {', '.join(secret_patterns) if secret_patterns else 'aucun'}",
        f"- Findings vérifiés (résolus) : {', '.join(verified_ids) if verified_ids else 'aucun'}",
        f"- Findings réouverts (toujours présents) : {', '.join(reopened_ids) if reopened_ids else 'aucun'}",
        f"- Findings en attente (tests en échec) : {', '.join(held_ids) if held_ids else 'aucun'}",
    ]
    run.write_artifact("verify.md", "\n".join(lines))
    run.set_agent("verify", "verify.md", "re-test et re-scan exécutés")
    run.save()

    triage_md = _triage(run, None)
    run.write_artifact("triage.md", triage_md)
    run.save()
    return resume(root, run_id)


def generate_pr_draft(root: Path, run_id: str) -> dict[str, Any]:
    """Génère un brouillon de corps de PR traçable avec les preuves du run."""
    cfg = load_config(root)
    run = Run.load(root, run_id)
    run.data["changed_files"] = git_ops.changed_files(root, cfg.get("git", {}).get("base_branch", "main"))
    run.data["git_branch"] = git_ops.current_branch(root)
    run.data["git_commit"] = git_ops.head_commit(root)
    gate = evaluate(run, cfg)
    body = git_ops.render_pr_body(run, gate)
    path = run.write_artifact("pr_body.md", body)
    run.set_agent("pr_draft", "pr_body.md", "brouillon de PR généré")
    return {"path": str(path), "gate": gate}


def check_active_test_scope(run: Run, target: str, config: dict[str, Any]) -> dict[str, Any]:
    """Garde-fou strict pour DAST/Pentest : vérifie autorisation explicite et périmètre."""
    sec = config.get("security", {})
    reasons: list[str] = []
    if not sec.get("allow_active_tests", False):
        reasons.append("security.allow_active_tests est à false dans config/cerbere.yaml")

    scope = [str(s).rstrip("/").lower() for s in sec.get("authorized_scope", [])]
    if not scope:
        reasons.append("security.authorized_scope est vide (aucun périmètre autorisé déclaré)")

    parsed = urlparse(target if "://" in target else f"https://{target}")
    host = (parsed.hostname or target).lower()
    in_scope = any(
        host == s or host.endswith(f".{s}") or target.lower().startswith(s)
        for s in scope
    )
    if scope and not in_scope:
        reasons.append(f"cible hors périmètre autorisé : {target}")

    if not run.data.get("human_approved"):
        reasons.append("approbation humaine requise avant tout test actif (`cerbere approve`)")

    return {
        "target": target,
        "authorized": not reasons,
        "reasons": reasons,
    }
