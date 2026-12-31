"""Tests complets de la boucle CERBÈRE (offline, déterministes, sans appel réseau)."""

from __future__ import annotations

import json
import subprocess
from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml

from cerbere import (
    audit,
    cli,
    dashboard,
    gates,
    git_ops,
    llm,
    orchestrator,
    patcher,
    release,
    sandbox,
    scanners,
)
from cerbere.config import load_agents, load_config, root_dir
from cerbere.state import Run


def _write_test_config(root: Path, overrides: dict | None = None) -> None:
    base = root_dir()
    cfg = yaml.safe_load((base / "config" / "cerbere.yaml").read_text(encoding="utf-8"))
    cfg.setdefault("security", {})["use_external_scanners"] = False
    if overrides:
        for k, v in overrides.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
    (root / "config").mkdir(parents=True, exist_ok=True)
    (root / "config" / "cerbere.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    (root / "config" / "agents.yaml").write_bytes((base / "config" / "agents.yaml").read_bytes())


@pytest.fixture()
def env(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    _write_test_config(root)
    (root / "requirements.txt").write_text("PyYAML>=6.0\npytest>=7.0\n", encoding="utf-8")
    (root / "package.json").write_text(
        json.dumps({"dependencies": {"express": "^4.19.0"}}),
        encoding="utf-8",
    )
    return root


def _init_git(root: Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@localhost"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=root, check=True, capture_output=True)


def test_redaction_et_detection_avec_lignes():
    fake_openai = "sk-" + "a" * 24
    fake_gh = "ghp_" + "b" * 24
    fake_nv = "nvapi-" + "c" * 32
    text = f"ok line\ntoken = {fake_openai}\nGH = {fake_gh}\nNV = {fake_nv}\nplaceholder = [REDACTED]\n"
    assert llm.detect_secrets(text)
    detailed = llm.detect_secrets_with_lines(text)
    assert len(detailed) >= 3
    assert {d["line"] for d in detailed} == {2, 3, 4}
    assert {"openai_key", "github_token", "nvidia_api_key"}.issubset({d["pattern"] for d in detailed})
    for d in detailed:
        assert fake_openai not in d["snippet"]
        assert fake_gh not in d["snippet"]
        assert fake_nv not in d["snippet"]
        assert "[REDACTED]" in d["snippet"]


def test_agents_configures():
    agents = load_agents(root_dir())
    assert {"spec_planner", "critic", "sast_secrets", "patch"}.issubset(agents)
    assert agents["pentest"]["human_approval"] is True
    assert agents["dast"]["human_approval"] is True


def test_boucle_complete_go_sarif_cyclonedx_sans_doublons(env: Path):
    created = Run.create(env, "Ajouter un endpoint /health")
    result = orchestrator.run_to_gate(env, created.run_id)
    run = Run.load(env, created.run_id)

    assert result["decision"] == "GO"
    assert run.data["status"] == "done"
    assert (run.directory / "plan.md").is_file()
    assert (run.directory / "critic.md").is_file()

    # Regression check : aucun doublon dans evidence même après ré-exécution d'un agent
    run.set_agent("spec_planner", "plan.md", "re-run")
    assert len(run.data["evidence"]) == len(set(run.data["evidence"]))

    # Format SARIF 2.1.0 valide
    sarif = json.loads((run.directory / "sast.sarif.json").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cerbere.sast_secrets"

    # Format CycloneDX 1.5 valide (Python + Node)
    sbom = json.loads((run.directory / "sbom.json").read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    names = {c["name"] for c in sbom["components"]}
    assert {"PyYAML", "pytest", "express"}.issubset(names)


def test_gate_bloque_patch_non_verifie_puis_verify_debloque(env: Path):
    created = Run.create(env, "Ajouter /health")
    orchestrator.run_to_gate(env, created.run_id)
    run = Run.load(env, created.run_id)

    run.add_objection("hypothèse non vérifiée", blocking=True, category="proof")
    run.add_finding("critical", "injection SQL")
    gate = gates.evaluate(run, load_config(env))
    assert gate["decision"] == "NO-GO"
    assert any("OBJ-" in b for b in gate["blockers"])
    assert any("VULN-" in b for b in gate["blockers"])

    # Patch seul ne doit PAS ouvrir le gate tant que verify n'a pas tourné
    patched_res = orchestrator.patch(env, run.run_id)
    assert patched_res["decision"] == "NO-GO"
    assert any("Patch non vérifié" in b for b in patched_res["blockers"])

    # Résolution de l'objection avec note traçable
    run = Run.load(env, created.run_id)
    blocking = next(o for o in run.data["objections"] if o["blocking"] and not o["resolved"])
    run.resolve_objection(blocking["id"], note="test d'intégration ajouté")
    assert gates.evaluate(run, load_config(env))["decision"] == "NO-GO"  # patch toujours non vérifié

    # verify re-teste et re-scanne -> passe en verified -> GO
    verified_res = orchestrator.verify(env, run.run_id)
    assert verified_res["decision"] == "GO"
    run = Run.load(env, created.run_id)
    assert all(f["status"] == "verified" for f in run.data["findings"])
    assert (run.directory / "verify.md").is_file()


def test_verify_reouvre_finding_si_secret_encore_present(env: Path):
    bad_key = "sk-" + "z" * 24
    secret_file = env / "app.py"
    secret_file.write_text(f'API_KEY = "{bad_key}"\n', encoding="utf-8")

    created = Run.create(env, "Ajouter /health")
    orchestrator.run_to_gate(env, created.run_id)
    orchestrator.patch(env, created.run_id)

    # verify détecte que le secret est TOUJOURS là -> réouvre le finding et reste NO-GO
    res = orchestrator.verify(env, created.run_id)
    assert res["decision"] == "NO-GO"
    run = Run.load(env, created.run_id)
    assert any(f["status"] == "open" for f in run.data["findings"])
    # Vérifie que le secret brut ne fuit pas dans sast.sarif.json
    sarif_raw = (run.directory / "sast.sarif.json").read_text(encoding="utf-8")
    assert bad_key not in sarif_raw

    # Une fois réellement supprimé -> patch -> verify -> GO
    secret_file.write_text('API_KEY = ""\n', encoding="utf-8")
    orchestrator.patch(env, created.run_id)
    res2 = orchestrator.verify(env, created.run_id)
    assert res2["decision"] == "GO"


def test_sast_ast_detecte_motifs_dangereux(env: Path):
    (env / "danger.py").write_text(
        "import pickle, subprocess, yaml\n"
        "def run(x):\n"
        "    eval(x)\n"
        "    pickle.loads(x)\n"
        "    subprocess.run(x, shell=True)\n"
        "    yaml.load(x)\n",
        encoding="utf-8",
    )
    hits, _ = scanners.scan_workspace_local(env, [])
    rule_ids = {h["rule_id"] for h in hits}
    assert {"cerbere.py.eval", "cerbere.py.pickle", "cerbere.py.shell_true", "cerbere.py.yaml_load"}.issubset(rule_ids)


def test_zone_sensible_detectee_via_git_diff(env: Path):
    _init_git(env)
    auth_dir = env / "auth"
    auth_dir.mkdir()
    (auth_dir / "login.py").write_text("def login(): return True\n", encoding="utf-8")

    created = Run.create(env, "Petite amélioration utilitaire")  # aucun mot-clé sensible !
    orchestrator.run_to_gate(env, created.run_id)
    run = Run.load(env, created.run_id)
    assert "auth/" in run.data["sensitive_paths"]
    assert gates.evaluate(run, load_config(env))["decision"] == "NO-GO"

    run.data["human_approved"] = True
    run.save()
    assert gates.evaluate(run, load_config(env))["decision"] == "GO"


def test_exception_datee_valide_et_expiree(env: Path):
    created = Run.create(env, "Ajouter /health")
    orchestrator.run_to_gate(env, created.run_id)
    run = Run.load(env, created.run_id)
    finding = run.add_finding("high", "CVE-TEST-0001")

    future = (date.today() + timedelta(days=10)).isoformat()
    run.record_exception(finding["id"], "WAF en place", future)
    gate = gates.evaluate(run, load_config(env))
    assert gate["decision"] == "GO"
    assert any("Exception active" in w for w in gate["warnings"])

    # Simule une exception expirée
    run.data["findings"][0]["exception"]["expires_at"] = "2020-01-01"
    run.save()
    gate_exp = gates.evaluate(run, load_config(env))
    assert gate_exp["decision"] == "NO-GO"
    assert any("expirée" in b for b in gate_exp["blockers"])


def test_scope_check_dast_pentest(env: Path):
    run = Run.create(env, "Audit staging")
    # Par défaut : strictement refusé
    res = orchestrator.check_active_test_scope(run, "https://staging.example.test", load_config(env))
    assert res["authorized"] is False

    _write_test_config(
        env,
        {"security": {"allow_active_tests": True, "authorized_scope": ["staging.example.test"]}},
    )
    # Sans approbation humaine : refusé
    res2 = orchestrator.check_active_test_scope(run, "https://staging.example.test", load_config(env))
    assert res2["authorized"] is False

    # Avec approbation mais hors scope : refusé
    run.data["human_approved"] = True
    res3 = orchestrator.check_active_test_scope(run, "https://prod.example.com", load_config(env))
    assert res3["authorized"] is False

    # Toutes conditions réunies : autorisé
    res4 = orchestrator.check_active_test_scope(run, "https://staging.example.test/api", load_config(env))
    assert res4["authorized"] is True


def test_git_branch_et_pr_draft(env: Path):
    _init_git(env)
    created = Run.create(env, "Nouvelle route metrics")
    br = git_ops.create_agent_branch(env, created.run_id, load_config(env))
    assert br["ok"] is True
    assert br["branch"].startswith("agent/")

    orchestrator.run_to_gate(env, created.run_id)
    draft = orchestrator.generate_pr_draft(env, created.run_id)
    body = Path(draft["path"]).read_text(encoding="utf-8")
    assert "## Preuves d'exécution" in body
    assert "## Gate CERBÈRE" in body


def test_dashboard_html_echappe_xss(env: Path):
    created = Run.create(env, "<script>alert(1)</script>")
    orchestrator.run_to_gate(env, created.run_id)
    index_html = dashboard.render_index(env).decode("utf-8")
    assert "<script>alert(1)</script>" not in index_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in index_html

    detail_html = dashboard.render_run(env, created.run_id).decode("utf-8")
    assert "Objections (Critic)" in detail_html


def test_cli_workflow_et_codes_retour(env: Path):
    assert cli.main(["--root", str(env), "init"]) == 0
    assert cli.main(["--root", str(env), "new-run", "Tâche CLI"]) == 0
    assert cli.main(["--root", str(env), "run", "--until-gate"]) == 0
    assert cli.main(["--root", str(env), "gate", "--json"]) == 0
    assert cli.main(["--root", str(env), "finding", "high", "Faille de test"]) == 0
    assert cli.main(["--root", str(env), "gate"]) == 2
    assert cli.main(["--root", str(env), "patch"]) == 2  # patch non vérifié -> NO-GO (exit 2)
    assert cli.main(["--root", str(env), "verify"]) == 0  # vérifié -> GO (exit 0)
    assert cli.main(["--root", str(env), "scanners", "--json"]) == 0


def test_scanners_disponibles():
    found = scanners.available_scanners()
    assert {"gitleaks", "semgrep", "trivy", "syft", "osv-scanner", "ruff"}.issubset(found)


def test_routage_hybride_bloque_api_sur_zone_sensible():
    cfg = {
        "llm": {
            "provider": "api",
            "api_model": "gpt-4o-mini",
            "local_url": "http://127.0.0.1:9",  # injoignable -> repli offline
            "local_model": "qwen2.5:7b",
            "token_env": "CERBERE_LLM_TOKEN",
        }
    }
    safe_route = llm.route_provider(cfg, sensitive=False, has_secrets=False)
    assert safe_route["provider"] == "api"
    assert safe_route["downgraded"] is False

    blocked_route = llm.route_provider(cfg, sensitive=True, has_secrets=False)
    assert blocked_route["provider"] in {"local", "offline"}
    assert blocked_route["downgraded"] is True
    assert llm.complete("sys", "user", cfg, allow_external=False) is None


def test_manifest_integrite_et_detection_altération(env: Path):
    created = Run.create(env, "Endpoint /health")
    orchestrator.run_to_gate(env, created.run_id)
    run = Run.load(env, created.run_id)

    # Le gate génère automatiquement manifest.json
    assert (run.directory / "manifest.json").is_file()
    check_ok = audit.verify_manifest(run)
    assert check_ok["ok"] is True
    assert "plan.md" in check_ok["verified"]

    # Altération silencieuse d'un artefact -> détectée !
    (run.directory / "plan.md").write_text("# Plan falsifié\n", encoding="utf-8")
    check_bad = audit.verify_manifest(run)
    assert check_bad["ok"] is False
    assert "plan.md" in check_bad["tampered"]


def test_release_semver_et_changelog_refuse_nogo(env: Path):
    created = Run.create(env, "Endpoint /health")
    orchestrator.run_to_gate(env, created.run_id)
    run = Run.load(env, created.run_id)

    # NO-GO -> release refusée
    run.add_finding("critical", "faille critique")
    denied = release.create_release(env, run.run_id, "1.2.0")
    assert denied["ok"] is False

    # Remédiation vérifiée -> release acceptée + CHANGELOG + manifest à jour
    orchestrator.patch(env, run.run_id)
    orchestrator.verify(env, run.run_id)
    res = release.create_release(env, run.run_id, "1.2.0")
    assert res["ok"] is True
    changelog = (env / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [1.2.0]" in changelog
    assert "VULN-001" in changelog
    assert audit.verify_manifest(Run.load(env, run.run_id))["ok"] is True


def test_sandbox_politique_moindre_privilege_et_flags_durcis(env: Path, monkeypatch):
    monkeypatch.setenv("CERBERE_LLM_TOKEN", "secret-should-never-leak")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")

    cfg = load_config(env)
    # Agent lecture seule : critic -> :ro, egress coupé, flags durcis, zéro fuite de secret
    plan_ro = sandbox.build_run_command(env, "critic", ["status"], cfg, engine="/usr/bin/podman")
    cmd_ro = plan_ro["command"]
    assert plan_ro["policy"]["mount_mode"] == "ro"
    assert plan_ro["policy"]["network"] == "none"
    assert "--read-only" in cmd_ro
    assert "--cap-drop=ALL" in cmd_ro
    assert "--security-opt=no-new-privileges" in cmd_ro
    assert "--network=none" in cmd_ro
    assert f"{env.resolve()}:/workspace:ro" in cmd_ro
    assert "--user=10001:10001" in cmd_ro
    joined = plan_ro["command_display"]
    assert "secret-should-never-leak" not in joined
    assert "aws-secret" not in joined
    assert "CERBERE_LLM_TOKEN" not in joined

    # Élévation ro -> rw refusée
    with pytest.raises(sandbox.SandboxError, match="Élévation de privilège"):
        sandbox.build_run_command(
            env, "critic", ["status"], cfg, engine="/usr/bin/podman", mount_override="rw"
        )

    # Agent écriture : dev -> :rw (autorisé)
    plan_rw = sandbox.build_run_command(env, "dev", ["run", "--until-gate"], cfg, engine="/usr/bin/podman")
    assert plan_rw["policy"]["mount_mode"] == "rw"
    assert f"{env.resolve()}:/workspace:rw" in plan_rw["command"]


def test_sandbox_refuse_secrets_et_montages_systeme_et_dast_sans_approbation(env: Path):
    cfg = load_config(env)

    # Injection directe d'une variable sensible refusée
    with pytest.raises(sandbox.SandboxError, match="bloquée"):
        sandbox.build_run_command(
            env,
            "dev",
            ["status"],
            cfg,
            engine="/usr/bin/podman",
            extra_env={"GITHUB_TOKEN": "ghp_secret"},
        )

    # Montage de / ou $HOME refusé
    with pytest.raises(sandbox.SandboxError, match="Montage refusé"):
        sandbox.build_run_command(Path("/"), "critic", ["status"], cfg, engine="/usr/bin/podman")
    with pytest.raises(sandbox.SandboxError, match="Montage refusé"):
        sandbox.build_run_command(Path.home(), "critic", ["status"], cfg, engine="/usr/bin/podman")

    # DAST / Pentest strictement bloqués sans allow_active_tests + authorized_scope + approve
    run = Run.create(env, "Audit staging")
    with pytest.raises(sandbox.SandboxError, match="refusée"):
        sandbox.build_run_command(env, "pentest", ["status"], cfg, engine="/usr/bin/podman", run=run)

    _write_test_config(
        env,
        {"security": {"allow_active_tests": True, "authorized_scope": ["staging.example.test"]}},
    )
    cfg_ok = load_config(env)
    with pytest.raises(sandbox.SandboxError, match="approbation humaine"):
        sandbox.build_run_command(env, "dast", ["status"], cfg_ok, engine="/usr/bin/podman", run=run)

    run.data["human_approved"] = True
    plan_ok = sandbox.build_run_command(env, "dast", ["status"], cfg_ok, engine="/usr/bin/podman", run=run)
    assert plan_ok["policy"]["allowed"] is True
    assert plan_ok["policy"]["mount_mode"] == "ro"


def test_sandbox_dry_run_journalise_et_cli(env: Path):
    run = Run.create(env, "Test sandbox audit")
    res = sandbox.run_in_sandbox(
        env,
        "sast_secrets",
        ["scanners"],
        load_config(env),
        engine="/usr/bin/podman",
        run=run,
        dry_run=True,
    )
    assert res["ok"] is True
    assert res["dry_run"] is True
    events = (run.directory / "events.log").read_text(encoding="utf-8")
    assert "[sandbox] sandbox dry-run agent=sast_secrets fs=ro net=none" in events

    assert cli.main(["--root", str(env), "sandbox", "plan", "critic", "--", "status"]) == 0
    assert cli.main(["--root", str(env), "sandbox", "plan", "pentest", "--", "status"]) == 2


def test_pilot_api_cycle_complet_injection_puis_remediation(tmp_path: Path):
    import shutil

    src = root_dir() / "examples" / "pilot_api"
    pilot = tmp_path / "pilot"
    shutil.copytree(src, pilot)
    _write_test_config(pilot)
    _init_git(pilot)

    # Injection runtime (aucun secret ni eval() stocké dans le dépôt)
    fake_key = "sk-" + "p" * 24
    app_py = pilot / "app.py"
    clean_src = app_py.read_text(encoding="utf-8")
    app_py.write_text(
        clean_src + f'\nDEMO_KEY = "{fake_key}"\ndef bad(x): return eval(x)\n',
        encoding="utf-8",
    )

    created = Run.create(pilot, "Durcir /calc")
    res_nogo = orchestrator.run_to_gate(pilot, created.run_id)
    assert res_nogo["decision"] == "NO-GO"

    # Patch puis verify sans vrai correctif -> réouverture et NO-GO maintenu
    orchestrator.patch(pilot, created.run_id)
    res_reopen = orchestrator.verify(pilot, created.run_id)
    assert res_reopen["decision"] == "NO-GO"
    assert any(f["status"] == "open" for f in Run.load(pilot, created.run_id).data["findings"])

    # Correction réelle -> patch -> verify -> GO -> release + manifest valide
    app_py.write_text(clean_src, encoding="utf-8")
    orchestrator.patch(pilot, created.run_id)
    res_go = orchestrator.verify(pilot, created.run_id)
    assert res_go["decision"] == "GO"

    rel = release.create_release(pilot, created.run_id, "0.2.0", create_tag=True)
    assert rel["ok"] is True
    assert rel["tag"] == "v0.2.0"
    assert audit.verify_manifest(Run.load(pilot, created.run_id))["ok"] is True


def test_patcher_extraction_et_validation_securite(env: Path):
    fenced = "Voici le correctif :\n```diff\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n```\n"
    extracted = patcher.extract_unified_diff(fenced)
    assert extracted.startswith("--- a/app.py")

    cfg = load_config(env)
    run = Run.create(env, "Test patch guard")

    # Valide
    assert patcher.validate_diff(extracted, cfg, run=run)["ok"] is True

    # Path traversal
    trav = "--- a/../evil.py\n+++ b/../evil.py\n@@ -1 +1 @@\n-a\n+b\n"
    assert patcher.validate_diff(trav, cfg, run=run)["ok"] is False

    # Fichier interdit .git/
    git_diff = "--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-a\n+b\n"
    assert patcher.validate_diff(git_diff, cfg, run=run)["ok"] is False

    # Zone sensible sans approbation
    sens = "--- a/auth/login.py\n+++ b/auth/login.py\n@@ -1 +1 @@\n-a\n+b\n"
    assert patcher.validate_diff(sens, cfg, run=run)["ok"] is False
    run.data["human_approved"] = True
    assert patcher.validate_diff(sens, cfg, run=run)["ok"] is True

    # Secret introduit dans une ligne ajoutée
    bad_key = "sk-" + "m" * 24
    sec_diff = f"--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-k = ''\n+k = '{bad_key}'\n"
    res_sec = patcher.validate_diff(sec_diff, cfg, run=run)
    assert res_sec["ok"] is False
    assert any("Secret" in e for e in res_sec["errors"])

    # Patch binaire
    bin_diff = "--- a/bin.dat\n+++ b/bin.dat\nGIT binary patch\n"
    assert patcher.validate_diff(bin_diff, cfg, run=run)["ok"] is False


def test_patcher_branche_protegee_dryrun_apply_et_rollback(tmp_path: Path):
    proj = tmp_path / "app"
    _write_test_config(proj)
    (proj / "calc.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    (proj / "tests").mkdir()
    (proj / "tests" / "test_calc.py").write_text(
        "from calc import add\ndef test_add():\n    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )
    _init_git(proj)

    run = Run.create(proj, "Corriger add()")
    run.add_finding("high", "Erreur logique dans add()", file="calc.py")

    good_diff = (
        "--- a/calc.py\n"
        "+++ b/calc.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def add(a, b):\n"
        "-    return a - b\n"
        "+    return a + b\n"
    )
    bad_diff = (
        "--- a/calc.py\n"
        "+++ b/calc.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def add(a, b):\n"
        "-    return a - b\n"
        "+    return a * b\n"
    )

    # Refus d'appliquer sur main
    blocked = patcher.apply_controlled_patch(proj, run.run_id, diff_text=good_diff, apply=True)
    assert blocked["ok"] is False
    assert blocked["stage"] == "branch"

    # Passage sur branche agent/<run_id>
    assert git_ops.create_agent_branch(proj, run.run_id, load_config(proj))["ok"] is True

    # Dry-run : valide sans modifier calc.py
    dry = patcher.apply_controlled_patch(proj, run.run_id, diff_text=good_diff, apply=False)
    assert dry["ok"] is True
    assert dry["dry_run"] is True
    assert "a - b" in (proj / "calc.py").read_text(encoding="utf-8")

    # Apply avec tests FAIL -> rollback automatique !
    rb = patcher.apply_controlled_patch(proj, run.run_id, diff_text=bad_diff, apply=True)
    assert rb["ok"] is False
    assert rb["rolled_back"] is True
    assert rb["tests_passed"] is False
    assert "a - b" in (proj / "calc.py").read_text(encoding="utf-8")

    # Apply avec tests PASS -> conservé, finding passé en patched (verify toujours requis)
    ok_res = patcher.apply_controlled_patch(proj, run.run_id, diff_text=good_diff, apply=True)
    assert ok_res["ok"] is True
    assert ok_res["applied"] is True
    assert ok_res["tests_passed"] is True
    assert "a + b" in (proj / "calc.py").read_text(encoding="utf-8")
    assert Run.load(proj, run.run_id).data["findings"][0]["status"] == "patched"


def test_patcher_boucle_llm_mockee_et_cli(tmp_path: Path, monkeypatch):
    proj = tmp_path / "llmproj"
    _write_test_config(proj, {"llm": {"provider": "local", "local_url": "http://127.0.0.1:9"}})
    (proj / "mod.py").write_text("VALUE = 1\n", encoding="utf-8")
    _init_git(proj)

    run = Run.create(proj, "Passer VALUE à 2")
    assert git_ops.create_agent_branch(proj, run.run_id, load_config(proj))["ok"] is True

    fake_response = "```diff\n--- a/mod.py\n+++ b/mod.py\n@@ -1 +1 @@\n-VALUE = 1\n+VALUE = 2\n```\n"
    monkeypatch.setattr(llm, "complete", lambda *a, **kw: fake_response)

    assert cli.main(["--root", str(proj), "patch-llm", run.run_id, "--files", "mod.py"]) == 0
    assert (proj / "mod.py").read_text(encoding="utf-8") == "VALUE = 1\n"
    assert cli.main(["--root", str(proj), "patch-llm", run.run_id, "--files", "mod.py", "--apply"]) == 0
    assert (proj / "mod.py").read_text(encoding="utf-8") == "VALUE = 2\n"


def test_patcher_rename_hunk_et_downgrade_llm_local(tmp_path: Path, monkeypatch):
    proj = tmp_path / "hardening"
    _write_test_config(
        proj,
        {
            "llm": {
                "provider": "api",
                "api_url": "https://api.example.invalid/v1",
                "local_url": "http://127.0.0.1:11434",
            }
        },
    )
    cfg = load_config(proj)
    run = Run.create(proj, "Test hardening patch_guard")

    # Rename vers un chemin interdit (.git/config) doit être refusé
    rename_diff = (
        "diff --git a/note.txt b/.git/config\n"
        "similarity index 100%\n"
        "rename from note.txt\n"
        "rename to .git/config\n"
    )
    res_ren = patcher.validate_diff(rename_diff, cfg, run=run)
    assert res_ren["ok"] is False
    assert any("interdit" in e for e in res_ren["errors"])

    # Ligne supprimée '--- foo' à l'intérieur d'un hunk ne doit pas être vue comme un fichier
    hunk_diff = (
        "--- a/doc.md\n"
        "+++ b/doc.md\n"
        "@@ -1,2 +1,1 @@\n"
        "--- foo\n"
        " keep\n"
    )
    res_hunk = patcher.validate_diff(hunk_diff, cfg, run=run)
    assert res_hunk["ok"] is True
    assert res_hunk["stats"]["files"] == ["doc.md"]
    assert res_hunk["stats"]["removed_count"] == 1

    # Downgrade api -> local sur zone sensible : llm.complete doit recevoir provider='local'
    run.data["sensitive_paths"] = ["auth/"]
    run.save()
    monkeypatch.setattr(llm, "available", lambda c: c.get("llm", {}).get("provider") == "local")
    seen_providers: list[str] = []

    def fake_complete(_sys, _usr, c, allow_external=True):
        seen_providers.append(c["llm"]["provider"])
        assert allow_external is False
        return "```diff\n--- a/auth/x.py\n+++ b/auth/x.py\n@@ -1 +1 @@\n-a = 1\n+a = 2\n```\n"

    monkeypatch.setattr(llm, "complete", fake_complete)
    prop = patcher.propose_diff_from_llm(proj, run, cfg)
    assert prop["ok"] is True
    assert seen_providers == ["local"]
    assert prop["llm_meta"]["provider"] == "local"
    assert prop["llm_meta"]["downgraded"] is True


def test_config_profil_fusionne_et_downgrade_sans_local_url(tmp_path: Path, monkeypatch):
    """CERBERE_CONFIG fusionne par-dessus la base, et le downgrade API->offline
    ne plante pas quand le profil ne définit pas local_url/local_model."""
    _write_test_config(tmp_path)
    (tmp_path / "config" / "profil.yaml").write_text(
        "llm:\n  provider: api\n  api_url: https://example.invalid/v1\n  api_model: test-model\n  token_env: TEST_TOKEN\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("CERBERE_CONFIG", "config/profil.yaml")
    monkeypatch.setattr(llm, "available", lambda cfg: False)
    cfg = load_config(tmp_path)
    assert cfg["llm"]["provider"] == "api"
    assert cfg["gates"]["block_on_secrets"] is True  # base conservée
    routed = llm.route_provider(cfg, sensitive=True)
    assert routed["provider"] == "offline"
    assert routed["downgraded"] is True


def test_llm_texte_ne_corrompt_pas_les_artefacts_structures(env: Path, monkeypatch):
    """Régression : une réponse LLM ne doit jamais écraser le SARIF, le SBOM
    CycloneDX ni les résultats réels des tests."""
    monkeypatch.setattr(llm, "complete", lambda *a, **kw: "TEXTE LLM LIBRE")
    created = Run.create(env, "Ajouter /health")
    orchestrator.run_to_gate(env, created.run_id)
    run = Run.load(env, created.run_id)
    d = run.directory

    sarif = json.loads((d / "sast.sarif.json").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    sbom = json.loads((d / "sbom.json").read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    tests_md = (d / "tests.md").read_text(encoding="utf-8")
    assert "# Résultats des tests" in tests_md
    assert "Statut :" in tests_md
    # Le texte LLM est conservé à côté, pas à la place des preuves
    assert (d / "sast_llm.md").read_text(encoding="utf-8").strip() == "TEXTE LLM LIBRE"
    assert (d / "sca_llm.md").read_text(encoding="utf-8").strip() == "TEXTE LLM LIBRE"
    assert (d / "triage_llm.md").read_text(encoding="utf-8").strip() == "TEXTE LLM LIBRE"
