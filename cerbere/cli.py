"""Interface CLI de CERBÈRE."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import audit, dashboard, git_ops, llm, orchestrator, patcher, release, sandbox, scanners
from .argus.store import ArgusStore
from .config import load_agents, load_config, root_dir
from .gates import evaluate
from .state import Run, list_runs


def _resolve_run(root: Path, run_id: str | None) -> Run:
    return Run.load(root, run_id) if run_id else Run.latest(root)


def _print_gate(gate: dict) -> None:
    print(f"Décision : {gate['decision']}")
    for b in gate.get("blockers", []):
        print(f"  BLOCKER : {b}")
    for w in gate.get("warnings", []):
        print(f"  WARN    : {w}")


def cmd_init(args, root: Path) -> int:
    for sub in ("runs", "config", "scripts", "docs", "templates", ".github/workflows", ".github/ISSUE_TEMPLATE"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    print(f"CERBÈRE initialisé dans {root}")
    info = llm.provider_info(load_config(root))
    print(f"Backend LLM : {info['provider']} ({info['model']})")
    return 0


def cmd_new_run(args, root: Path) -> int:
    run = Run.create(root, args.task)
    print(f"Run créé : {run.run_id}")
    print(f"Dossier  : {run.directory}")
    return 0


def cmd_list(args, root: Path) -> int:
    runs = list_runs(root)
    if args.json:
        print(json.dumps(runs, ensure_ascii=False, indent=2))
        return 0
    if not runs:
        print("Aucun run enregistré.")
        return 0
    for r in runs:
        print(f"{r['id']}  [{r.get('status', '?'):7s}]  {r.get('stage', '?'):12s}  {r.get('task', '')}")
    return 0


def cmd_status(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    d = run.data
    if args.json:
        print(json.dumps(d, ensure_ascii=False, indent=2))
        return 0
    print(f"Run       : {d['id']}")
    print(f"Tâche     : {d['task']}")
    print(f"Statut    : {d['status']} | étape : {d['stage']} | curseur : {d['cursor']}/{len(orchestrator.PIPELINE)}")
    print(f"Tests     : {d.get('tests_passed')}")
    print(
        f"Objections: {sum(1 for o in d['objections'] if not o['resolved'])} ouvertes "
        f"({sum(1 for o in d['objections'] if o['blocking'] and not o['resolved'])} bloquantes)"
    )
    open_f = sum(1 for f in d["findings"] if f["status"] == "open")
    patched_f = sum(1 for f in d["findings"] if f["status"] == "patched")
    verified_f = sum(1 for f in d["findings"] if f["status"] == "verified")
    print(f"Findings  : {open_f} ouverts, {patched_f} patchés (non vérifiés), {verified_f} vérifiés")
    if d.get("git_branch"):
        print(f"Git       : {d['git_branch']} ({d.get('git_commit') or 'sans commit'})")
    if d.get("agents"):
        print("Agents    :")
        for role, info in d["agents"].items():
            print(f"  - {role:14s} {info['artifact']}")
    if d.get("sensitive_paths"):
        print(f"Zones sensibles : {', '.join(d['sensitive_paths'])} (approbation humaine : {d.get('human_approved')})")
    return 0


def cmd_run(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    result = orchestrator.step(root, run.run_id) if not args.until_gate else orchestrator.run_to_gate(root, run.run_id)
    print(f"Étape : {result['run']['stage']} | décision : {result['decision']}")
    if result.get("next"):
        print(f"Suivant : {result['next']}")
    for b in result.get("blockers", []):
        print(f"  BLOCKER : {b}")
    for w in result.get("warnings", []):
        print(f"  WARN    : {w}")
    return 0 if result["decision"] != "NO-GO" else 2


def cmd_gate(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    gate = evaluate(run, load_config(root))
    if args.json:
        print(json.dumps(gate, ensure_ascii=False, indent=2))
    else:
        _print_gate(gate)
    return 0 if gate["decision"] == "GO" else 2


def cmd_resume(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    result = orchestrator.resume(root, run.run_id)
    _print_gate(result)
    return 0 if result["decision"] == "GO" else 2


def cmd_objection(args, root: Path) -> int:
    run_id = args.run
    text = args.text
    # Permet `cerbere objection --resolve OBJ-001` sans préciser le run
    if args.resolve and run_id and text is None:
        try:
            Run.load(root, run_id)
        except FileNotFoundError:
            run_id = None
    run = _resolve_run(root, run_id)
    if args.resolve:
        ok = run.resolve_objection(args.resolve, note=args.note or "")
        print("Objection résolue" if ok else f"Objection introuvable : {args.resolve}")
        return 0 if ok else 1
    if not text:
        print("Erreur : texte de l'objection requis (ou utiliser --resolve OBJ-XXX).", file=sys.stderr)
        return 1
    obj = run.add_objection(
        text,
        source=args.source,
        blocking=args.blocking,
        category=args.category,
        criteria=args.criteria,
    )
    print(f"{obj['id']} enregistrée ({'bloquante' if obj['blocking'] else 'info'})")
    return 0


def cmd_finding(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    f = run.add_finding(args.severity, args.text, source=args.source)
    print(f"{f['id']} enregistré [{f['severity']}]")
    return 0


def cmd_exception(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    try:
        f = run.record_exception(args.finding_id, args.reason, args.until, approved_by=args.by)
    except (ValueError, KeyError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    print(f"Exception enregistrée sur {f['id']} jusqu'au {args.until}.")
    return 0


def cmd_patch(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    result = orchestrator.patch(root, run.run_id)
    print("Patch préparé.")
    _print_gate(result)
    return 0 if result["decision"] == "GO" else 2


def cmd_patch_llm(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    diff_text = Path(args.diff_file).read_text(encoding="utf-8") if args.diff_file else None
    res = patcher.apply_controlled_patch(
        root,
        run.run_id,
        diff_text=diff_text,
        target_files=args.files,
        apply=args.apply,
        allow_protected=args.allow_protected,
        rollback_on_failure=False if args.no_rollback else None,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif res.get("ok"):
        if res.get("dry_run"):
            print(f"Diff validé en dry-run : {res['diff_path']} (ajoutez --apply pour appliquer)")
        else:
            print(f"Patch LLM appliqué : {res['diff_path']} (tests={res.get('tests_passed')})")
            print("Exécutez `cerbere verify` pour re-scanner et évaluer le gate.")
    else:
        print(f"Patch LLM refusé ({res.get('stage', 'erreur')}) :", file=sys.stderr)
        if res.get("error"):
            print(f"  - {res['error']}", file=sys.stderr)
        for err in res.get("errors", []):
            print(f"  - {err}", file=sys.stderr)
        if res.get("rolled_back"):
            print("  - Rollback automatique effectué (tests en échec).", file=sys.stderr)
    return 0 if res.get("ok") else 2


def cmd_verify(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    result = orchestrator.verify(root, run.run_id)
    print("Vérification exécutée.")
    _print_gate(result)
    return 0 if result["decision"] == "GO" else 2


def cmd_approve(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    run.data["human_approved"] = True
    run.log("approbation humaine enregistrée", "humain")
    run.save()
    print("Approbation humaine enregistrée.")
    return 0


def cmd_branch(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    res = git_ops.create_agent_branch(root, run.run_id, load_config(root))
    if not res.get("ok"):
        print(f"Erreur Git : {res.get('error')}", file=sys.stderr)
        return 1
    run.data["git_branch"] = res["branch"]
    run.log(f"branche Git prête : {res['branch']}", "git")
    run.save()
    action = "créée" if res.get("created") else "reprise"
    print(f"Branche {action} : {res['branch']}")
    return 0


def cmd_pr_draft(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    res = orchestrator.generate_pr_draft(root, run.run_id)
    print(f"Brouillon de PR écrit : {res['path']} (gate: {res['gate']['decision']})")
    return 0


def cmd_release(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    try:
        res = release.create_release(root, run.run_id, args.version, create_tag=args.tag)
    except ValueError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    if not res.get("ok"):
        print(f"Erreur : {res.get('error')}", file=sys.stderr)
        for b in res.get("blockers", []):
            print(f"  BLOCKER : {b}", file=sys.stderr)
        return 2
    print(f"Release v{res['version']} créée :")
    print(f"  Note      : {res['release_note']}")
    print(f"  Changelog : {res['changelog']}")
    print(f"  Manifest  : {res['manifest']}")
    if res.get("tag"):
        print(f"  Tag Git   : {res['tag']}")
    return 0


def cmd_manifest(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    gate = evaluate(run, load_config(root))
    path = audit.write_manifest(run, gate)
    print(f"Manifest écrit : {path} (gate: {gate['decision']})")
    return 0


def cmd_verify_evidence(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    res = audit.verify_manifest(run)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"Intégrité des preuves : {'OK' if res['ok'] else 'ÉCHEC'}")
        print(f"  Vérifiés : {len(res['verified'])}")
        for name in res["tampered"]:
            print(f"  ALTÉRÉ   : {name}")
        for name in res["missing"]:
            print(f"  MANQUANT : {name}")
        if res.get("error"):
            print(f"  ERREUR   : {res['error']}")
    return 0 if res["ok"] else 2


def cmd_scope_check(args, root: Path) -> int:
    run = _resolve_run(root, args.run)
    res = orchestrator.check_active_test_scope(run, args.target, load_config(root))
    print(f"Cible : {res['target']} | autorisée : {'OUI' if res['authorized'] else 'NON'}")
    for r in res["reasons"]:
        print(f"  - {r}")
    return 0 if res["authorized"] else 2


def cmd_scanners(args, root: Path) -> int:
    found = scanners.available_scanners()
    if args.json:
        print(json.dumps(found, ensure_ascii=False, indent=2))
        return 0
    for tool, path in found.items():
        status = path if path else "non installé"
        print(f"{tool:14s} : {status}")
    return 0


def cmd_agents(args, root: Path) -> int:
    for name, spec in load_agents(root).items():
        print(f"{name:14s} [{spec['phase']:3s}] {spec['title']}")
        print(f"  outils   : {', '.join(spec['tools'])}")
        print(f"  artefacts: {', '.join(spec['artifacts'])}")
        print(f"  approbation humaine : {'oui' if spec['human_approval'] else 'non'}")
    return 0


def cmd_llm(args, root: Path) -> int:
    info = llm.provider_info(load_config(root))
    print(f"Provider : {info['provider']} ({info['model']})")
    print(f"Backend utilisable : {info['available']}")
    return 0


def cmd_dashboard(args, root: Path) -> int:
    cfg = load_config(root).get("dashboard", {})
    host = args.host or cfg.get("host", "127.0.0.1")
    port = args.port or int(cfg.get("port", 8787))
    dashboard.serve(root, host=host, port=port)
    return 0


def cmd_tmux(args, root: Path) -> int:
    print(f"./scripts/tmux_session.sh {args.run or ''}".strip())
    return 0


def cmd_sandbox(args, root: Path) -> int:
    cfg = load_config(root)
    action = args.sandbox_action
    try:
        if action == "status":
            info = sandbox.status(root, cfg)
            if args.json:
                print(json.dumps(info, ensure_ascii=False, indent=2))
            else:
                print(f"Moteur        : {info['engine'] or 'non installé'} ({info['version'] or '-'})")
                print(f"Image         : {info['image']} ({'présente' if info['image_present'] else 'absente'})")
                print(f"Containerfile : {info['containerfile']} ({'ok' if info['containerfile_present'] else 'absent'})")
                print(
                    f"Limites       : net={info['default_network']} mem={info['memory']} "
                    f"cpus={info['cpus']} pids={info['pids_limit']}"
                )
            return 0 if info["engine"] else 2

        if action == "build":
            res = sandbox.build_image(root, cfg, dry_run=args.dry_run, stream=not args.json)
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            elif res.get("dry_run"):
                print(res["command_display"])
            elif res["ok"]:
                print(f"Image construite : {res['image']}")
            else:
                print(f"Échec build ({res.get('returncode')}) : {res.get('error') or res.get('stderr', '')}", file=sys.stderr)
            return 0 if res["ok"] else 1

        if action in {"plan", "exec"}:
            agent_cmd = list(args.cmd or [])
            if agent_cmd and agent_cmd[0] == "--":
                agent_cmd = agent_cmd[1:]
            if not agent_cmd:
                agent_cmd = ["--help"]
            run = Run.load(root, args.run) if args.run else None
            is_dry = action == "plan" or getattr(args, "dry_run", False)
            res = sandbox.run_in_sandbox(
                root,
                args.agent,
                agent_cmd,
                cfg,
                run=run,
                allow_network=args.allow_network,
                custom_entrypoint=args.entrypoint,
                mount_override=args.mount,
                dry_run=is_dry,
            )
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            elif is_dry:
                print(f"Agent   : {res['policy']['agent']} (fs={res['policy']['mount_mode']}, net={res['policy']['network']})")
                print(f"Command : {res['command_display']}")
            else:
                if res.get("stdout"):
                    sys.stdout.write(res["stdout"])
                if res.get("stderr"):
                    sys.stderr.write(res["stderr"])
                if res.get("error"):
                    print(f"Erreur sandbox : {res['error']}", file=sys.stderr)
            return 0 if res["ok"] else (res.get("returncode") or 1)
    except sandbox.SandboxError as exc:
        print(f"Sandbox refusé : {exc}", file=sys.stderr)
        return 2
    return 1


def cmd_argus(args, root) -> int:
    """Commandes de la couche ARGUS."""
    from .argus import engine, bridge
    from .argus.store import ArgusStore

    store = ArgusStore(root)

    action = args.argus_action

    if action == "tabs":
        missions = store.list_missions()
        if args.json:
            print(json.dumps(missions, ensure_ascii=False, indent=2))
            return 0
        for m in missions:
            print(f"{m['id']}  [{m['status']:7s}]  [{m['kind']}]  {m['question']}")
        return 0

    if action == "open":
        kind = "watch" if args.watch else ("deep" if args.deep else "research")
        mission = store.create_mission(args.question, project_id=args.project, kind=kind)
        print(f"Mission créée : {mission['id']}")
        return 0

    if action == "status":
        mission = store.load_mission(args.mission_id)
        print(f"Mission : {mission['id']}")
        print(f"Question : {mission['question']}")
        print(f"Projet   : {mission.get('project_id')}")
        print(f"Statut   : {mission['status']}")
        items = store.items_for(args.mission_id)
        print(f"Sources  : {len(items)}")
        print(f"Findings : {len(store.findings_for(args.mission_id))}")
        synth = store.read_synthesis(args.mission_id)
        print(f"Synthèse : {'oui' if synth != '_(synthèse non générée)_' else 'non'}")
        return 0

    if action == "step":
        result = engine.execute_mission(store, args.mission_id)
        print(f"Statut : {result['status']}")
        print(f"Mission : {result['mission']['id']}")
        return 0

    if action == "deepen":
        from .argus.engine import run_deep

        result = run_deep(store, args.mission_id)
        print(f"Iterations deep : {result['iterations']}")
        print(f"Statut : {result['mission']['status']}")
        print(f"Mission : {result['mission']['id']}")
        return 0

    if action == "watch":
        from .argus.engine import watch_tick

        if getattr(args, "mission", None):
            ids = [args.mission]
        else:
            ids = [m["id"] for m in store.list_missions() if m["kind"] == "watch"]
        if not ids:
            print("Aucune mission watch.")
            return 0
        for mid in ids:
            info = watch_tick(store, mid)
            print(f"{mid}: ajoutés={info['added']} total={info['total']}")
        return 0

    if action == "findings":
        for f in store.findings_for(args.mission_id):
            print(f"{f['id']} [{f['kind']}] {f['title']}")

    if action == "github":
        from .argus import github_connect

        if args.gh_action == "list":
            repos = github_connect.list_repos()
            for r in repos:
                print(r)
            return 0
        # import <slug>
        slug = args.slug
        store2 = store  # même store
        result = github_connect.import_repo(store2, slug, project_id=args.project)
        print(f"Repo : {result['repo']}")
        for m in result["missions"]:
            print(f"Mission créée : {m['mission_id']} (module {m['module']})")
        return 0

    if action == "bridge":
        result = bridge.bridge_mission(store, args.mission_id)
        print(f"Run CERBÈRE créé : {result['run'].run_id}")
        print(f"Mission : {args.mission_id}")
        return 0

    if action == "tui":
        import subprocess, sys

        cmd = [sys.executable, "-c", "from cerbere.argus.tui import ArgusApp; ArgusApp().run()"]
        return subprocess.call(cmd)

    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cerbere", description="CERBÈRE — pipeline DevSecOps en boucle")
    p.add_argument("--root", default=None, help="racine du projet (défaut : dossier du paquet)")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="initialise l'espace de travail")

    n = sub.add_parser("new-run", help="démarre un nouveau run")
    n.add_argument("task", help="description de la tâche")

    ls = sub.add_parser("list", help="liste les runs")
    ls.add_argument("--json", action="store_true")

    s = sub.add_parser("status", help="affiche l'état d'un run")
    s.add_argument("run", nargs="?")
    s.add_argument("--json", action="store_true")

    r = sub.add_parser("run", help="avance la boucle")
    r.add_argument("run", nargs="?")
    r.add_argument("--until-gate", action="store_true", help="enchaîne jusqu'au gate")

    g = sub.add_parser("gate", help="évalue le gate go/no-go")
    g.add_argument("run", nargs="?")
    g.add_argument("--json", action="store_true")

    rs = sub.add_parser("resume", help="réévalue le gate et met à jour le statut")
    rs.add_argument("run", nargs="?")

    o = sub.add_parser("objection", help="ajoute ou résout une objection")
    o.add_argument("run", nargs="?")
    o.add_argument("text", nargs="?")
    o.add_argument("--blocking", action="store_true")
    o.add_argument("--source", default="humain")
    o.add_argument("--category", default="general")
    o.add_argument("--criteria", default="")
    o.add_argument("--resolve", metavar="OBJ-ID")
    o.add_argument("--note", default="")

    f = sub.add_parser("finding", help="enregistre une vulnérabilité")
    f.add_argument("run", nargs="?")
    f.add_argument("severity", choices=["critical", "high", "medium", "low"])
    f.add_argument("text")
    f.add_argument("--source", default="humain")

    ex = sub.add_parser("exception", help="enregistre une exception de risque datée")
    ex.add_argument("run", nargs="?")
    ex.add_argument("finding_id")
    ex.add_argument("--reason", required=True)
    ex.add_argument("--until", required=True, help="date d'expiration YYYY-MM-DD")
    ex.add_argument("--by", default="humain")

    pa = sub.add_parser("patch", help="prépare le correctif (vérification requise ensuite)")
    pa.add_argument("run", nargs="?")

    pl = sub.add_parser("patch-llm", help="génère/valide et applique un diff contrôlé avec tests auto et rollback")
    pl.add_argument("run", nargs="?")
    pl.add_argument("--diff-file", default=None, help="fichier diff unifié externe (sinon demande au LLM)")
    pl.add_argument("--files", nargs="*", default=None, help="fichiers cibles à inclure dans le prompt LLM")
    pl.add_argument("--apply", action="store_true", help="applique réellement le diff (défaut : dry-run)")
    pl.add_argument("--allow-protected", action="store_true", help="autorise l'application sur branche protégée")
    pl.add_argument("--no-rollback", action="store_true", help="ne pas annuler le patch si pytest échoue")
    pl.add_argument("--json", action="store_true")

    v = sub.add_parser("verify", help="re-exécute tests et scans pour vérifier les correctifs")
    v.add_argument("run", nargs="?")

    ap = sub.add_parser("approve", help="enregistre l'approbation humaine (zones sensibles / tests actifs)")
    ap.add_argument("run", nargs="?")

    br = sub.add_parser("branch", help="crée une branche Git dédiée agent/<run_id>")
    br.add_argument("run", nargs="?")

    pr = sub.add_parser("pr-draft", help="génère runs/<id>/pr_body.md avec preuves")
    pr.add_argument("run", nargs="?")

    rel = sub.add_parser("release", help="génère release_note.md et met à jour CHANGELOG.md (gate GO requis)")
    rel.add_argument("run", nargs="?")
    rel.add_argument("--version", required=True, help="version sémantique X.Y.Z")
    rel.add_argument("--tag", action="store_true", help="crée un tag Git annoté vX.Y.Z")

    mf = sub.add_parser("manifest", help="génère le manifest SHA-256 des artefacts")
    mf.add_argument("run", nargs="?")

    ve = sub.add_parser("verify-evidence", help="vérifie l'intégrité SHA-256 des preuves")
    ve.add_argument("run", nargs="?")
    ve.add_argument("--json", action="store_true")

    sc_chk = sub.add_parser("scope-check", help="vérifie si une cible DAST/pentest est autorisée")
    sc_chk.add_argument("run", nargs="?")
    sc_chk.add_argument("target")

    sc = sub.add_parser("scanners", help="liste les scanners externes disponibles")
    sc.add_argument("--json", action="store_true")

    sub.add_parser("agents", help="liste les rôles et permissions")
    sub.add_parser("llm", help="affiche le backend LLM configuré")

    db = sub.add_parser("dashboard", help="lance le tableau de bord web lecture seule")
    db.add_argument("--host", default=None)
    db.add_argument("--port", type=int, default=None)

    t = sub.add_parser("tmux", help="rappelle la commande de session tmux")
    t.add_argument("run", nargs="?")

    arg = sub.add_parser("argus", help="ARGUS — veille et recherche R&D (onglets)")
    arg_sub = arg.add_subparsers(dest="argus_action", required=True)

    arg_tui = arg_sub.add_parser("tui", help="lance le HUD Textual interactif (ex: dans tmux)")
    arg_tui.add_argument("--root", default=None)

    arg_tabs = arg_sub.add_parser("tabs", help="liste les onglets/missions")
    arg_tabs.add_argument("--json", action="store_true")

    arg_open = arg_sub.add_parser("open", help="ouvre une nouvelle mission")
    arg_open.add_argument("question")
    arg_open.add_argument("--project", default="default")
    arg_open.add_argument("--deep", action="store_true")
    arg_open.add_argument("--watch", action="store_true", help="crée une mission de veille (watch)")

    arg_status = arg_sub.add_parser("status", help="affiche un onglet")
    arg_status.add_argument("mission_id")

    arg_step = arg_sub.add_parser("step", help="exécute une étape de la mission")
    arg_step.add_argument("mission_id")

    arg_watch = arg_sub.add_parser("watch", help="tick de la veille (watch)")
    arg_watch.add_argument("--mission", default=None)

    arg_bridge = arg_sub.add_parser("bridge", help="transforme une mission avec synthèse en run CERBÈRE")
    arg_bridge.add_argument("mission_id")
    arg_dee = arg_sub.add_parser("deepen", help="exécute la boucle deep (jusqu'à trouver)")
    arg_dee.add_argument("mission_id")

    arg_findings = arg_sub.add_parser("findings", help="liste les findings d'une mission")
    arg_findings.add_argument("mission_id")

    arg_github = arg_sub.add_parser("github", help="ARGUS - connecteur GitHub (lister/import)")
    gh_sub = arg_github.add_subparsers(dest="gh_action", required=True)

    gh_l = gh_sub.add_parser("list", help="liste les repos du compte")
    gi = gh_sub.add_parser("import", help="importe un repo (owner/repo) : crée des missions par module")
    gi.add_argument("slug")
    gi.add_argument("--project", default="default", help="id projet ARGUS (config/projects.yaml)")

    sb = sub.add_parser("sandbox", help="gère l'isolation conteneurisée des agents (podman/docker)")
    sb_sub = sb.add_subparsers(dest="sandbox_action", required=True)

    sb_st = sb_sub.add_parser("status", help="affiche l'état du moteur de conteneur et de l'image")
    sb_st.add_argument("--json", action="store_true")

    sb_b = sb_sub.add_parser("build", help="construit l'image durcie depuis Containerfile")
    sb_b.add_argument("--dry-run", action="store_true")
    sb_b.add_argument("--json", action="store_true")

    for act, desc in (
        ("plan", "affiche la commande conteneurisée durcie sans l'exécuter"),
        ("exec", "exécute une commande agent dans le sandbox conteneurisé"),
    ):
        sb_x = sb_sub.add_parser(act, help=desc)
        sb_x.add_argument("agent", help="rôle agent (ex: critic, sast_secrets, dev, patch, orchestrator)")
        sb_x.add_argument("--run", default=None, help="id du run pour journaliser et vérifier l'approbation")
        sb_x.add_argument("--allow-network", action="store_true", help="autorise explicitement le réseau bridge")
        sb_x.add_argument("--entrypoint", default=None, help="remplace l'entrypoint (ex: pytest)")
        sb_x.add_argument("--mount", choices=["ro", "rw"], default=None, help="force le mode de montage (jamais ro->rw)")
        if act == "exec":
            sb_x.add_argument("--dry-run", action="store_true")
        sb_x.add_argument("--json", action="store_true")
        sb_x.add_argument("cmd", nargs=argparse.REMAINDER, help="commande après -- (défaut : --help)")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    root = Path(args.root).resolve() if args.root else root_dir()
    dispatch = {
        "init": cmd_init,
        "new-run": cmd_new_run,
        "list": cmd_list,
        "status": cmd_status,
        "run": cmd_run,
        "gate": cmd_gate,
        "resume": cmd_resume,
        "objection": cmd_objection,
        "finding": cmd_finding,
        "exception": cmd_exception,
        "patch": cmd_patch,
        "patch-llm": cmd_patch_llm,
        "verify": cmd_verify,
        "approve": cmd_approve,
        "branch": cmd_branch,
        "pr-draft": cmd_pr_draft,
        "release": cmd_release,
        "manifest": cmd_manifest,
        "verify-evidence": cmd_verify_evidence,
        "scope-check": cmd_scope_check,
        "scanners": cmd_scanners,
        "agents": cmd_agents,
        "llm": cmd_llm,
        "dashboard": cmd_dashboard,
        "tmux": cmd_tmux,
        "sandbox": cmd_sandbox,
        "argus": cmd_argus,
    }
    try:
        return dispatch[args.command](args, root)
    except FileNotFoundError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
