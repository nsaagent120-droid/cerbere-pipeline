"""Tableau de bord web lecture seule (Phase 2) branché sur runs/<id>/."""

from __future__ import annotations

import html
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from .config import load_config
from .gates import evaluate
from .state import Run, list_runs

SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")

STYLE = """
body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
a { color: #60a5fa; text-decoration: none; }
a:hover { text-decoration: underline; }
h1, h2, h3 { color: #f8fafc; margin-top: 0; }
.sub { color: #94a3b8; margin-bottom: 20px; font-size: 0.95rem; }
.card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #334155; vertical-align: top; }
th { color: #94a3b8; font-weight: 600; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; }
.go, .done, .verified, .ok { background: #14532d; color: #86efac; }
.nogo, .blocked, .critical, .high, .error { background: #7f1d1d; color: #fca5a5; }
.running, .patched, .medium, .warning { background: #78350f; color: #fde68a; }
.low, .skipped, .info, .exception { background: #1e3a5f; color: #93c5fd; }
pre { background: #0b1120; border: 1px solid #334155; border-radius: 6px; padding: 12px; overflow-x: auto; font-size: 0.85rem; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 16px; }
.metric { background: #0b1120; border: 1px solid #334155; border-radius: 6px; padding: 12px; }
.metric .label { color: #94a3b8; font-size: 0.8rem; }
.metric .val { font-size: 1.4rem; font-weight: 700; margin-top: 4px; }
"""


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def _page(title: str, body: str) -> bytes:
    doc = (
        "<!DOCTYPE html><html lang='fr'><head><meta charset='utf-8'>"
        f"<title>{_esc(title)} — CERBÈRE</title>"
        f"<style>{STYLE}</style></head><body>"
        "<h1>CERBÈRE</h1>"
        "<div class='sub'>Tableau de bord lecture seule — « Trois têtes, une seule porte : construire, remettre en question, sécuriser. »</div>"
        f"{body}</body></html>"
    )
    return doc.encode("utf-8")


def _badge(label: str, cls: str) -> str:
    safe_cls = re.sub(r"[^a-z]", "", cls.lower()) or "info"
    return f"<span class='badge {safe_cls}'>{_esc(label)}</span>"


def render_index(root: Path) -> bytes:
    config = load_config(root)
    runs = list_runs(root)
    rows = []
    go_count = 0
    blocked_count = 0
    for data in runs:
        run = Run(root, data)
        gate = evaluate(run, config)
        if gate["decision"] == "GO":
            go_count += 1
        else:
            blocked_count += 1
        gate_cls = "go" if gate["decision"] == "GO" else "nogo"
        status_cls = data.get("status", "running")
        rid = _esc(data["id"])
        rows.append(
            "<tr>"
            f"<td><a href='/runs/{rid}'>{rid}</a></td>"
            f"<td>{_esc(data.get('task', ''))}</td>"
            f"<td>{_badge(data.get('status', '?'), status_cls)}</td>"
            f"<td>{_badge(gate['decision'], gate_cls)}</td>"
            f"<td>{_esc(data.get('stage', '?'))}</td>"
            f"<td>{len(data.get('findings', []))}</td>"
            f"<td>{len(data.get('objections', []))}</td>"
            "</tr>"
        )
    metrics = (
        "<div class='grid'>"
        f"<div class='metric'><div class='label'>Runs enregistrés</div><div class='val'>{len(runs)}</div></div>"
        f"<div class='metric'><div class='label'>Gates GO</div><div class='val'>{go_count}</div></div>"
        f"<div class='metric'><div class='label'>Gates NO-GO</div><div class='val'>{blocked_count}</div></div>"
        "</div>"
    )
    table = (
        "<div class='card'><h2>Historique des runs</h2><table>"
        "<thead><tr><th>Run</th><th>Tâche</th><th>Statut</th><th>Gate</th><th>Étape</th><th>Findings</th><th>Objections</th></tr></thead>"
        f"<tbody>{''.join(rows) if rows else '<tr><td colspan=7>Aucun run enregistré.</td></tr>'}</tbody>"
        "</table></div>"
    )
    return _page("Dashboard", metrics + table)


def render_run(root: Path, run_id: str) -> bytes:
    run = Run.load(root, run_id)
    config = load_config(root)
    gate = evaluate(run, config)
    d = run.data
    gate_cls = "go" if gate["decision"] == "GO" else "nogo"

    blockers_html = "".join(f"<li>{_esc(b)}</li>" for b in gate["blockers"]) or "<li>Aucun bloquant.</li>"
    warnings_html = "".join(f"<li>{_esc(w)}</li>" for w in gate["warnings"])

    obj_rows = "".join(
        "<tr>"
        f"<td>{_esc(o['id'])}</td>"
        f"<td>{_badge('blocking' if o.get('blocking') else 'info', 'high' if o.get('blocking') else 'info')}</td>"
        f"<td>{_badge('résolue' if o.get('resolved') else 'ouverte', 'ok' if o.get('resolved') else 'warning')}</td>"
        f"<td>{_esc(o.get('text', ''))}</td>"
        f"<td>{_esc(o.get('resolution_note', ''))}</td>"
        "</tr>"
        for o in d.get("objections", [])
    )

    find_rows = "".join(
        "<tr>"
        f"<td>{_esc(f['id'])}</td>"
        f"<td>{_badge(f.get('severity', 'low'), f.get('severity', 'low'))}</td>"
        f"<td>{_badge(f.get('status', 'open'), f.get('status', 'open'))}</td>"
        f"<td>{_esc(f.get('source', ''))}</td>"
        f"<td>{_esc(f.get('text', ''))}</td>"
        f"<td>{_esc(f.get('sla', '—'))}</td>"
        "</tr>"
        for f in d.get("findings", [])
    )

    scanner_rows = "".join(
        "<tr>"
        f"<td>{_esc(name)}</td>"
        f"<td>{_badge(info.get('status', '?'), info.get('status', 'skipped'))}</td>"
        f"<td>{_esc(info.get('detail', ''))}</td>"
        "</tr>"
        for name, info in sorted(d.get("scanners", {}).items())
    )

    art_links = "".join(
        f"<li><a href='/runs/{_esc(run_id)}/artifacts/{_esc(name)}'>{_esc(name)}</a></li>"
        for name in d.get("evidence", [])
        if SAFE_NAME.match(name)
    )

    body = (
        f"<p><a href='/'>← Retour aux runs</a></p>"
        f"<div class='card'><h2>{_esc(d['id'])}</h2>"
        f"<p><strong>Tâche :</strong> {_esc(d.get('task', ''))}</p>"
        f"<p><strong>Statut :</strong> {_badge(d.get('status', '?'), d.get('status', 'running'))} "
        f"<strong>Gate :</strong> {_badge(gate['decision'], gate_cls)} "
        f"<strong>Tests :</strong> {_esc(d.get('tests_passed'))} "
        f"<strong>Branche :</strong> {_esc(d.get('git_branch') or 'non définie')}</p>"
        f"<h3>Bloquants</h3><ul>{blockers_html}</ul>"
        + (f"<h3>Avertissements</h3><ul>{warnings_html}</ul>" if warnings_html else "")
        + "</div>"
        "<div class='card'><h2>Objections (Critic)</h2><table>"
        "<thead><tr><th>ID</th><th>Criticité</th><th>État</th><th>Objection</th><th>Résolution</th></tr></thead>"
        f"<tbody>{obj_rows or '<tr><td colspan=5>Aucune objection.</td></tr>'}</tbody></table></div>"
        "<div class='card'><h2>Findings sécurité</h2><table>"
        "<thead><tr><th>ID</th><th>Sévérité</th><th>Statut</th><th>Source</th><th>Description</th><th>SLA</th></tr></thead>"
        f"<tbody>{find_rows or '<tr><td colspan=6>Aucun finding.</td></tr>'}</tbody></table></div>"
        "<div class='card'><h2>Scanners</h2><table>"
        "<thead><tr><th>Outil</th><th>Statut</th><th>Détail</th></tr></thead>"
        f"<tbody>{scanner_rows or '<tr><td colspan=3>Aucun scanner enregistré.</td></tr>'}</tbody></table></div>"
        f"<div class='card'><h2>Artefacts de preuve</h2><ul>{art_links or '<li>Aucun artefact.</li>'}</ul></div>"
    )
    return _page(run_id, body)


def make_handler(root: Path) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, payload: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        def do_HEAD(self) -> None:  # noqa: N802
            self.do_GET()

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = unquote(parsed.path)

            if path == "/":
                self._send(200, render_index(root), "text/html; charset=utf-8")
                return

            if path == "/api/runs":
                cfg = load_config(root)
                items = []
                for data in list_runs(root):
                    gate = evaluate(Run(root, data), cfg)
                    items.append({"id": data["id"], "task": data.get("task"), "status": data.get("status"), "stage": data.get("stage"), "gate": gate["decision"]})
                self._send(200, json.dumps(items, ensure_ascii=False, indent=2).encode("utf-8"), "application/json; charset=utf-8")
                return

            parts = [p for p in path.split("/") if p]
            if len(parts) == 3 and parts[0] == "api" and parts[1] == "runs":
                try:
                    run = Run.load(root, parts[2])
                    gate = evaluate(run, load_config(root))
                    payload = {"run": run.data, "gate": gate}
                    self._send(200, json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"), "application/json; charset=utf-8")
                except FileNotFoundError:
                    self._send(404, b'{"error":"run not found"}', "application/json; charset=utf-8")
                return

            if len(parts) == 2 and parts[0] == "runs":
                try:
                    self._send(200, render_run(root, parts[1]), "text/html; charset=utf-8")
                except FileNotFoundError:
                    self._send(404, _page("404", "<div class='card'>Run introuvable.</div>"), "text/html; charset=utf-8")
                return

            if len(parts) == 4 and parts[0] == "runs" and parts[2] == "artifacts":
                run_id, filename = parts[1], parts[3]
                if not SAFE_NAME.match(filename):
                    self._send(400, _page("400", "<div class='card'>Nom d'artefact invalide.</div>"), "text/html; charset=utf-8")
                    return
                try:
                    run = Run.load(root, run_id)
                except FileNotFoundError:
                    self._send(404, _page("404", "<div class='card'>Run introuvable.</div>"), "text/html; charset=utf-8")
                    return
                base_dir = run.directory.resolve()
                target = (base_dir / filename).resolve()
                if target.parent != base_dir or not target.is_file():
                    self._send(404, _page("404", "<div class='card'>Artefact introuvable.</div>"), "text/html; charset=utf-8")
                    return
                content = target.read_text(encoding="utf-8", errors="replace")
                body = (
                    f"<p><a href='/runs/{_esc(run_id)}'>← Retour au run {_esc(run_id)}</a></p>"
                    f"<div class='card'><h2>{_esc(filename)}</h2><pre>{_esc(content)}</pre></div>"
                )
                self._send(200, _page(filename, body), "text/html; charset=utf-8")
                return

            self._send(404, _page("404", "<div class='card'>Page introuvable.</div>"), "text/html; charset=utf-8")

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    return Handler


def serve(root: Path, host: str = "127.0.0.1", port: int = 8787) -> None:
    server = ThreadingHTTPServer((host, port), make_handler(root))
    print(f"CERBÈRE dashboard (lecture seule) : http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt du dashboard.")
    finally:
        server.server_close()
