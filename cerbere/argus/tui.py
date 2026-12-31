"""HUD interactif ARGUS (Textual) — style "browser tabs" + HUD cyber.

Onglets = missions (tabs). Panneaux : sources/indexés, dossier/synthèse,
statut des agents, journal d'événements. Navigation clavier type nav:
Ctrl+T new, Ctrl+W close, Ctrl+Tab / number select, / find, R refresh.
"""

from __future__ import annotations

from pathlib import Path

from textual.app import App
from textual.binding import Binding
from textual.widgets import Static

from ..config import root_dir
from .store import ArgusStore


class ArgusApp(App):
    CSS = "ArgusApp { height: 1fr; }"

    BINDINGS = [
        Binding("ctrl+t", "new", "nouvelle onglet"),
        Binding("ctrl+w", "close", "fermer onglet"),
        Binding("ctrl+tab", "next_tab", "onglet suivant"),
        Binding("ctrl+shift+tab", "prev_tab", "onglet précédent"),
        Binding("/", "find", "rechercher"),
        Binding("r", "refresh", "rafraîchir"),
        Binding("q", "quit", "quitter"),
    ]

    def __init__(self, root: Path | None = None):
        super().__init__()
        self.root = root or root_dir()
        self.store: ArgusStore | None = None
        self.tab_ids: list[str] = []
        self.selected: str | None = None

    def on_mount(self) -> None:
        self.store = ArgusStore(self.root)
        self.refresh_tabs()

    # ---------- onglets ----------
    def refresh_tabs(self) -> None:
        missions = self.store.list_missions()
        ids = [m["id"] for m in missions]
        self.tab_ids = ids
        if not self.tab_ids or self.selected not in self.tab_ids:
            self.selected = self.tab_ids[0] if self.tab_ids else None

    def action_new(self) -> None:
        from textual.prompt import Prompt

        question = Prompt.ask("Question de recherche", default="").strip()
        if not question:
            self.app.bell("question vide")
            return
        mission = self.store.create_mission(question, project_id="default")
        self.refresh_tabs()
        self.selected = mission["id"]

    def action_next_tab(self) -> None:
        if not self.tab_ids:
            return
        idx = (self.tab_ids.index(self.selected) + 1) % max(1, len(self.tab_ids))
        self.selected = self.tab_ids[idx]

    def action_prev_tab(self) -> None:
        if not self.tab_ids:
            return
        idx = max(0, (self.tab_ids.index(self.selected) - 1) % len(self.tab_ids)) if self.selected else 0
        self.selected = self.tab_ids[idx]

    # ---------- panneaux ----------
    def compose(self):
        yield Static(self._top_bar())
        for tab in self.tab_ids:
            yield Static(self._panel(tab))
        yield Static(self._log_panel())

    def _top_bar(self) -> str:
        missions = len(self.tab_ids)
        return f" CERBÈRE·ARGUS // R&D RADAR | onglets: {missions}"

    def _panel(self, tab_id: str) -> str:
        store = self.store
        lines: list[str] = [f"=== Mission {tab_id} ==="]
        if store:
            for item in store.items_for(tab_id, limit=10):
                lines.append(f"[{item['id']}] {item.get('title', '')[:70]} r={item.get('relevance', 0):.2f}")
            for f in store.findings_for(tab_id)[:10]:
                lines.append(f"[{f['id']}] {f['title'][:70]}")
            synth = store.read_synthesis(tab_id)
            if synth != "_(synthèse non générée)_":
                lines.append("--- Synthèse ---")
                lines.append(synth[:400])
        return "\n".join(lines) or "_(aucun onglet)_\n"

    def _log_panel(self) -> str:
        path = self.root / "argus" / "events.log"
        if path.exists():
            lines = path.read_text(encoding="utf-8").splitlines()
            return "\n".join(lines[-30:])
        return ""
