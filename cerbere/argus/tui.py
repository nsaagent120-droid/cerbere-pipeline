"""HUD interactif ARGUS (Textual) — style "browser tabs" + HUD cyber.

Onglets = missions (Tabs). Panneaux :
- gauche : sources/indexés de l'onglet sélectionné
- centre : dossier / synthèse
- droite : findings + statut de la mission
- bas : journal d'événements (argus/events.log)

Navigation type nav :
Ctrl+T new | Ctrl+W close | Ctrl+Tab / Ctrl+Shift+Tab : onglet suivant/précédent
/ find | r refresh | q quit
"""

from __future__ import annotations

import datetime
from pathlib import Path

from textual.app import App
from textual.binding import Binding
from textual.widgets import Static, Tabs
from textual.containers import Horizontal

from ..config import root_dir
from .store import ArgusStore


class ArgusApp(App):
    CSS = """
    ArgusApp { height: 1fr; }
    #main { height: 1fr; }
    """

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

    # ---------- cycle de vie ----------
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

    def _switch_to(self, tab_id: str) -> None:
        if tab_id not in self.tab_ids:
            return
        self.selected = tab_id

    def action_new(self) -> None:
        from textual.prompt import Prompt

        question = Prompt.ask("Question de recherche", default="").strip()
        if not question:
            self.app.bell("question vide")
            return
        mission = self.store.create_mission(question, project_id="default")
        self.refresh_tabs()
        self.selected = mission["id"]

    def action_close(self) -> None:
        if not self.selected:
            return
        if self.selected in self.tab_ids:
            self.tab_ids.remove(self.selected)
        self.selected = self.tab_ids[0] if self.tab_ids else None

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

    # ---------- layout ----------
    def compose(self) -> ComposeResult:
        yield self._top_bar()
        yield self._tabs_widget()
        with self._main_container():
            yield self._left_panel()
            yield self._center_panel()
            yield self._right_panel()
        yield self._log_panel()

    def _top_bar(self) -> Static:
        store = self.store
        total_items = 0
        total_findings = 0
        if store:
            stats = store.stats()
            total_items = stats["items"]
            total_findings = stats["findings"]
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%S UTC")
        text = (
            f"ARGUS // R&D RADAR | onglets: {len(self.tab_ids)} | "
            f"sources: {total_items} | findings: {total_findings} | [{now}] [LIVE]"
        )
        return Static(text)

    def _tabs_widget(self) -> Tabs:
        ids = self.tab_ids or []
        return Tabs(*ids) if ids else Tabs()

    def _main_container(self):
        from textual.containers import Horizontal

        return Horizontal()

    def _left_panel(self) -> Static:
        store = self.store
        lines: list[str] = []
        if store and self.selected:
            for item in store.items_for(self.selected, limit=12):
                lines.append(f"{item['id']}  {(item.get('title') or '')[:70]}  r={item.get('relevance', 0):.2f}")
            for f in store.findings_for(self.selected)[:12]:
                lines.append(f"[{f['id']}] {(f.get('title') or '')[:70]}")
        return Static("\n".join(lines) or "_(aucun onglet)_\n")

    def _center_panel(self) -> Static:
        store = self.store
        if store and self.selected:
            synth = store.read_synthesis(self.selected)
            return Static(synth[:2000] if synth else "_(synthèse non générée)_")
        return Static("_(synthèse non générée)_\n")

    def _right_panel(self) -> Static:
        store = self.store
        lines: list[str] = []
        if store and self.selected:
            mission = store.load_mission(self.selected)
            lines.append(f"Mission: {mission['id']}")
            lines.append(f"Question : {mission['question']}")
            lines.append(f"Statut   : {mission['status']}")
            lines.append(f"Iteration: {mission.get('iteration', 0)}")
            for f in store.findings_for(self.selected)[:10]:
                lines.append(f"- {f['id']} [{f['kind']}] {f['title'][:50]}")
        return Static("\n".join(lines) or "_(aucun onglet)_\n")

    def _log_panel(self) -> Static:
        path = self.root / "argus" / "events.log"
        if path.exists():
            lines = path.read_text(encoding="utf-8").splitlines()
            return Static("\n".join(lines[-40:]))
        return Static("Aucun événement.")
