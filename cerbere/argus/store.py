"""Persistance des missions/onglets ARGUS + index SQLite FTS5.

Chaque mission = un onglet reprenable, stocké sous argus/missions/<id>/.
L'index global assure la déduplication et la recherche plein texte.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import root_dir


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def make_mission_id(title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:28] or "mission"
    return f"{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{slug}-{uuid.uuid4().hex[:4]}"


class ArgusStore:
    def __init__(self, root: Path | None = None):
        self.root = root or root_dir()
        self.base = self.root / "argus"
        self.missions_dir = self.base / "missions"
        self.index_path = self.base / "index.sqlite"
        self.base.mkdir(parents=True, exist_ok=True)
        self.missions_dir.mkdir(parents=True, exist_ok=True)
        (self.base / "events.log").touch()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.index_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            self._migrate_items_schema(conn)
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS items (
                    id TEXT NOT NULL,
                    mission_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    url TEXT NOT NULL,
                    source TEXT NOT NULL,
                    published TEXT,
                    relevance REAL DEFAULT 0,
                    raw_path TEXT,
                    content TEXT,
                    hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (mission_id, id),
                    UNIQUE (mission_id, hash)
                );
                CREATE INDEX IF NOT EXISTS idx_items_mission ON items(mission_id);
                CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(
                    title, content, url, source,
                    id UNINDEXED, mission_id UNINDEXED, kind UNINDEXED
                );
                CREATE TABLE IF NOT EXISTS seen (
                    hash TEXT PRIMARY KEY,
                    first_seen TEXT NOT NULL,
                    source TEXT NOT NULL,
                    url TEXT NOT NULL
                );
                """
            )

    def _migrate_items_schema(self, conn: sqlite3.Connection) -> None:
        """Migration : ancien schéma (id PRIMARY KEY, hash UNIQUE global) ->
        clé composite (mission_id, id) pour partager une source entre missions."""
        try:
            rows = conn.execute("PRAGMA table_info(items)").fetchall()
        except sqlite3.Error:
            return
        if not rows:
            return
        pk = [r["name"] for r in rows if r["pk"]]
        if pk == ["id"]:
            conn.executescript(
                """
                DROP INDEX IF EXISTS idx_items_mission;
                ALTER TABLE items RENAME TO items_legacy;
                CREATE TABLE items (
                    id TEXT NOT NULL,
                    mission_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    url TEXT NOT NULL,
                    source TEXT NOT NULL,
                    published TEXT,
                    relevance REAL DEFAULT 0,
                    raw_path TEXT,
                    content TEXT,
                    hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (mission_id, id),
                    UNIQUE (mission_id, hash)
                );
                INSERT OR IGNORE INTO items
                    (id, mission_id, kind, title, url, source, published, relevance,
                     raw_path, content, hash, created_at)
                    SELECT id, mission_id, kind, title, url, source, published, relevance,
                           raw_path, content, hash, created_at
                    FROM items_legacy;
                DROP TABLE items_legacy;
                """
            )

    # ---------- missions (onglets) ----------
    def mission_dir(self, mission_id: str) -> Path:
        return self.missions_dir / mission_id

    def create_mission(
        self,
        question: str,
        project_id: str = "default",
        kind: str = "research",
        max_iterations: int = 3,
        max_sources: int = 12,
    ) -> dict[str, Any]:
        mid = make_mission_id(question)
        d = self.mission_dir(mid)
        for sub in ("sources", "findings"):
            (d / sub).mkdir(parents=True, exist_ok=True)
        (d / "events.log").touch()
        mission = {
            "id": mid,
            "question": question,
            "project_id": project_id,
            "kind": kind,  # research | deep | watch
            "status": "open",
            "iteration": 0,
            "budget": {"max_iterations": max_iterations, "max_sources": max_sources},
            "agents": {},
            "created_at": now(),
            "updated_at": now(),
            "last_tick": None,
            "synthesis": None,
            "objections": [],
        }
        self.save_mission(mission)
        self.log(mid, "orchestrateur", f"onglet créé [{kind}] projet={project_id} : {question}")
        return mission

    def save_mission(self, mission: dict[str, Any]) -> None:
        mission["updated_at"] = now()
        (self.mission_dir(mission["id"]) / "mission.json").write_text(
            json.dumps(mission, ensure_ascii=False, indent=2), encoding="utf-8"
        )

    def load_mission(self, mission_id: str) -> dict[str, Any]:
        path = self.mission_dir(mission_id) / "mission.json"
        if not path.exists():
            raise FileNotFoundError(f"Mission introuvable : {mission_id}")
        return json.loads(path.read_text(encoding="utf-8"))

    def list_missions(self) -> list[dict[str, Any]]:
        out = []
        for d in sorted(self.missions_dir.iterdir()):
            path = d / "mission.json"
            if d.is_dir() and path.exists():
                out.append(json.loads(path.read_text(encoding="utf-8")))
        return out

    def log(self, mission_id: str, source: str, message: str) -> None:
        line = f"[{now()}] [{source}] {message}\n"
        (self.mission_dir(mission_id) / "events.log").open("a", encoding="utf-8").write(line)
        with (self.base / "events.log").open("a", encoding="utf-8") as fh:
            fh.write(f"[{mission_id}] {line}")

    # ---------- items (sources indexées) ----------
    def add_item(self, mission_id: str, item: dict[str, Any]) -> bool:
        """Ajoute une source dans l'index. Retourne False si déjà vue (dédup)."""
        raw = f"{item.get('url', '')}|{item.get('title', '')}|{item.get('content', '')}"
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        item_id = item.get("id") or f"SRC-{digest[:8]}"
        with self._connect() as conn:
            try:
                cur = conn.execute(
                    """INSERT OR IGNORE INTO items
                       (id, mission_id, kind, title, url, source, published, relevance,
                        raw_path, content, hash, created_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        item_id, mission_id, item.get("kind", "source"), item.get("title", ""),
                        item.get("url", ""), item.get("source", "unknown"), item.get("published"),
                        float(item.get("relevance", 0.0)), item.get("raw_path"), item.get("content", ""),
                        digest, now(),
                    ),
                )
                if cur.rowcount == 0:
                    return False
                conn.execute(
                    """INSERT INTO items_fts
                       (title, content, url, source, id, mission_id, kind)
                       VALUES (?,?,?,?,?,?,?)""",
                    (
                        item.get("title", ""), item.get("content", ""), item.get("url", ""),
                        item.get("source", "unknown"), item_id, mission_id, item.get("kind", "source"),
                    ),
                )
                conn.execute(
                    "INSERT OR IGNORE INTO seen (hash, first_seen, source, url) VALUES (?,?,?,?)",
                    (digest, now(), item.get("source", "unknown"), item.get("url", "")),
                )
                return True
            except sqlite3.IntegrityError:
                return False

    def items_for(self, mission_id: str, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM items WHERE mission_id=? ORDER BY created_at DESC LIMIT ?",
                (mission_id, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def search(self, query: str, limit: int = 30) -> list[dict[str, Any]]:
        safe = re.sub(r"[^\w\sàâçéèêëîïôùûüÿœ-]", " ", query, flags=re.UNICODE).strip()
        if not safe:
            return []
        terms = " OR ".join(f'"{t}"*' for t in safe.split()[:8])
        with self._connect() as conn:
            try:
                rows = conn.execute(
                    "SELECT * FROM items_fts WHERE items_fts MATCH ? ORDER BY rank LIMIT ?",
                    (terms, limit),
                ).fetchall()
            except sqlite3.OperationalError:
                return []
        return [dict(r) for r in rows]

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            n_items = conn.execute("SELECT COUNT(*) FROM items").fetchone()[0]
            n_seen = conn.execute("SELECT COUNT(*) FROM seen").fetchone()[0]
        missions = self.list_missions()
        return {
            "missions": len(missions),
            "active": sum(1 for m in missions if m["status"] in {"open", "running"}),
            "watch": sum(1 for m in missions if m["kind"] == "watch"),
            "items": n_items,
            "seen": n_seen,
            "findings": sum(len(self.findings_for(m["id"])) for m in missions),
        }

    # ---------- findings ----------
    def add_finding(self, mission_id: str, finding: dict[str, Any]) -> dict[str, Any]:
        fid = finding.get("id") or f"F-{len(self.findings_for(mission_id)) + 1:03d}"
        f = {**finding, "id": fid, "created_at": now()}
        safe_id = re.sub(r"[^A-Za-z0-9_.-]", "_", fid)
        path = self.mission_dir(mission_id) / "findings" / f"{safe_id}.json"
        path.write_text(json.dumps(f, ensure_ascii=False, indent=2), encoding="utf-8")
        self.log(mission_id, "analyst", f"{fid} [{f.get('kind','?')}] {f.get('title','')}")
        return f

    def findings_for(self, mission_id: str) -> list[dict[str, Any]]:
        d = self.mission_dir(mission_id) / "findings"
        if not d.exists():
            return []
        return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(d.glob("*.json"))]

    def write_synthesis(self, mission_id: str, content: str) -> Path:
        path = self.mission_dir(mission_id) / "synthesis.md"
        path.write_text(content.rstrip() + "\n", encoding="utf-8")
        return path

    def read_synthesis(self, mission_id: str) -> str:
        path = self.mission_dir(mission_id) / "synthesis.md"
        return path.read_text(encoding="utf-8") if path.exists() else "_(synthèse non encore générée)_"
