"""État persistant d'un run : runs/<id>/state.json + events.log."""

from __future__ import annotations

import json
import os
import re
import tempfile
import uuid
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def today_iso() -> str:
    return date.today().isoformat()


def runs_dir(root: Path) -> Path:
    return root / "runs"


def make_run_id(task: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", task.lower()).strip("-")[:32] or "tache"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"{stamp}-{slug}-{uuid.uuid4().hex[:4]}"


def list_runs(root: Path) -> list[dict[str, Any]]:
    """Retourne les résumés de tous les runs valides, du plus récent au plus ancien."""
    base = runs_dir(root)
    if not base.exists():
        return []
    out: list[dict[str, Any]] = []
    for entry in sorted(base.iterdir(), key=lambda p: p.name, reverse=True):
        state_file = entry / "state.json"
        if not entry.is_dir() or not state_file.is_file():
            continue
        try:
            with state_file.open("r", encoding="utf-8") as fh:
                out.append(json.load(fh))
        except (OSError, json.JSONDecodeError):
            continue
    return out


class Run:
    def __init__(self, root: Path, data: dict[str, Any]):
        self.root = root
        self.data = data

    @property
    def run_id(self) -> str:
        return self.data["id"]

    @property
    def directory(self) -> Path:
        return runs_dir(self.root) / self.run_id

    @classmethod
    def create(cls, root: Path, task: str) -> Run:
        rid = make_run_id(task)
        d = runs_dir(root) / rid
        d.mkdir(parents=True, exist_ok=True)
        (d / "events.log").touch()
        data: dict[str, Any] = {
            "id": rid,
            "created_at": now(),
            "task": task,
            "stage": "plan",
            "cursor": 0,
            "status": "running",
            "agents": {},
            "objections": [],
            "findings": [],
            "evidence": [],
            "tests_passed": None,
            "secrets_detected": [],
            "sensitive_paths": [],
            "changed_files": [],
            "git_branch": None,
            "git_commit": None,
            "scanners": {},
            "llm_meta": {},
            "human_approved": False,
            "history": [],
        }
        run = cls(root, data)
        run.save()
        run.log("run créé", "orchestrateur")
        return run

    @classmethod
    def load(cls, root: Path, run_id: str) -> Run:
        if not run_id or "/" in run_id or "\\" in run_id or ".." in run_id:
            raise FileNotFoundError(f"Identifiant de run invalide : {run_id}")
        path = runs_dir(root) / run_id / "state.json"
        if not path.is_file():
            raise FileNotFoundError(f"Run inconnu : {run_id}")
        with path.open("r", encoding="utf-8") as fh:
            return cls(root, json.load(fh))

    @classmethod
    def latest(cls, root: Path) -> Run:
        base = runs_dir(root)
        if not base.exists():
            raise FileNotFoundError("Aucun run. Lancez d'abord : python -m cerbere new-run '<tâche>'")
        ids = sorted(p.name for p in base.iterdir() if p.is_dir() and (p / "state.json").exists())
        if not ids:
            raise FileNotFoundError("Aucun run valide.")
        return cls.load(root, ids[-1])

    def save(self) -> None:
        self.data["updated_at"] = now()
        self.directory.mkdir(parents=True, exist_ok=True)
        target = self.directory / "state.json"
        fd, tmp_name = tempfile.mkstemp(prefix=".state-", suffix=".tmp", dir=str(self.directory))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh, ensure_ascii=False, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, target)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def log(self, message: str, source: str = "orchestrateur") -> None:
        line = f"[{now()}] [{source}] {message}\n"
        with (self.directory / "events.log").open("a", encoding="utf-8") as fh:
            fh.write(line)

    def transition(self, stage: str, note: str, source: str = "orchestrateur") -> None:
        previous = self.data["stage"]
        self.data["stage"] = stage
        self.data.setdefault("history", []).append(
            {"ts": now(), "from": previous, "to": stage, "note": note}
        )
        self.log(f"{previous} -> {stage} : {note}", source)
        self.save()

    def add_objection(
        self,
        text: str,
        source: str = "critic",
        blocking: bool = False,
        category: str = "general",
        criteria: str = "",
    ) -> dict[str, Any]:
        obj = {
            "id": f"OBJ-{len(self.data['objections']) + 1:03d}",
            "source": source,
            "category": category,
            "text": text.strip(),
            "criteria": criteria.strip(),
            "blocking": blocking,
            "resolved": False,
            "resolution_note": "",
            "resolved_at": None,
            "resolved_by": None,
            "created_at": now(),
        }
        self.data["objections"].append(obj)
        self.log(f"objection {obj['id']} ({'bloquante' if blocking else 'info'}) : {obj['text']}", source)
        self.save()
        return obj

    def resolve_objection(self, obj_id: str, note: str = "", resolved_by: str = "humain") -> bool:
        for obj in self.data["objections"]:
            if obj["id"].upper() == obj_id.upper():
                obj["resolved"] = True
                obj["resolution_note"] = note.strip()
                obj["resolved_at"] = now()
                obj["resolved_by"] = resolved_by
                suffix = f" ({note.strip()})" if note.strip() else ""
                self.log(f"objection résolue : {obj['id']}{suffix}", resolved_by)
                self.save()
                return True
        return False

    def add_finding(
        self,
        severity: str,
        text: str,
        source: str = "sec",
        status: str = "open",
        *,
        rule_id: str = "",
        file: str = "",
        line: int | None = None,
        fingerprint: str = "",
        cvss: float | None = None,
        exposure: str = "unknown",
        sla: str = "",
    ) -> dict[str, Any]:
        sev = severity.lower()
        if fingerprint:
            for existing in self.data["findings"]:
                if existing.get("fingerprint") == fingerprint:
                    existing["last_seen"] = now()
                    if existing.get("status") == "verified" and status == "open":
                        existing["status"] = "open"
                        self.log(f"finding réouvert {existing['id']} [{sev}] : {text}", source)
                    self.save()
                    return existing

        finding = {
            "id": f"VULN-{len(self.data['findings']) + 1:03d}",
            "severity": sev,
            "text": text,
            "source": source,
            "status": status,
            "rule_id": rule_id,
            "file": file,
            "line": line,
            "fingerprint": fingerprint,
            "cvss": cvss,
            "exposure": exposure,
            "sla": sla,
            "created_at": now(),
            "last_seen": now(),
        }
        self.data["findings"].append(finding)
        self.log(f"finding {finding['id']} [{sev}] : {text}", source)
        self.save()
        return finding

    def record_exception(
        self, finding_id: str, reason: str, expires_at: str, approved_by: str = "humain"
    ) -> dict[str, Any]:
        try:
            exp_date = date.fromisoformat(expires_at)
        except ValueError as exc:
            raise ValueError(f"Date d'expiration invalide (attendu YYYY-MM-DD) : {expires_at}") from exc
        if exp_date < date.today():
            raise ValueError(f"Date d'expiration déjà passée : {expires_at}")
        if not reason.strip():
            raise ValueError("Une justification est obligatoire pour une exception de risque.")

        for finding in self.data["findings"]:
            if finding["id"].upper() == finding_id.upper():
                finding["status"] = "exception"
                finding["exception"] = {
                    "reason": reason.strip(),
                    "expires_at": exp_date.isoformat(),
                    "approved_by": approved_by,
                    "created_at": now(),
                }
                self.log(
                    f"exception datée sur {finding['id']} jusqu'au {exp_date.isoformat()} : {reason.strip()}",
                    approved_by,
                )
                self.save()
                return finding
        raise KeyError(f"Finding introuvable : {finding_id}")

    def set_agent(self, role: str, artifact: str, note: str) -> None:
        self.data.setdefault("agents", {})[role] = {
            "status": "done",
            "artifact": artifact,
            "note": note,
            "ts": now(),
        }
        evidence = self.data.setdefault("evidence", [])
        if artifact not in evidence:
            evidence.append(artifact)
        self.log(f"{role} -> {artifact} : {note}", role)
        self.save()

    def write_artifact(self, filename: str, content: str) -> Path:
        path = self.directory / filename
        path.write_text(content.rstrip() + "\n", encoding="utf-8")
        return path
