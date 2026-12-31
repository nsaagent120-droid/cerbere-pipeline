"""Tests de la couche ARGUS (mode offline/fixtures)."""

from __future__ import annotations

import json

import pytest

from cerbere.argus.config import root_dir
from cerbere.argus.store import ArgusStore
from cerbere.argus import engine


@pytest.fixture()
def root(tmp_path):
    return tmp_path / "proj"


def _setup(root):
    from cerbere.argus.config import load_argus_config, load_project_registry
    from pathlib import Path

    base = root_dir()
    for name in ("cerbere.yaml", "argus.yaml", "projects.yaml"):
        src = base / "config" / name
        dst = root / "config"
        dst.mkdir(parents=True, exist_ok=True)
        (dst / name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    return root


def test_store_crud_and_search(root):
    _setup(root)
    store = ArgusStore(root)
    m = store.create_mission("Qu'est-ce que le carver pour données perdues?", project_id="default")
    # ajoute deux items manuellement
    store.add_item(m["id"], {
        "id": "SRC-001", "kind": "paper", "title": "Defragmentation filesystem",
        "url": "https://example.org/1", "source": "arxiv", "content": "fragmentation volumes perdus",
        "relevance": 0.0,
    })
    store.add_item(m["id"], {
        "id": "SRC-002", "kind": "advisory", "title": "CVE carver",
        "url": "https://example.org/2", "source": "nvd", "content": "carve patterns",
        "relevance": 0.0,
    })
    items = store.items_for(m["id"])
    assert len(items) == 2
    found = store.search("carver volumes")
    assert len(found) >= 1


def test_execute_mission_offline(root):
    _setup(root)
    store = ArgusStore(root)
    m = store.create_mission("Qu'est-ce que le carver pour données perdues?", project_id="default")
    result = engine.execute_mission(store, m["id"])
    assert result["status"] == "done"
    # la mission doit avoir des items (via fixture) et une synthèse
    items = store.items_for(m["id"])
    assert len(items) > 0, "doit indexer au moins un item (fixture adapter)"
    assert (store.mission_dir(m["id"]) / "synthesis.md").exists()


def test_bridge_creates_run(root):
    _setup(root)
    store = ArgusStore(root)
    m = store.create_mission("Qu'est-ce que le carver pour données perdues?", project_id="default")
    engine.execute_mission(store, m["id"])
    from cerbere.argus.bridge import bridge_mission

    result = bridge_mission(store, m["id"])
    assert result["run"].run_id
    assert (result["run"].directory / "argus_synthesis.md").exists()


def test_watch_tick_uses_fixture(root):
    _setup(root)
    store = ArgusStore(root)
    m = store.create_mission("veille recovery", project_id="default", kind="watch")
    m["status"] = "open"
    store.save_mission(m)
    from cerbere.argus.engine import watch_tick

    info = watch_tick(store, m["id"])
    assert info["total"] >= 1
    # deuxième tick ne doit rien ajouter (dédup)
    info2 = watch_tick(store, m["id"])
    assert info2["added"] == 0
    # tous les items sont liés à la mission watch
    assert len(store.items_for(m["id"])) >= 1


def test_argus_tui_launches(tmp_path):
    """Le HUD Textual s'instancie sans erreur avec les données de démo."""
    _setup(tmp_path)
    from cerbere.argus.tui import ArgusApp

    store = ArgusStore(tmp_path)
    store.create_mission("Qu'est-ce que le carver pour données perdues?", project_id="default")

    async def run_test():
        app = ArgusApp(root=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()

    import asyncio

    asyncio.run(run_test())
    assert True


def test_run_deep_adds_sources(root):
    _setup(root)
    store = ArgusStore(root)
    m = store.create_mission("Qu'est-ce que le carver pour données perdues?", project_id="default")
    engine.execute_mission(store, m["id"])
    before = len(store.items_for(m["id"]))
    result = engine.run_deep(store, m["id"])
    assert result["iterations"] >= 1
    after = len(store.items_for(m["id"]))
    assert after > before, "run_deep doit indexer de nouvelles sources via les requêtes de raffinement"
    # synthesis doit exister
    assert (store.mission_dir(m["id"]) / "synthesis.md").exists()


def test_execute_mission_auto_bridge_crea_run(root):
    """Après execute_mission, la mission doit avoir un cerbere_run_id
    (bridge automatique) car la synthèse a été générée."""
    _setup(root)
    store = ArgusStore(root)
    m = store.create_mission("Qu'est-ce que le carver pour données perdues?", project_id="default")
    result = engine.execute_mission(store, m["id"])
    assert result["status"] == "done"
    # la mission doit référencer le run créé par le bridge
    run_id = store.load_mission(m["id"])["cerbere_run_id"]
    assert run_id
    from cerbere.state import Run

    run = Run.load(root, run_id)
    assert (run.directory / "argus_synthesis.md").exists()


def test_github_connect_extract_modules():
    from cerbere.argus.github_connect import extract_modules

    paths = [
        "README.md",
        "src/main.py",
        "src/util.py",
        "pyproject.toml",
        "tests/test_a.py",
        "docs/guide.md",
    ]
    mods = extract_modules(paths)
    assert any(m["path"] == "src" for m in mods)
    assert any(m["path"] == "tests" for m in mods)
    assert any(m["path"] == "docs" for m in mods)
    assert not any(m["path"] in {"README.md"} for m in mods)


def test_github_connect_import_repo_creates_missions(monkeypatch, tmp_path):
    _setup(tmp_path)
    from cerbere.argus import github_connect
    from cerbere.argus.store import ArgusStore

    sample_paths = [
        "src/main.py",
        "src/util.py",
        "pyproject.toml",
        "README.md",
        "docs/guide.md",
    ]
    monkeypatch.setattr(github_connect, "repo_files", lambda slug: sample_paths)

    store = ArgusStore(tmp_path)
    result = github_connect.import_repo(store, "owner/repo")
    assert len(result["missions"]) >= 1
    for m in result["missions"]:
        assert m["mission_id"]
        # la mission doit exister
        assert store.load_mission(m["mission_id"]) is not None
