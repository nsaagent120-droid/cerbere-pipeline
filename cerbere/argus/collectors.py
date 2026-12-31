"""Collecteurs de sources pour ARGUS.

Chaque collecteur implémente `search(query, limit) -> list[dict]`.
Champs attendus: id, kind (source|paper|advisory|vuln), title, url, source, published, content, relevance.

Mode démo: un collecteur 'fixture' renvoie des sources statiques pour tester sans réseau.
"""

from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from typing import Any


def _get_text(url: str, timeout: float = 6.0) -> str | None:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except Exception:
        return None


FIXTURE_SOURCES: list[dict[str, Any]] = [
    {
        "id": "SRC-001",
        "kind": "paper",
        "title": "Defragmentation filesystem : état de l'art",
        "url": "https://example.org/papers/defrag-state-art",
        "source": "arxiv",
        "published": "2026-01-01",
        "content": "Le défragmentation est un point faible des systèmes de fichiers modernes. Méthodes classiques échouent sur les volumes fragmentés récents. Projet de recherche: améliorer les outils de recovery.",
        "relevance": 0.0,
    },
    {
        "id": "SRC-002",
        "kind": "advisory",
        "title": "CVE-2026-1234 : buffer overflow in file carve tool",
        "url": "https://nvd.nist.gov/vuln/CVE-2026-1234",
        "source": "nvd",
        "published": "2026-02-02",
        "content": "Un buffer overflow peut être exploité pour corromper la table des clusters. Pertinent pour notre projet de recovery.",
        "relevance": 0.0,
    },
    {
        "id": "SRC-003",
        "kind": "paper",
        "title": "Reverse engineering embedded firmware: state of the art",
        "url": "https://example.org/papers/fw-re",
        "source": "arxiv",
        "published": "2026-01-15",
        "content": "L'analyse statique/dynamique d'équipements embarqués est difficile. Les techniques de RE offrent des angles pour améliorer nos outils.",
        "relevance": 0.0,
    },
    {
        "id": "SRC-004",
        "kind": "source",
        "title": "Article blog : nouvelles approches de carve pour données perdues",
        "url": "https://blog.example.org/carve-new",
        "source": "blog",
        "published": "2026-03-01",
        "content": "Le carving par signatures et patterns réduit le bruit sur les volumes fragmentés. Suggestion pour notre projet de recovery.",
        "relevance": 0.0,
    },
]


class FixtureAdapter:
    id = "fixture"

    def search(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        q = query.lower()
        out: list[dict[str, Any]] = []
        for item in FIXTURE_SOURCES:
            if any(t in q for t in item["title"].lower().split()[:3]) or q in item["content"].lower():
                out.append({**item, "relevance": 0.5})
        return out[:limit]


class ArxivAdapter:
    id = "arxiv"

    def search(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        url = f"http://export.arxiv.org/api/query?search_query={urllib.parse.quote(query)}&max_results={limit}"
        html = _get_text(url)
        if not html:
            return []
        out: list[dict[str, Any]] = []
        for m in re.finditer(r"<entry>(.*?)</entry>", html, re.S):
            block = m.group(1)
            title_m = re.search(r"<title>(.*?)</title>", block, re.S)
            link_m = re.search(r"<link[^>]*href=\"(.*?)\"", block)
            out.append(
                {
                    "id": link_m.group(1) if link_m else "arxiv?",
                    "kind": "paper",
                    "title": re.sub("<.*?>", "", title_m.group(1)) if title_m else "Paper arxiv",
                    "url": link_m.group(1) if link_m else "",
                    "source": "arxiv",
                    "published": "2026" if len(out) == 0 else None,
                    "content": re.sub(r"\s+", " ", block)[:300],
                    "relevance": 0.0,
                }
            )
        return out[:limit]


class OsvAdapter:
    id = "osv"

    def search(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        import json
        import urllib.request

        payload = {"package": {"ecosystem": "unknown", "name": re.sub(r"\s+", "-", query)}}
        req = urllib.request.Request(
            "https://api.osv.dev/v1/query",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=6) as resp:
                data = json.loads(resp.read().decode())
        except Exception:
            return []
        out: list[dict[str, Any]] = []
        for v in data.get("vulns", [])[:limit]:
            out.append(
                {
                    "id": v.get("id", "OSV-?"),
                    "kind": "advisory",
                    "title": v.get("summary", "Vuln OSV"),
                    "url": v.get("html_url", ""),
                    "source": "osv",
                    "published": None,
                    "content": json.dumps(v)[:500],
                    "relevance": 0.0,
                }
            )
        return out




def active_adapters(config: dict[str, Any]) -> list[Any]:
    out: list[Any] = []
    if config.get("collectors", {}).get("fixture"):
        out.append(ADAPTERS["fixture"])
    if config.get("collectors", {}).get("arxiv"):
        out.append(ADAPTERS["arxiv"])
    if config.get("collectors", {}).get("osv"):
        out.append(ADAPTERS["osv"])
    return out


def search_all(query: str, limit: int = 5, config: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Regroupe les résultats de tous les adaptateurs actifs, puis déduplique par url."""
    cfg = config or {}
    seen: dict[str, dict[str, Any]] = {}
    for adapter in active_adapters(cfg):
        try:
            for item in adapter.search(query, limit=limit):
                if item.get("url") and item["url"] not in seen:
                    seen[item["url"]] = item
        except Exception:
            continue
    return list(seen.values())[:limit]


ADAPTERS: dict[str, Any] = {}


def register_adapter(adapter: Any) -> None:
    ADAPTERS[adapter.id] = adapter


register_adapter(FixtureAdapter())
register_adapter(ArxivAdapter())
register_adapter(OsvAdapter())
