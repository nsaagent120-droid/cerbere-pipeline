"""Collecteurs de sources pour ARGUS.

Chaque collecteur implémente `search(query, limit) -> list[dict]`.
Champs attendus: id, kind (source|paper|advisory|vuln), title, url, source, published, content, relevance.

Mode démo: un collecteur 'fixture' renvoie des sources statiques pour tester sans réseau.
Les requêtes en langage naturel sont nettoyées (mots-clés) avant d'être envoyées aux API.
"""

from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from typing import Any

STOPWORDS = {
    # français
    "les", "des", "une", "pour", "dans", "avec", "sur", "par", "pas", "que", "qui", "quoi",
    "est", "sont", "être", "avoir", "mais", "donc", "car", "ces", "cet", "cette", "nous",
    "vous", "ils", "elles", "comment", "pourquoi", "quand", "améliorer", "ameliorer",
    "faire", "faut", "tout", "tous", "toute", "toutes", "plus", "moins", "sans", "aux",
    "leur", "leurs", "notre", "nos", "vos", "son", "ses", "mon", "mes", "ton", "tes",
    "entre", "comme", "aussi", "peut", "peu", "très", "tres", "bien", "bon", "bonne",
    # anglais
    "the", "and", "for", "with", "from", "that", "this", "these", "those", "into", "how",
    "what", "why", "when", "where", "which", "who", "are", "was", "were", "will", "can",
    "could", "should", "would", "about", "your", "our", "their", "best", "better", "tool",
    "using", "use", "used", "via", "per", "than", "then", "also", "more", "most", "not",
    "module", "modules", "depot", "dépôt", "contexte", "context", "project", "projet",
    "ameliorer", "améliorer", "dans", "avec", "pour", "sur", "les", "des", "une", "du",
    "dun", "dun", "this", "from", "achieve", "help", "make", "build", "best", "way",
}


def _tokens(text: str) -> list[str]:
    """Tokenise en mots-clés (minuscules, sans ponctuation), dédupliqués."""
    raw = re.findall(r"[a-zA-ZÀ-ÿ0-9]+", (text or "").lower())
    out: list[str] = []
    seen: set[str] = set()
    for tok in raw:
        if len(tok) < 3 or tok in STOPWORDS or tok in seen:
            continue
        seen.add(tok)
        out.append(tok)
    return out


def clean_query(query: str, max_terms: int = 6) -> str:
    """Transforme une question en mots-clés exploitables par les API."""
    tokens = _tokens(query)
    return " ".join(tokens[:max_terms])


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
    {
        "id": "SRC-005",
        "kind": "paper",
        "title": "The State of SBOM Tools: A Comparative Analysis",
        "url": "https://example.org/papers/sbom-tools",
        "source": "arxiv",
        "published": "2025-11-10",
        "content": "Comparaison des outils SBOM, génération CycloneDX JSON, détection des dépendances et intégration CI/CD.",
        "relevance": 0.0,
    },
    {
        "id": "SRC-006",
        "kind": "source",
        "title": "CycloneDX specification 1.5 et bonnes pratiques SBOM",
        "url": "https://cyclonedx.org/docs/1.5/json/",
        "source": "spec",
        "published": "2025-06-01",
        "content": "Format CycloneDX JSON : métadonnées, composants, dépendances, vulnérabilités. Recommandations pour générer un SBOM fiable.",
        "relevance": 0.0,
    },
    {
        "id": "SRC-007",
        "kind": "advisory",
        "title": "OSV : vulnérabilités des composants SBOM et dépendances",
        "url": "https://osv.dev/",
        "source": "osv",
        "published": "2025-09-15",
        "content": "Corréler les composants d'un SBOM avec OSV pour identifier les vulnérabilités connues des dépendances.",
        "relevance": 0.0,
    },
]


class FixtureAdapter:
    id = "fixture"

    def search(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        terms = set(_tokens(query))
        out: list[dict[str, Any]] = []
        for item in FIXTURE_SOURCES:
            haystack = set(_tokens(f"{item['title']} {item['content']} {item.get('source', '')}"))
            overlap = terms & haystack
            if overlap:
                score = round(min(1.0, 0.35 + 0.15 * len(overlap)), 2)
                out.append({**item, "relevance": score})
        out.sort(key=lambda x: x.get("relevance", 0.0), reverse=True)
        return out[:limit]


class ArxivAdapter:
    id = "arxiv"

    def search(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        clean = clean_query(query) or query.strip()
        if not clean:
            return []
        q = urllib.parse.quote_plus(clean)
        url = f"https://export.arxiv.org/api/query?search_query=all:{q}&max_results={limit}"
        html = _get_text(url, timeout=8.0)
        if not html:
            return []
        out: list[dict[str, Any]] = []
        for m in re.finditer(r"<entry>(.*?)</entry>", html, re.S):
            block = m.group(1)
            title_m = re.search(r"<title>(.*?)</title>", block, re.S)
            link_m = re.search(r"<link[^>]*href=\"(.*?)\"", block)
            link = link_m.group(1) if link_m else ""
            if not link:
                continue
            title = re.sub("<.*?>", "", title_m.group(1)) if title_m else "Paper arxiv"
            summary_m = re.search(r"<summary>(.*?)</summary>", block, re.S)
            raw_content = summary_m.group(1) if summary_m else block
            content = re.sub(r"\s+", " ", re.sub(r"<.*?>", " ", raw_content)).strip()
            out.append(
                {
                    "id": link,
                    "kind": "paper",
                    "title": re.sub(r"\s+", " ", title).strip(),
                    "url": link,
                    "source": "arxiv",
                    "published": None,
                    "content": content[:300],
                    "relevance": 0.0,
                }
            )
        return out[:limit]


class OsvAdapter:
    id = "osv"

    def search(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        tokens = _tokens(query)
        if not tokens:
            return []
        # OSV attend un nom de paquet + écosystème ; on tente le premier mot-clé
        # comme paquet PyPI (best-effort, silencieux en cas d'échec réseau).
        payload = {"package": {"ecosystem": "PyPI", "name": tokens[0]}}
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
                    "url": v.get("html_url", "") or f"https://osv.dev/vulnerability/{v.get('id', '')}",
                    "source": "osv",
                    "published": None,
                    "content": json.dumps(v)[:500],
                    "relevance": 0.0,
                }
            )
        return out[:limit]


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
