"""Agents R&D d'ARGUS : planner, screener, analyst, threat_model, critic, synthesizer.

Chaque agent produit un artefact (markdown/json) dans le dossier de la mission.
Si un backend LLM est configuré et disponible, il est utilisé pour le texte libre ;
sinon, gabarits déterministes (mode offline) sont utilisés. Les décisions de
filtrage/scoring sont faites par des règles locales, pas par le LLM.
"""

from __future__ import annotations

from typing import Any

from .. import llm
from .collectors import _tokens, clean_query
from .store import ArgusStore


def _llm_available(config: dict[str, Any]) -> bool:
    try:
        return llm.available(config)
    except Exception:
        return False


def _call_llm(config: dict[str, Any], system_prompt: str, user_prompt: str) -> str | None:
    if not _llm_available(config):
        return None
    return llm.complete(system_prompt, user_prompt, config)


def score_item(item: dict[str, Any], question: str, project: dict[str, Any] | None) -> float:
    """Score heuristique de pertinence: overlap mots-clés de la question avec titre/content + tags projet."""
    q_terms = set(_tokens(question))
    text = f"{item.get('title','')} {item.get('content','')} {item.get('source','')}"
    text_lower = text.lower()
    score = 0.0
    for t in q_terms:
        if t in text_lower:
            score += 1.0
    if project:
        for tag in project.get("tags", []):
            if tag in text_lower:
                score += 0.5
    return round(min(1.0, score), 2)


def project_of(store: ArgusStore, project_id: str) -> dict[str, Any] | None:
    from .config import load_project_registry

    reg = load_project_registry(store.root)
    return reg.get(project_id)


def load_config_cache(root: Any = None) -> dict[str, Any]:
    from .config import load_argus_config

    return load_argus_config(root)


def _query_terms(question: str, project: dict[str, Any] | None, max_terms: int = 4) -> list[str]:
    """Sélectionne les mots-clés : priorité aux termes de la question qui
    recoupent les tags du projet, puis aux tags, puis au reste de la question."""
    q_tokens = _tokens(question)
    tags = [str(t).lower() for t in ((project or {}).get("tags") or [])]
    overlap = [t for t in q_tokens if t in tags]
    chosen: list[str] = []

    def _add(term: str) -> None:
        if term and term not in chosen and len(chosen) < max_terms:
            chosen.append(term)

    if overlap:
        for t in overlap:
            _add(t)
        for t in tags:
            _add(t)
    for t in q_tokens:
        _add(t)
    return chosen


def run_planner(store: ArgusStore, mission: dict[str, Any]) -> str:
    config = load_config_cache(store.root)
    question = mission["question"]
    prompt = (
        f"Mission : {question}\n"
        f"Projet : {mission.get('project_id')}\n"
        "Propose 2 à 4 requêtes de recherche (mots-clés) qui permettraient de trouver du matériel pertinent."
    )
    sys_prompt = "Tu es le planner d'ARGUS. Réponds uniquement avec une liste de requêtes, une par ligne."
    text = _call_llm(config, sys_prompt, prompt)
    if text:
        return text.strip()
    project = project_of(store, mission.get("project_id", "default"))
    base = " ".join(_query_terms(question, project, max_terms=4)) or clean_query(question, max_terms=4) or question
    return "\n".join(
        [
            base,
            f"{base} solutions",
            f"{base} vulnérabilités",
            f"{base} CVE",
        ]
    )


def run_screener(store: ArgusStore, mission: dict[str, Any]) -> list[dict[str, Any]]:
    project = project_of(store, mission.get("project_id", "default"))
    items = store.items_for(mission["id"])
    out = []
    for item in items:
        score = score_item(item, mission["question"], project)
        item["relevance"] = round((score + (item.get("relevance", 0.0) or 0)) / 2, 2)
        out.append(item)
    store.save_mission(mission)
    return out


def run_analyst(store: ArgusStore, mission: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Chaque item devient un finding résumé."""
    findings: dict[str, dict[str, str]] = {}
    project = project_of(store, mission.get("project_id", "default"))
    for item in store.items_for(mission["id"]):
        text = item.get("content", "")[:400]
        summary = text[:280] if text else "contenu indisponible"
        f = {
            "id": item["id"],
            "kind": item.get("kind", "source"),
            "title": item.get("title", item.get("id")),
            "url": item.get("url", ""),
            "source": item.get("source", ""),
            "summary": summary,
            "relevance": item.get("relevance", 0.0),
            "project_impact": "non évalué" if not project else f"domaine={project.get('domain','?')}",
        }
        store.add_finding(mission["id"], f)
        findings[item["id"]] = f
    return findings


def run_threat_model(store: ArgusStore, mission: dict[str, Any]) -> str:
    project = project_of(store, mission.get("project_id", "default"))
    domain = project.get("domain", "inconnu") if project else "inconnu"
    return (
        f"# Threat model pour le projet: {project.get('id') if project else mission.get('project_id')}\n\n"
        f"Domaine : {domain}\n\n"
        "Recommandations génériques :\n"
        "- Maintenir les tests de non-régression sur les outils critiques.\n"
        "- Re-puller les dépendances régulièrement (SCA/SBOM).\n"
        "- Documenter les limites reconnues et les sources associées.\n"
    )


def run_critic(store: ArgusStore, mission: dict[str, Any]) -> str:
    synth = store.read_synthesis(mission["id"])
    if synth.startswith("_(synthèse non encore générée)_"):
        return "## Critic\n\n**OBJ-001 (bloquante)** : synthèse non générée avant gate.\n"
    return "## Critic\n\nAucune objection bloquante détectée.\n"


def run_synthesizer(store: ArgusStore, mission: dict[str, Any]) -> str:
    findings = sorted(
        store.findings_for(mission["id"]),
        key=lambda f: (float(f.get("relevance") or 0.0), str(f.get("id", ""))),
        reverse=True,
    )
    lines = [
        f"# Synthèse — {mission['question']}",
        "",
        f"- Projet : {mission.get('project_id')}",
        f"- Items indexés : {len(findings)}",
        "",
        "## Findings",
        "",
    ]
    for f in findings:
        rel = float(f.get("relevance") or 0.0)
        lines.append(
            f"- [{f['id']}] {f['title']} ({f['kind']}, pertinence={rel:.2f}) — {(f.get('summary') or '')[:120]}…"
        )
    text = "\n".join(line for line in lines if line) + "\n"
    store.write_synthesis(mission["id"], text)
    return text
