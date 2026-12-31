"""Agents R&D d'ARGUS : planner, screener, analyst, threat_model, critic, synthesizer.

Chaque agent produit un artefact (markdown/json) dans le dossier de la mission.
Si un backend LLM est configuré et disponible, il est utilisé pour le texte libre ;
sinon, gabarits déterministes (mode offline) sont utilisés. Les décisions de
filtrage/scoring sont faites par des règles locales, pas par le LLM.
"""

from __future__ import annotations

from typing import Any

from .. import llm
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
    q_terms = {t for t in question.lower().replace(":", " ").replace("?", " ").split() if len(t) > 3}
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

    reg = load_project_registry()
    return reg.get(project_id)


def load_config_cache() -> dict[str, Any]:
    from .config import load_argus_config

    return load_argus_config()


def run_planner(store: ArgusStore, mission: dict[str, Any]) -> str:
    config = load_config_cache()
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
    return "\n".join([question, question + " état de l'art", question + " CVE", question + " solutions"])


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
    findings = store.findings_for(mission["id"])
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
        lines.append(f"- [{f['id']}] {f['title']} ({f['kind']}) — {(f.get('summary') or '')[:120]}…")
    text = "\n".join([l for l in lines if l]) + "\n"
    store.write_synthesis(mission["id"], text)
    return text
