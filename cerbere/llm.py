"""Abstraction LLM : offline (déterministe), local (Ollama) ou API compatible OpenAI.

Aucun appel réseau en mode offline. Les secrets sont masqués avant tout envoi externe.
"""

from __future__ import annotations

import os
import re
from typing import Any

import requests

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("openai_key", re.compile(r"sk-[A-Za-z0-9_-]{16,}")),
    ("github_token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}")),
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{16,}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("nvidia_api_key", re.compile(r"nvapi-[A-Za-z0-9_-]{20,}")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    (
        "assignation_secrete",
        re.compile(
            r"(?i)\b(password|passwd|token|secret|api_key)\s*[:=]\s*['\"]?"
            r"(?!\[REDACTED\]|<[^>]+>|xxx+|change.?me|os\.environ|getenv|example)([^\s'\"]{8,})"
        ),
    ),
]


def detect_secrets(text: str) -> list[str]:
    """Retourne les noms de motifs de secrets trouvés dans text."""
    return sorted({name for name, pat in SECRET_PATTERNS if pat.search(text)})


def detect_secrets_with_lines(text: str) -> list[dict[str, Any]]:
    """Retourne les détections avec numéro de ligne et extrait masqué."""
    findings: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for name, pat in SECRET_PATTERNS:
            if pat.search(line):
                findings.append(
                    {
                        "pattern": name,
                        "line": lineno,
                        "snippet": redact(line).strip()[:120],
                    }
                )
    return findings


def redact(text: str) -> str:
    """Masque les secrets avant tout appel à un modèle externe ou écriture de rapport."""
    out = text
    for _, pat in SECRET_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


def provider_info(config: dict[str, Any]) -> dict[str, Any]:
    """Retourne les métadonnées non sensibles du backend LLM configuré."""
    llm = config.get("llm", {})
    provider = llm.get("provider", "offline")
    if provider == "local":
        model = llm.get("local_model", "qwen2.5:7b")
    elif provider == "api":
        model = llm.get("api_model", "gpt-4o-mini")
    else:
        model = "deterministic-template"
    return {"provider": provider, "model": model, "available": available(config)}


def available(config: dict[str, Any]) -> bool:
    """Vérifie qu'un backend LLM externe est réellement utilisable."""
    llm = config.get("llm", {})
    provider = llm.get("provider", "offline")
    if provider == "offline":
        return True
    if provider == "api":
        return bool(os.environ.get(llm.get("token_env", "CERBERE_LLM_TOKEN")))
    if provider == "local":
        try:
            local_url = llm.get("local_url", "http://localhost:11434").rstrip("/")
            resp = requests.get(f"{local_url}/api/tags", timeout=2)
            return resp.ok
        except requests.RequestException:
            return False
    return False


def route_provider(
    config: dict[str, Any],
    *,
    sensitive: bool = False,
    has_secrets: bool = False,
) -> dict[str, Any]:
    """Routage hybride : interdit l'envoi vers une API externe si la tâche est sensible."""
    llm = config.get("llm", {})
    configured = llm.get("provider", "offline")
    if configured == "api" and (sensitive or has_secrets):
        reason = "zone sensible ou secret détecté : envoi API externe bloqué"
        local_cfg = {
            **config,
            "llm": {
                "local_url": "http://localhost:11434",
                "local_model": "qwen2.5:7b",
                **llm,
                "provider": "local",
            },
        }
        if available(local_cfg):
            return {
                "provider": "local",
                "model": llm.get("local_model", "qwen2.5:7b"),
                "downgraded": True,
                "reason": reason,
            }
        return {
            "provider": "offline",
            "model": "deterministic-template",
            "downgraded": True,
            "reason": f"{reason} (Ollama indisponible -> offline)",
        }

    info = provider_info(config)
    return {
        "provider": info["provider"],
        "model": info["model"],
        "downgraded": False,
        "reason": "",
    }


def complete(
    system_prompt: str,
    user_prompt: str,
    config: dict[str, Any],
    *,
    allow_external: bool = True,
) -> str | None:
    """Appelle le backend configuré. Retourne None si indisponible (fallback offline)."""
    llm = config.get("llm", {})
    provider = llm.get("provider", "offline")
    if provider == "offline":
        return None
    if provider == "api" and not allow_external:
        return None

    safe_prompt = redact(user_prompt)
    try:
        if provider == "local":
            local_url = llm.get("local_url", "http://localhost:11434").rstrip("/")
            resp = requests.post(
                f"{local_url}/api/generate",
                json={
                    "model": llm.get("local_model", "qwen2.5:7b"),
                    "system": system_prompt,
                    "prompt": safe_prompt,
                    "stream": False,
                },
                timeout=llm.get("timeout", 20),
            )
            resp.raise_for_status()
            return resp.json().get("response")

        if provider == "api":
            token = os.environ.get(llm.get("token_env", "CERBERE_LLM_TOKEN"))
            if not token:
                return None
            payload: dict[str, Any] = {
                "model": llm.get("api_model", "gpt-4o-mini"),
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": safe_prompt},
                ],
                "max_tokens": llm.get("max_tokens", 1024),
                "temperature": llm.get("temperature", 0.2),
            }
            # Paramètres optionnels (ex: chat_template_kwargs pour NVIDIA nemotron)
            for key in ("chat_template_kwargs", "extra_body", "top_p"):
                if key in llm:
                    payload[key] = llm[key]
            resp = requests.post(
                f"{llm['api_url'].rstrip('/')}/chat/completions",
                headers={"Authorization": f"Bearer {token}"},
                json=payload,
                timeout=llm.get("timeout", 60),
            )
            resp.raise_for_status()
            msg = resp.json()["choices"][0]["message"]
            content = msg.get("content")
            if not content:
                # Certains modèles reasoning renvoient la réponse dans reasoning_content
                content = msg.get("reasoning_content")
            return content
    except (requests.RequestException, KeyError, IndexError, ValueError):
        return None
    return None
