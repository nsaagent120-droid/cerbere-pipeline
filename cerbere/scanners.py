"""Scanners locaux déterministes, wrappers d'outils externes, SARIF 2.1.0 et CycloneDX 1.5."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import shutil
import subprocess
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import llm

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
DEFAULT_SKIP_DIRS = {"runs", ".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "node_modules", "dist", "build"}
TEXT_SUFFIXES = {".py", ".yaml", ".yml", ".json", ".md", ".sh", ".html", ".js", ".ts", ".toml", ".env"}

EXTERNAL_TOOLS = ("gitleaks", "semgrep", "trivy", "syft", "osv-scanner", "ruff")

RULE_DEFS: dict[str, dict[str, str]] = {
    "cerbere.secret": {
        "name": "HardcodedSecret",
        "severity": "high",
        "level": "error",
        "description": "Motif de secret potentiel détecté dans un fichier du workspace.",
    },
    "cerbere.py.eval": {
        "name": "DangerousEval",
        "severity": "high",
        "level": "error",
        "description": "Utilisation d'eval() ou exec() pouvant mener à une exécution de code.",
    },
    "cerbere.py.pickle": {
        "name": "UnsafePickle",
        "severity": "high",
        "level": "error",
        "description": "Désérialisation pickle non sécurisée sur des données potentiellement non fiables.",
    },
    "cerbere.py.shell_true": {
        "name": "SubprocessShellTrue",
        "severity": "medium",
        "level": "warning",
        "description": "Appel subprocess avec shell=True exposant à une injection de commandes.",
    },
    "cerbere.py.yaml_load": {
        "name": "UnsafeYamlLoad",
        "severity": "high",
        "level": "error",
        "description": "yaml.load() sans SafeLoader permet potentiellement l'instanciation d'objets arbitraires.",
    },
    "cerbere.py.weak_hash": {
        "name": "WeakHashAlgorithm",
        "severity": "low",
        "level": "note",
        "description": "Utilisation de MD5/SHA-1 (faibles pour la sécurité cryptographique).",
    },
}


def available_scanners() -> dict[str, str | None]:
    """Retourne la présence des scanners externes connus dans le PATH."""
    return {tool: shutil.which(tool) for tool in EXTERNAL_TOOLS}


def _is_excluded(rel: str, exclude_paths: list[str]) -> bool:
    norm = rel.replace("\\", "/").lstrip("./")
    for ex in exclude_paths:
        clean = ex.replace("\\", "/").lstrip("./").rstrip("/")
        if norm == clean or norm.startswith(clean + "/"):
            return True
    return False


def _fingerprint(rule_id: str, rel: str, line: int | None, detail: str) -> str:
    raw = f"{rule_id}|{rel}|{line or 0}|{detail}".encode()
    return hashlib.sha256(raw).hexdigest()[:16]


def scan_python_ast(text: str, rel: str) -> list[dict[str, Any]]:
    """Analyse AST légère pour détecter des motifs Python risqués (zéro dépendance)."""
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        return []

    hits: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1)

        if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            hits.append(
                {
                    "rule_id": "cerbere.py.eval",
                    "severity": "high",
                    "file": rel,
                    "line": lineno,
                    "message": f"Appel risqué à {node.func.id}() détecté dans {rel}:{lineno}",
                    "fingerprint": _fingerprint("cerbere.py.eval", rel, lineno, node.func.id),
                }
            )
            continue

        if isinstance(node.func, ast.Attribute):
            owner = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            attr = node.func.attr

            if owner == "pickle" and attr in {"load", "loads"}:
                hits.append(
                    {
                        "rule_id": "cerbere.py.pickle",
                        "severity": "high",
                        "file": rel,
                        "line": lineno,
                        "message": f"Désérialisation unsafe pickle.{attr}() dans {rel}:{lineno}",
                        "fingerprint": _fingerprint("cerbere.py.pickle", rel, lineno, attr),
                    }
                )
            elif owner == "subprocess" and attr in {"run", "Popen", "call", "check_call", "check_output"}:
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        hits.append(
                            {
                                "rule_id": "cerbere.py.shell_true",
                                "severity": "medium",
                                "file": rel,
                                "line": lineno,
                                "message": f"subprocess.{attr}(..., shell=True) dans {rel}:{lineno}",
                                "fingerprint": _fingerprint("cerbere.py.shell_true", rel, lineno, attr),
                            }
                        )
            elif owner == "yaml" and attr == "load":
                has_safe_loader = any(
                    kw.arg == "Loader"
                    and isinstance(kw.value, ast.Attribute | ast.Name)
                    and "Safe" in (kw.value.attr if isinstance(kw.value, ast.Attribute) else kw.value.id)
                    for kw in node.keywords
                )
                if not has_safe_loader:
                    hits.append(
                        {
                            "rule_id": "cerbere.py.yaml_load",
                            "severity": "high",
                            "file": rel,
                            "line": lineno,
                            "message": f"yaml.load() sans SafeLoader dans {rel}:{lineno}",
                            "fingerprint": _fingerprint("cerbere.py.yaml_load", rel, lineno, attr),
                        }
                    )
            elif owner == "hashlib" and attr in {"md5", "sha1"}:
                hits.append(
                    {
                        "rule_id": "cerbere.py.weak_hash",
                        "severity": "low",
                        "file": rel,
                        "line": lineno,
                        "message": f"Algorithme de hachage faible hashlib.{attr}() dans {rel}:{lineno}",
                        "fingerprint": _fingerprint("cerbere.py.weak_hash", rel, lineno, attr),
                    }
                )
    return hits


def scan_workspace_local(root: Path, exclude_paths: list[str]) -> tuple[list[dict[str, Any]], list[str]]:
    """Scan local déterministe : secrets (avec lignes masquées) + motifs Python AST."""
    hits: list[dict[str, Any]] = []
    secret_patterns: set[str] = set()

    for path in sorted(root.rglob("*")):
        if not path.is_file() or any(part in DEFAULT_SKIP_DIRS for part in path.parts):
            continue
        rel = str(path.relative_to(root))
        if _is_excluded(rel, exclude_paths):
            continue
        if path.suffix not in TEXT_SUFFIXES and path.name != ".env":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue

        for sec in llm.detect_secrets_with_lines(text):
            secret_patterns.add(sec["pattern"])
            hits.append(
                {
                    "rule_id": "cerbere.secret",
                    "severity": "high",
                    "pattern": sec["pattern"],
                    "file": rel,
                    "line": sec["line"],
                    "message": f"Motif sensible ({sec['pattern']}) dans {rel}:{sec['line']} : {sec['snippet']}",
                    "fingerprint": _fingerprint("cerbere.secret", rel, sec["line"], sec["pattern"]),
                }
            )

        if path.suffix == ".py":
            hits.extend(scan_python_ast(text, rel))

    return hits, sorted(secret_patterns)


def build_sarif(
    hits: list[dict[str, Any]],
    tool_name: str = "cerbere.sast_secrets",
    tool_version: str = "1.1.0",
) -> dict[str, Any]:
    """Construit un rapport SARIF 2.1.0 conforme (importable en GitHub Security tab)."""
    used_rules = sorted({h.get("rule_id", "cerbere.secret") for h in hits})
    rules_meta = []
    for rid in used_rules:
        info = RULE_DEFS.get(rid, {"name": rid, "level": "warning", "description": rid})
        rules_meta.append(
            {
                "id": rid,
                "name": info["name"],
                "shortDescription": {"text": info["description"]},
                "defaultConfiguration": {"level": info["level"]},
            }
        )

    sarif_results = []
    for h in hits:
        rid = h.get("rule_id", "cerbere.secret")
        level = RULE_DEFS.get(rid, {}).get("level", "warning")
        sarif_results.append(
            {
                "ruleId": rid,
                "level": level,
                "message": {"text": h["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": h.get("file", "")},
                            "region": {"startLine": h.get("line") or 1},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": h.get("fingerprint", "")},
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": "https://github.com/cerbere-pipeline",
                        "rules": rules_meta,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def _parse_req_spec(line: str) -> tuple[str, str]:
    clean = line.split("#", 1)[0].strip()
    if not clean or clean.startswith("-"):
        return "", ""
    m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<)?\s*([^\s;,]*)", clean)
    if not m:
        return clean, "unspecified"
    return m.group(1), m.group(2) or "unspecified"


def _purl(ecosystem: str, name: str, version: str) -> str:
    ver_suffix = f"@{version}" if version and version != "unspecified" else ""
    if ecosystem == "pypi":
        return f"pkg:pypi/{name.lower()}{ver_suffix}"
    if ecosystem == "npm":
        return f"pkg:npm/{name}{ver_suffix}"
    return f"pkg:generic/{name}{ver_suffix}"


def collect_components_local(root: Path) -> list[dict[str, Any]]:
    """Collecte les dépendances Python (requirements.txt, pyproject.toml) et Node (package.json)."""
    seen: dict[tuple[str, str], dict[str, Any]] = {}

    def add(ecosystem: str, name: str, version: str, source: str) -> None:
        if not name:
            return
        key = (ecosystem, name.lower())
        if key not in seen or (seen[key]["version"] == "unspecified" and version != "unspecified"):
            seen[key] = {
                "type": "library",
                "bom-ref": f"{ecosystem}:{name.lower()}",
                "name": name,
                "version": version or "unspecified",
                "purl": _purl(ecosystem, name, version or "unspecified"),
                "properties": [
                    {"name": "cerbere:ecosystem", "value": ecosystem},
                    {"name": "cerbere:source", "value": source},
                ],
            }

    req = root / "requirements.txt"
    if req.is_file():
        for line in req.read_text(encoding="utf-8").splitlines():
            name, version = _parse_req_spec(line)
            if name:
                add("pypi", name, version, "requirements.txt")

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            for dep in data.get("project", {}).get("dependencies", []):
                name, version = _parse_req_spec(dep)
                if name:
                    add("pypi", name, version, "pyproject.toml")
            for group_deps in data.get("project", {}).get("optional-dependencies", {}).values():
                for dep in group_deps:
                    name, version = _parse_req_spec(dep)
                    if name:
                        add("pypi", name, version, "pyproject.toml")
        except (OSError, tomllib.TOMLDecodeError):
            pass

    pkg_json = root / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            for section in ("dependencies", "devDependencies"):
                for name, version in (data.get(section) or {}).items():
                    add("npm", name, str(version), f"package.json:{section}")
        except (OSError, json.JSONDecodeError):
            pass

    return sorted(seen.values(), key=lambda c: c["bom-ref"])


def build_cyclonedx(components: list[dict[str, Any]], project_name: str = "cerbere") -> dict[str, Any]:
    """Construit un inventaire SBOM au format CycloneDX 1.5 JSON."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": [{"vendor": "cerbere", "name": "cerbere.sca_sbom", "version": "1.1.0"}],
            "component": {"type": "application", "name": project_name},
        },
        "components": components,
    }


def run_semgrep_offline(root: Path, rules_path: Path | None = None, exclude_paths: list[str] | None = None, timeout: int = 30) -> dict[str, Any]:
    """Lance Semgrep en mode strictement offline avec règles locales."""
    binary = shutil.which("semgrep")
    if not binary:
        return {"tool": "semgrep", "status": "skipped", "detail": "non installé"}
    cfg_file = rules_path or (root / "config" / "semgrep.yml")
    if not cfg_file.is_file():
        return {"tool": "semgrep", "status": "skipped", "detail": "règles locales config/semgrep.yml absentes"}
    cmd = [binary, "--config", str(cfg_file), "--metrics=off", "--disable-version-check", "--json", "--quiet"]
    for ex in exclude_paths or []:
        cmd.extend(["--exclude", ex.rstrip("/")])
    cmd.append(str(root))
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        json_start = proc.stdout.find("{")
        if json_start == -1:
            return {"tool": "semgrep", "status": "error", "detail": (proc.stderr or proc.stdout).strip()[:200]}
        data = json.loads(proc.stdout[json_start:])
        sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
        findings: list[dict[str, Any]] = []
        for item in data.get("results") or []:
            extra = item.get("extra") or {}
            sev = sev_map.get(str(extra.get("severity", "WARNING")).upper(), "medium")
            path_str = item.get("path", "")
            try:
                rel = str(Path(path_str).resolve().relative_to(root.resolve()))
            except ValueError:
                rel = path_str
            line = (item.get("start") or {}).get("line", 1)
            rid = item.get("check_id", "semgrep.rule")
            msg = extra.get("message", rid)
            findings.append(
                {
                    "rule_id": rid,
                    "severity": sev,
                    "file": rel,
                    "line": line,
                    "message": f"Semgrep ({rid}) dans {rel}:{line} : {msg}",
                    "fingerprint": _fingerprint("semgrep", rel, line, rid),
                }
            )
        return {"tool": "semgrep", "status": "ok", "findings": findings}
    except subprocess.TimeoutExpired:
        return {"tool": "semgrep", "status": "skipped", "detail": f"timeout après {timeout}s"}
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {"tool": "semgrep", "status": "error", "detail": str(exc)[:200]}


def run_osv_offline(root: Path, timeout: int = 30) -> dict[str, Any]:
    """Lance osv-scanner uniquement s'il dispose déjà d'une base locale offline."""
    binary = shutil.which("osv-scanner")
    if not binary:
        return {"tool": "osv-scanner", "status": "skipped", "detail": "non installé"}
    try:
        proc = subprocess.run(
            [binary, "scan", "source", "--offline", "--format", "json", str(root)],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if not proc.stdout.strip().startswith("{"):
            detail = (proc.stderr or proc.stdout).strip()[:200]
            return {"tool": "osv-scanner", "status": "skipped", "detail": detail or "base offline absente"}
        data = json.loads(proc.stdout)
        findings: list[dict[str, Any]] = []
        for res in data.get("results") or []:
            src = (res.get("source") or {}).get("path", "")
            for pkg in res.get("packages") or []:
                pkg_name = (pkg.get("package") or {}).get("name", "")
                pkg_ver = (pkg.get("package") or {}).get("version", "")
                for vuln in pkg.get("vulnerabilities") or []:
                    vid = vuln.get("id", "OSV")
                    findings.append(
                        {
                            "rule_id": vid,
                            "severity": "high",
                            "file": src,
                            "line": None,
                            "message": f"{vid} dans {pkg_name}@{pkg_ver}",
                            "fingerprint": _fingerprint("osv", src, None, f"{vid}:{pkg_name}:{pkg_ver}"),
                        }
                    )
        return {"tool": "osv-scanner", "status": "ok", "findings": findings}
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {"tool": "osv-scanner", "status": "skipped", "detail": str(exc)[:200]}


def run_gitleaks(root: Path, timeout: int = 30) -> dict[str, Any]:
    binary = shutil.which("gitleaks")
    if not binary:
        return {"tool": "gitleaks", "status": "skipped", "detail": "non installé"}
    try:
        proc = subprocess.run(
            [binary, "detect", "--source", str(root), "--no-git", "--no-banner", "--report-format", "json", "--report-path", "-"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode == 0:
            return {"tool": "gitleaks", "status": "ok", "findings": []}
        if proc.stdout.strip().startswith("["):
            data = json.loads(proc.stdout)
            return {
                "tool": "gitleaks",
                "status": "ok",
                "findings": [
                    {
                        "rule_id": "cerbere.secret",
                        "severity": "high",
                        "file": item.get("File", ""),
                        "line": item.get("StartLine", 1),
                        "message": f"Gitleaks ({item.get('RuleID', 'secret')}) dans {item.get('File', '')}:{item.get('StartLine', 1)}",
                        "fingerprint": _fingerprint("gitleaks", item.get("File", ""), item.get("StartLine", 1), item.get("RuleID", "")),
                    }
                    for item in data
                ],
            }
        return {"tool": "gitleaks", "status": "error", "detail": proc.stderr.strip()[:200] or f"exit {proc.returncode}"}
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {"tool": "gitleaks", "status": "error", "detail": str(exc)[:200]}


def run_trivy_offline(root: Path, timeout: int = 30) -> dict[str, Any]:
    """Lance Trivy en mode strictement offline (ne télécharge rien, ne bloque jamais)."""
    binary = shutil.which("trivy")
    if not binary:
        return {"tool": "trivy", "status": "skipped", "detail": "non installé"}
    try:
        proc = subprocess.run(
            [binary, "fs", "--offline-scan", "--skip-db-update", "--skip-java-db-update", "--format", "json", "--quiet", str(root)],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()[:200]
            return {"tool": "trivy", "status": "skipped", "detail": f"indisponible offline: {detail}"}
        data = json.loads(proc.stdout)
        findings: list[dict[str, Any]] = []
        for res in data.get("Results") or []:
            target = res.get("Target", "")
            for vuln in res.get("Vulnerabilities") or []:
                sev = str(vuln.get("Severity", "medium")).lower()
                if sev == "unknown":
                    sev = "low"
                vid = vuln.get("VulnerabilityID", "CVE")
                pkg = vuln.get("PkgName", "")
                installed = vuln.get("InstalledVersion", "")
                findings.append(
                    {
                        "rule_id": vid,
                        "severity": sev,
                        "file": target,
                        "line": None,
                        "message": f"{vid} dans {pkg}@{installed} ({sev})",
                        "fingerprint": _fingerprint("trivy", target, None, f"{vid}:{pkg}:{installed}"),
                    }
                )
        return {"tool": "trivy", "status": "ok", "findings": findings}
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {"tool": "trivy", "status": "skipped", "detail": str(exc)[:200]}


def run_syft_sbom(root: Path, timeout: int = 30) -> dict[str, Any]:
    """Tente de générer un SBOM CycloneDX via Syft s'il est installé."""
    binary = shutil.which("syft")
    if not binary:
        return {"tool": "syft", "status": "skipped", "detail": "non installé"}
    try:
        proc = subprocess.run(
            [binary, f"dir:{root}", "-o", "cyclonedx-json", "-q"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            return {"tool": "syft", "status": "error", "detail": proc.stderr.strip()[:200] or f"exit {proc.returncode}"}
        bom = json.loads(proc.stdout)
        if bom.get("bomFormat") == "CycloneDX":
            return {"tool": "syft", "status": "ok", "bom": bom}
        return {"tool": "syft", "status": "error", "detail": "sortie non CycloneDX"}
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {"tool": "syft", "status": "error", "detail": str(exc)[:200]}
