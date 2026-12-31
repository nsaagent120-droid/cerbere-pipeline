"""Isolation conteneurisée des agents CERBÈRE (podman/docker, non-privilégié, Section 9)."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .config import load_agents, load_config
from .state import Run

DEFAULT_IMAGE = "localhost/cerbere-sandbox:1.1"
DEFAULT_CONTAINERFILE = "Containerfile"
SANDBOX_UID = 10001
SANDBOX_GID = 10001

FORBIDDEN_MOUNT_ROOTS = {
    Path("/"),
    Path("/bin"),
    Path("/boot"),
    Path("/dev"),
    Path("/etc"),
    Path("/home"),
    Path("/lib"),
    Path("/lib64"),
    Path("/proc"),
    Path("/root"),
    Path("/run"),
    Path("/sbin"),
    Path("/sys"),
    Path("/usr"),
    Path("/var"),
}

DEFAULT_DENY_PATTERNS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "KEY",
    "CREDENTIAL",
    "AWS_",
    "GCP_",
    "AZURE_",
    "GITHUB_",
    "GITLAB_",
    "SSH_",
    "DOCKER_",
    "PODMAN_",
)


class SandboxError(ValueError):
    """Erreur de politique ou de configuration du sandbox conteneurisé."""


def _sandbox_cfg(config: dict[str, Any]) -> dict[str, Any]:
    return config.get("sandbox") or {}


def _is_denied_env(key: str, patterns: tuple[str, ...] | list[str]) -> bool:
    upper = key.upper()
    return any(p.upper() in upper for p in patterns)


def detect_engine(preferred: str = "auto") -> str | None:
    """Détecte podman ou docker (préfère podman en mode auto)."""
    pref = (preferred or "auto").lower()
    if pref in {"podman", "docker"}:
        return shutil.which(pref)
    return shutil.which("podman") or shutil.which("docker")


def engine_name(engine_path: str | None) -> str | None:
    if not engine_path:
        return None
    name = Path(engine_path).name.lower()
    if "podman" in name:
        return "podman"
    if "docker" in name:
        return "docker"
    return name


def validate_workspace(root: Path) -> Path:
    """Vérifie qu'un chemin peut être monté dans le sandbox sans exposer le système hôte."""
    resolved = root.resolve()
    if not resolved.is_dir():
        raise SandboxError(f"Workspace inexistant ou non-dossier : {resolved}")
    home = Path.home().resolve()
    if resolved in FORBIDDEN_MOUNT_ROOTS or resolved == home:
        raise SandboxError(f"Montage refusé par la politique de sandbox : {resolved}")
    return resolved


def agent_policy(
    agent_name: str,
    config: dict[str, Any],
    *,
    agents: dict[str, dict[str, Any]] | None = None,
    root: Path | None = None,
    run: Run | None = None,
    allow_network: bool = False,
) -> dict[str, Any]:
    """Calcule la politique moindre-privilège d'un agent à partir de config/agents.yaml."""
    sb_cfg = _sandbox_cfg(config)
    sec_cfg = config.get("security") or {}
    default_network = str(sb_cfg.get("network", "none"))

    if agent_name in {"orchestrator", "all"}:
        mount_mode = "rw"
        requires_approval = False
        permissions = ["workspace:rw"]
    else:
        registry = agents if agents is not None else load_agents(root)
        if agent_name not in registry:
            known = ", ".join(sorted(registry))
            raise SandboxError(f"Agent inconnu : {agent_name} (connus : {known}, orchestrator)")
        spec = registry[agent_name]
        permissions = list(spec.get("permissions") or [])
        requires_approval = bool(spec.get("human_approval", False))
        if "workspace:rw" in permissions:
            mount_mode = "rw"
        elif "workspace:ro" in permissions:
            mount_mode = "ro"
        else:
            # Aucune permission FS workspace déclarée (ex: dast/pentest) -> montage lecture seule minimal
            mount_mode = "ro"

    reasons: list[str] = []
    allowed = True
    if requires_approval:
        if not sec_cfg.get("allow_active_tests", False):
            allowed = False
            reasons.append("security.allow_active_tests est à false")
        if not (run and run.data.get("human_approved")):
            allowed = False
            reasons.append("approbation humaine requise (cerbere approve)")
        if not sec_cfg.get("authorized_scope"):
            allowed = False
            reasons.append("security.authorized_scope vide")

    network = default_network
    if allow_network:
        if requires_approval and not allowed:
            network = "none"
        else:
            network = "bridge" if default_network == "none" else default_network

    return {
        "agent": agent_name,
        "mount_mode": mount_mode,
        "network": network,
        "requires_approval": requires_approval,
        "permissions": permissions,
        "allowed": allowed,
        "reasons": reasons,
    }


def _safe_env_pairs(
    agent_name: str,
    config: dict[str, Any],
    extra_env: dict[str, str] | None = None,
) -> list[str]:
    sb_cfg = _sandbox_cfg(config)
    allowlist = list(sb_cfg.get("env_allowlist") or [])
    denylist = tuple(sb_cfg.get("env_denylist_patterns") or DEFAULT_DENY_PATTERNS)

    env: dict[str, str] = {
        "CERBERE_ROOT": "/workspace",
        "CERBERE_SANDBOX": "1",
        "CERBERE_AGENT": agent_name,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "HOME": "/home/cerbere",
    }

    for key in allowlist:
        if _is_denied_env(key, denylist):
            continue
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    if extra_env:
        for key, val in extra_env.items():
            if _is_denied_env(key, denylist):
                raise SandboxError(
                    f"Variable d'environnement bloquée dans le sandbox (secret potentiel) : {key}"
                )
            env[key] = str(val)

    return [f"{k}={v}" for k, v in sorted(env.items())]


def build_run_command(
    root: Path,
    agent_name: str,
    agent_cmd: list[str],
    config: dict[str, Any] | None = None,
    *,
    engine: str | None = None,
    agents: dict[str, dict[str, Any]] | None = None,
    run: Run | None = None,
    allow_network: bool = False,
    custom_entrypoint: str | None = None,
    extra_env: dict[str, str] | None = None,
    mount_override: str | None = None,
) -> dict[str, Any]:
    """Construit la commande conteneurisée durcie sans l'exécuter."""
    workspace = validate_workspace(root)
    cfg = config if config is not None else load_config(workspace)
    sb_cfg = _sandbox_cfg(cfg)

    resolved_engine = engine or detect_engine(str(sb_cfg.get("engine", "auto")))
    if not resolved_engine:
        raise SandboxError("Aucun moteur de conteneur trouvé (installez podman ou docker).")
    kind = engine_name(resolved_engine)

    policy = agent_policy(
        agent_name,
        cfg,
        agents=agents,
        root=workspace,
        run=run,
        allow_network=allow_network,
    )
    if not policy["allowed"]:
        detail = "; ".join(policy["reasons"])
        raise SandboxError(f"Exécution sandbox refusée pour '{agent_name}' : {detail}")

    mount_mode = policy["mount_mode"]
    if mount_override:
        if mount_override not in {"ro", "rw"}:
            raise SandboxError(f"Mode de montage invalide : {mount_override}")
        # Ne jamais élargir un agent ro sans demande explicite ? On autorise uniquement ro en override sécurisé
        if policy["mount_mode"] == "ro" and mount_override == "rw":
            raise SandboxError(
                f"Élévation de privilège refusée : l'agent '{agent_name}' est limité à workspace:ro"
            )
        mount_mode = mount_override
        policy["mount_mode"] = mount_mode

    image = str(sb_cfg.get("image", DEFAULT_IMAGE))
    memory = str(sb_cfg.get("memory", "512m"))
    cpus = str(sb_cfg.get("cpus", "1.0"))
    pids_limit = int(sb_cfg.get("pids_limit", 128))
    tmp_mb = int(sb_cfg.get("tmpfs_tmp_mb", 128))
    home_mb = int(sb_cfg.get("tmpfs_home_mb", 64))
    timeout = int(sb_cfg.get("timeout", 120))

    cmd: list[str] = [
        resolved_engine,
        "run",
        "--rm",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--network={policy['network']}",
        f"--memory={memory}",
        f"--cpus={cpus}",
        f"--pids-limit={pids_limit}",
        "--workdir=/workspace",
    ]

    # Sur podman rootless en mode rw, mappe l'UID hôte pour éviter les fichiers appartenant à un subuid.
    if kind == "podman" and mount_mode == "rw" and hasattr(os, "getuid") and os.getuid() != 0:
        uid, gid = os.getuid(), os.getgid()
        cmd.append("--userns=keep-id")
        cmd.append(f"--tmpfs=/tmp:rw,noexec,nosuid,size={tmp_mb}m,mode=1777")
        cmd.append(f"--tmpfs=/home/cerbere:rw,noexec,nosuid,size={home_mb}m,uid={uid},gid={gid},mode=0700")
    else:
        cmd.append(f"--user={SANDBOX_UID}:{SANDBOX_GID}")
        cmd.append(f"--tmpfs=/tmp:rw,noexec,nosuid,size={tmp_mb}m,mode=1777")
        cmd.append(
            f"--tmpfs=/home/cerbere:rw,noexec,nosuid,size={home_mb}m,uid={SANDBOX_UID},gid={SANDBOX_GID},mode=0700"
        )

    for pair in _safe_env_pairs(agent_name, cfg, extra_env=extra_env):
        cmd.extend(["-e", pair])

    cmd.extend(["-v", f"{workspace}:/workspace:{mount_mode}"])

    if custom_entrypoint is not None:
        cmd.extend(["--entrypoint", custom_entrypoint])

    cmd.append(image)
    cmd.extend(agent_cmd)

    return {
        "engine": resolved_engine,
        "engine_kind": kind,
        "image": image,
        "workspace": str(workspace),
        "policy": policy,
        "timeout": timeout,
        "command": cmd,
        "command_display": shlex.join(cmd),
    }


def image_exists(engine: str, image: str) -> bool:
    kind = engine_name(engine)
    probe = [engine, "image", "exists", image] if kind == "podman" else [engine, "image", "inspect", image]
    try:
        proc = subprocess.run(probe, capture_output=True, text=True, timeout=15)
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def status(root: Path, config: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = config if config is not None else load_config(root)
    sb_cfg = _sandbox_cfg(cfg)
    engine = detect_engine(str(sb_cfg.get("engine", "auto")))
    image = str(sb_cfg.get("image", DEFAULT_IMAGE))
    containerfile = root / str(sb_cfg.get("containerfile", DEFAULT_CONTAINERFILE))

    version = ""
    if engine:
        try:
            proc = subprocess.run([engine, "--version"], capture_output=True, text=True, timeout=10)
            version = (proc.stdout or proc.stderr).strip().splitlines()[0] if (proc.stdout or proc.stderr) else ""
        except (OSError, subprocess.TimeoutExpired):
            version = ""

    return {
        "engine": engine,
        "engine_kind": engine_name(engine),
        "version": version,
        "image": image,
        "image_present": bool(engine and image_exists(engine, image)),
        "containerfile": str(containerfile),
        "containerfile_present": containerfile.is_file(),
        "default_network": str(sb_cfg.get("network", "none")),
        "memory": str(sb_cfg.get("memory", "512m")),
        "cpus": str(sb_cfg.get("cpus", "1.0")),
        "pids_limit": int(sb_cfg.get("pids_limit", 128)),
    }


def build_image(
    root: Path,
    config: dict[str, Any] | None = None,
    *,
    engine: str | None = None,
    dry_run: bool = False,
    timeout: int | None = None,
    stream: bool = False,
) -> dict[str, Any]:
    workspace = validate_workspace(root)
    cfg = config if config is not None else load_config(workspace)
    sb_cfg = _sandbox_cfg(cfg)

    resolved_engine = engine or detect_engine(str(sb_cfg.get("engine", "auto")))
    if not resolved_engine:
        raise SandboxError("Aucun moteur de conteneur trouvé (installez podman ou docker).")

    image = str(sb_cfg.get("image", DEFAULT_IMAGE))
    containerfile = workspace / str(sb_cfg.get("containerfile", DEFAULT_CONTAINERFILE))
    if not containerfile.is_file():
        raise SandboxError(f"Containerfile introuvable : {containerfile}")

    eff_timeout = int(timeout if timeout is not None else sb_cfg.get("build_timeout", 600))
    cmd = [resolved_engine, "build", "-f", str(containerfile), "-t", image, str(workspace)]
    if dry_run:
        return {"ok": True, "dry_run": True, "image": image, "command": cmd, "command_display": shlex.join(cmd)}

    try:
        if stream:
            proc = subprocess.run(cmd, cwd=workspace, text=True, timeout=eff_timeout)
            stdout, stderr = "", ""
        else:
            proc = subprocess.run(cmd, cwd=workspace, capture_output=True, text=True, timeout=eff_timeout)
            stdout, stderr = proc.stdout[-4000:], proc.stderr[-4000:]
    except subprocess.TimeoutExpired as exc:
        return {
            "ok": False,
            "image": image,
            "command": cmd,
            "command_display": shlex.join(cmd),
            "returncode": 124,
            "error": f"Timeout build ({eff_timeout}s)",
            "stdout": (exc.stdout or "")[-2000:] if isinstance(exc.stdout, str) else "",
            "stderr": (exc.stderr or "")[-2000:] if isinstance(exc.stderr, str) else "",
        }
    return {
        "ok": proc.returncode == 0,
        "image": image,
        "command": cmd,
        "command_display": shlex.join(cmd),
        "returncode": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
    }


def run_in_sandbox(
    root: Path,
    agent_name: str,
    agent_cmd: list[str],
    config: dict[str, Any] | None = None,
    *,
    engine: str | None = None,
    run: Run | None = None,
    allow_network: bool = False,
    custom_entrypoint: str | None = None,
    extra_env: dict[str, str] | None = None,
    mount_override: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Valide, journalise et exécute une commande dans le sandbox conteneurisé."""
    plan = build_run_command(
        root,
        agent_name,
        agent_cmd,
        config=config,
        engine=engine,
        run=run,
        allow_network=allow_network,
        custom_entrypoint=custom_entrypoint,
        extra_env=extra_env,
        mount_override=mount_override,
    )

    if run is not None:
        mode = "dry-run" if dry_run else "exec"
        run.log(
            f"sandbox {mode} agent={agent_name} fs={plan['policy']['mount_mode']} "
            f"net={plan['policy']['network']} cmd={plan['command_display']}",
            "sandbox",
        )

    if dry_run:
        return {**plan, "ok": True, "dry_run": True, "returncode": 0, "stdout": "", "stderr": ""}

    try:
        proc = subprocess.run(
            plan["command"],
            capture_output=True,
            text=True,
            timeout=plan["timeout"],
        )
    except subprocess.TimeoutExpired as exc:
        if run is not None:
            run.log(f"sandbox timeout ({plan['timeout']}s) agent={agent_name}", "sandbox")
        return {
            **plan,
            "ok": False,
            "dry_run": False,
            "returncode": 124,
            "error": f"Timeout sandbox ({plan['timeout']}s)",
            "stdout": (exc.stdout or "")[-4000:] if isinstance(exc.stdout, str) else "",
            "stderr": (exc.stderr or "")[-4000:] if isinstance(exc.stderr, str) else "",
        }

    if run is not None:
        run.log(f"sandbox exit={proc.returncode} agent={agent_name}", "sandbox")

    return {
        **plan,
        "ok": proc.returncode == 0,
        "dry_run": False,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }
