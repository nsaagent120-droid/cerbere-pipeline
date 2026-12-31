# Image durcie et non-privilégiée pour exécuter les agents CERBÈRE (Section 9)
# Build : podman build -f Containerfile -t localhost/cerbere-sandbox:1.1 .
FROM docker.io/library/debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/cerbere \
    CERBERE_ROOT=/workspace \
    PYTHONPATH=/opt/cerbere

# Dépendances minimales (Python 3.11, PyYAML, requests, pytest, git) — aucun secret embarqué
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        git \
        python3 \
        python3-pytest \
        python3-requests \
        python3-yaml \
    && rm -rf /var/lib/apt/lists/*

# Utilisateur non-privilégié dédié (UID/GID 10001)
RUN groupadd --gid 10001 cerbere \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/cerbere --shell /usr/sbin/nologin cerbere \
    && mkdir -p /opt/cerbere /workspace \
    && chown 10001:10001 /workspace /home/cerbere

# Code et configuration par défaut en lecture seule pour l'agent
COPY --chown=root:root cerbere /opt/cerbere/cerbere
COPY --chown=root:root config /opt/cerbere/config
COPY --chown=root:root pyproject.toml /opt/cerbere/pyproject.toml
RUN chmod -R a=rX /opt/cerbere

USER 10001:10001
WORKDIR /workspace

ENTRYPOINT ["python3", "-m", "cerbere"]
CMD ["--help"]
