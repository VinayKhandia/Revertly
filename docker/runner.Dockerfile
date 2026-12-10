FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    curl \
    git \
    nodejs \
    python3 \
    python3-pytest \
    ripgrep \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --uid 10001 --shell /bin/bash revertly \
    && mkdir -p /work \
    && chown 10001:10001 /work

ENV HOME=/tmp \
    GIT_TERMINAL_PROMPT=0 \
    PYTHONDONTWRITEBYTECODE=1

USER 10001:10001
WORKDIR /work
