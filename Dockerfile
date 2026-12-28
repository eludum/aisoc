# syntax=docker/dockerfile:1.29
# One image, three roles: `aisoc serve`, `aisoc sentinel`, and the break-glass responder
# (`responder`). Multi-arch (amd64 + arm64).

ARG PYTHON_VERSION=3.13

FROM python:${PYTHON_VERSION}-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.14 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-dev --no-install-project --extra postgres
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable --extra postgres

FROM python:${PYTHON_VERSION}-slim AS tools
ARG TARGETARCH
# Pinned, checksum-verified downloads. Bump deliberately.
ARG CLAUDE_VERSION=2.1.334
ARG KUBECTL_VERSION=v1.36.8
ARG TRIVY_VERSION=0.77.0
ARG HELM_VERSION=v4.3.3
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates jq \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "$TARGETARCH" in amd64) p=linux-x64 ;; arm64) p=linux-arm64 ;; *) exit 1 ;; esac; \
    base=https://downloads.claude.ai/claude-code-releases/${CLAUDE_VERSION}; \
    sum=$(curl -fsSL "$base/manifest.json" | jq -r ".platforms[\"$p\"].checksum"); \
    curl -fsSL -o /claude "$base/$p/claude"; \
    echo "$sum  /claude" | sha256sum -c -; chmod 0755 /claude
RUN set -eu; \
    curl -fsSL -o /kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl"; \
    curl -fsSL -o /kubectl.sha256 "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl.sha256"; \
    echo "$(cat /kubectl.sha256)  /kubectl" | sha256sum -c -; chmod 0755 /kubectl
RUN set -eu; \
    case "$TARGETARCH" in amd64) a=64bit ;; arm64) a=ARM64 ;; esac; \
    f="trivy_${TRIVY_VERSION}_Linux-${a}.tar.gz"; \
    base="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"; \
    curl -fsSL -o "/$f" "$base/$f"; \
    curl -fsSL "$base/trivy_${TRIVY_VERSION}_checksums.txt" | grep " $f\$" > /trivy.sum; \
    cd / && sha256sum -c /trivy.sum; \
    tar -xzf "/$f" -C / trivy; chmod 0755 /trivy
RUN set -eu; \
    f="helm-${HELM_VERSION}-linux-${TARGETARCH}.tar.gz"; \
    curl -fsSL -o "/$f" "https://get.helm.sh/$f"; \
    curl -fsSL "https://get.helm.sh/$f.sha256sum" > /helm.sum; \
    cd / && sha256sum -c /helm.sum; \
    tar -xzf "/$f" -C / --strip-components=1 "linux-${TARGETARCH}/helm"; chmod 0755 /helm

FROM python:${PYTHON_VERSION}-slim
LABEL org.opencontainers.image.source="https://github.com/eludum/aisoc" \
      org.opencontainers.image.description="aisoc: self-hosted AI security operations center" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates curl jq \
    && rm -rf /var/lib/apt/lists/* \
    # pip is not needed at runtime; removing it removes its CVEs from scans.
    && rm -rf /usr/local/lib/python3*/site-packages/pip* /usr/local/bin/pip* \
    && useradd --create-home --uid 10001 aisoc
COPY --from=tools /claude /usr/local/bin/claude
COPY --from=tools /kubectl /usr/local/bin/kubectl
COPY --from=tools /trivy /usr/local/bin/trivy
COPY --from=tools /helm /usr/local/bin/helm
COPY --from=build /app/.venv /app/.venv
COPY deploy/responder/responder.sh /usr/local/bin/responder
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 HOME=/home/aisoc \
    DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
USER 10001
WORKDIR /home/aisoc
EXPOSE 8080
ENTRYPOINT ["aisoc"]
CMD ["serve"]
