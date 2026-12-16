# syntax=docker/dockerfile:1.7
# Build: docker build -t aitm .
# Runtime is Google distroless (no shell, no package manager, runs as uid 65532).
# Bases are pinned by digest; Renovate/Dependabot can bump them.
ARG BUILDER_IMAGE=python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ARG RUNTIME_IMAGE=gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0

# ---- build: install the app and its dependencies into /app/site-packages
# Images are pinned by digest in the ARGs above, which hadolint cannot see.
# hadolint ignore=DL3006
FROM ${BUILDER_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
# optional build secret "pipca": extra CA bundle for corporate TLS proxies (never stored in the image)
RUN --mount=type=secret,id=pipca,required=false \
    if [ -f /run/secrets/pipca ]; then export PIP_CERT=/run/secrets/pipca; fi; \
    pip install --target /app/site-packages . \
 && rm -rf /app/site-packages/bin \
 && find /app/site-packages -name '__pycache__' -prune -exec rm -rf {} + \
 && mkdir -p /data

# ---- runtime
# hadolint ignore=DL3006
FROM ${RUNTIME_IMAGE}
LABEL org.opencontainers.image.title="aitm" \
      org.opencontainers.image.description="AI threat modeling (STRIDE, OWASP LLM Top 10, LINDDUN)" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/Shad0w-Farm/ai-threat-modeling"
ENV PYTHONPATH=/app/site-packages PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 AITM_LLM_PROVIDER=none
COPY --from=build --chown=0:0 /app/site-packages /app/site-packages
# writable home for the optional SQLite database (AITM_DB_PATH=/data/aitm.db); mount a volume here
COPY --from=build --chown=65532:65532 /data /data
USER 65532:65532
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD ["python3", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2).status == 200 else 1)"]
ENTRYPOINT ["python3", "-m", "uvicorn", "aitm.api:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", \
            "--no-server-header", "--no-access-log", "--timeout-graceful-shutdown", "20"]
