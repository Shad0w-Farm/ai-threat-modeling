#!/usr/bin/env bash
# Build an offline bundle for networks with no internet access.
#
#   ./scripts/airgap-bundle.sh [image-tag]
#
# Produces airgap/aitm-airgap-<version>.tar.gz holding:
#   images/aitm.tar        docker save of the app image (load with: docker load -i images/aitm.tar)
#   images/extra.tar       optional images for the compose profiles, when they are present locally
#   charts/aitm-*.tgz      the Helm chart (needs helm, or docker to run it)
#   wheels/                the app and all runtime dependencies as wheels (pip install --no-index)
#   compose.yaml, .env.example, deploy/, docs/   to run with docker compose
#   SHA256SUMS             checksums for every file in the bundle
#
# Run it on a connected machine, copy the tarball across, then follow docs/ENTERPRISE.md "Air-gapped".
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION=$(grep -m1 '^version' pyproject.toml | cut -d'"' -f2)
TAG=${1:-aitm:${VERSION}}
OUT=airgap/aitm-airgap-${VERSION}
mkdir -p "$OUT/images" "$OUT/charts" "$OUT/wheels"

echo "==> building image $TAG"
# AITM_BUILD_ARGS lets you point at a registry mirror, e.g.
#   AITM_BUILD_ARGS="--build-arg BUILDER_IMAGE=mirror.gcr.io/library/python:3.13-slim-trixie@sha256:..."
# shellcheck disable=SC2086
docker build ${AITM_BUILD_ARGS:-} -t "$TAG" .
docker save "$TAG" -o "$OUT/images/aitm.tar"

extras=()
for img in caddy:2.10 prom/prometheus:v3.5.0 grafana/grafana-oss:12.1.0 ollama/ollama:0.40.22; do
  if docker image inspect "$img" > /dev/null 2>&1; then extras+=("$img"); fi
done
if [ "${#extras[@]}" -gt 0 ]; then
  echo "==> saving optional images: ${extras[*]}"
  docker save "${extras[@]}" -o "$OUT/images/extra.tar"
else
  echo "==> no optional images found locally (pull them first to include them)"
fi

echo "==> packaging Helm chart"
if command -v helm > /dev/null; then
  helm package deploy/helm/aitm -d "$OUT/charts"
else
  docker run --rm -v "$PWD:/w" -w /w alpine/helm:3.18.4 package deploy/helm/aitm -d "$OUT/charts"
fi

echo "==> downloading wheels"
python3 -m pip wheel --quiet --wheel-dir "$OUT/wheels" .

echo "==> copying deploy files and docs"
cp compose.yaml .env.example README.md LICENSE "$OUT/"
cp -r deploy docs "$OUT/"
mkdir -p "$OUT/config" && cp config/README.md "$OUT/config/"

(cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
tar -C airgap -czf "airgap/aitm-airgap-${VERSION}.tar.gz" "aitm-airgap-${VERSION}"
echo "==> done: airgap/aitm-airgap-${VERSION}.tar.gz"
