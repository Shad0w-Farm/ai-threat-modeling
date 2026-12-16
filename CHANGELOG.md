# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-16

### Added
- Roles (`viewer`, `analyst`, `admin`) on every API route and in the UI.
- Hashed API keys file (`AITM_API_KEYS_FILE`) and `aitm keygen` to make keys.
- Single sign-on through a reverse proxy (oauth2-proxy, Pomerium, ingress external auth), with a
  group-to-role map. Example nginx and Caddy configs in `deploy/proxy`.
- `AITM_REQUIRE_AUTH=1` to refuse to start with no auth method.
- `Authorization: Bearer <key>` accepted as well as `X-API-Key`.
- Saved analyses in SQLite (`AITM_DB_PATH`): a Saved tab in the UI and `/api/v1/analyses`
  endpoints, with retention, online backup, restore and schema migrations (`aitm db ...`).
- Audit log (`aitm.audit`) for saves, deletes and denied requests.
- `aitm check-config` to print the effective settings.
- One-command start: `docker compose up -d` from the repository root, with `tls`, `monitoring`
  and `llm` profiles, `.env.example` and a `Makefile`.
- Helm: persistence with a nightly backup CronJob, SSO and keys-file values, guards against unsafe
  combinations, and `values-enterprise.yaml`.
- Air-gap bundle script (`scripts/airgap-bundle.sh`).
- Release workflow: multi-arch image (amd64, arm64), SBOM, Helm chart and wheel bundle on each `v*` tag.
- Admin guide (`docs/ENTERPRISE.md`) and an interactive offline demo (`docs/demo/index.html`).

### Changed
- `deploy/compose/docker-compose.yml` moved to `compose.yaml` at the repository root.
- The Helm chart now requires authentication by default (`config.requireAuth: true`).
- Package license metadata corrected to MIT, matching `LICENSE`.

### Upgrading from 0.1.0
- Helm installs need a key or SSO: `--set secrets.existingSecret=<secret>` or see `docs/ENTERPRISE.md`.
- Compose users: run `docker compose up -d` from the repository root instead of `deploy/compose`.

## [0.1.0] - 2026-12-16

First release: rules engine (STRIDE, OWASP LLM Top 10 2025, LINDDUN-lite), CLI, web UI, API,
reports (Markdown, HTML, JSON, SARIF), optional LLM through any OpenAI-compatible endpoint,
container image, Helm chart, monitoring and CI.
