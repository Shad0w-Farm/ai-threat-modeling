# AI Threat Modeling (aitm)

Describe a system in YAML or JSON (or plain English) and get a threat model back: **STRIDE** per element,
the **OWASP Top 10 for LLM Applications (2025)** for AI parts, and **LINDDUN** privacy threats. Each threat
has a severity, a status (open, mitigated by a declared control, or accepted), and concrete mitigations.
You also get a Mermaid data-flow diagram, a 0–100 risk score, and exports to Markdown, JSON and SARIF.

The rule engine (33 rules) runs fully offline with no LLM. An optional LLM layer, off by default, can
suggest extra threats or draft a model from prose through any OpenAI-compatible endpoint (local Ollama,
Groq, OpenRouter, Gemini, DeepSeek, Mistral, OpenAI…). LLM output is schema-validated and tagged `llm`.

## Quick start

One command, on any machine with Docker (laptop, server, or a fork of this repo):

```bash
docker compose up -d        # or: make up
```

Open http://localhost:8000, pick an example, press **Analyze**, then **Analyze and save**. Saved
analyses live in a Docker volume. Add HTTPS, Prometheus and Grafana with `make up-all`.

Without Docker:

```bash
pip install -e .
aitm analyze src/aitm/examples/rag-support-agent.yaml            # Markdown report to stdout
aitm analyze model.yaml -f sarif -o aitm.sarif --fail-on high    # CI gate (exit 1 on open high+)
aitm describe "A chatbot that uses RAG over our docs and can call a refund tool"  # draft a model
AITM_DB_PATH=./aitm.db aitm serve --port 8000                    # web UI + API, with saving
```

**Try it without installing anything:** open [`docs/demo/index.html`](docs/demo/index.html) in a
browser. It is an interactive demo and admin guide that works offline.

**Running it for a team or a company?** Read the [admin guide](docs/ENTERPRISE.md): roles, single
sign-on, HTTPS, Kubernetes, air-gapped installs, backups and upgrades.

## Model format

```yaml
name: Support bot
trust_zones:
  - {id: internet, trust: 0}
  - {id: app, trust: 6}
components:
  - {id: user, type: external_entity, trust_zone: internet}
  - {id: api, type: process, trust_zone: app, internet_facing: true, controls: [tls, api_key, rate_limiting]}
  - {id: llm, type: llm, trust_zone: app, controls: [prompt_guard, output_validation]}
  - {id: docs, type: vector_store, trust_zone: app, data: [internal]}
data_flows:
  - {source: user, target: api, protocol: https, data: [pii]}
  - {source: api, target: llm, protocol: https}
  - {source: docs, target: llm}
accepted_risks:          # optional: record a decision instead of leaving a threat open
  - {rule_id: STRIDE-T-01, element_id: api, reason: "WAF in front, tracked in RISK-12", owner: appsec, expires: 2027-06-30}
```

Component types: `external_entity, process, data_store, api_gateway, queue, identity_provider, third_party_api,
llm, agent, vector_store, tool, model_registry`. Controls are free-form keys (see `GET /api/v1/rules` for
the keys each rule accepts). Full examples are in `src/aitm/examples/`.

## API

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/analyze` | `{"model": {...}}` or `{"model_yaml": "<yaml text>"}`, optional `frameworks`, `use_llm` |
| POST | `/api/v1/report?format=markdown\|sarif\|json` | Same body, returns a file |
| POST | `/api/v1/describe` | `{"text": "..."}` → draft model |
| GET | `/api/v1/rules`, `/api/v1/examples`, `/api/v1/info` | Catalog |
| GET | `/healthz`, `/readyz`, `/metrics` | Operations |

With [saving on](docs/ENTERPRISE.md#7-saved-analyses-retention-and-backups):

| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/api/v1/analyses` | analyst | Analyze and save; same body plus `name` |
| GET | `/api/v1/analyses?q=&limit=&offset=` | viewer | List saved analyses |
| GET | `/api/v1/analyses/{id}` | viewer | One saved analysis with its model and report |
| GET | `/api/v1/analyses/{id}/report?format=` | viewer | Download its report |
| DELETE | `/api/v1/analyses/{id}` | admin | Delete it |

Authenticate with `X-API-Key: <key>` or `Authorization: Bearer <key>`, or sign in through your SSO
proxy. Roles: `viewer` reads, `analyst` also analyzes and saves, `admin` also deletes.

## Configuration

Common settings are below. The [full list](docs/ENTERPRISE.md#13-settings-reference) is in the admin
guide, and `.env.example` has them all with comments. `aitm check-config` prints what is in effect.

| Variable | Default | Meaning |
|---|---|---|
| `AITM_API_KEYS` | empty (open) | `name:role:key,...`; keys of 16+ characters |
| `AITM_API_KEYS_FILE` | empty | Hashed keys from `aitm keygen` |
| `AITM_REQUIRE_AUTH` | 0 | Refuse to start with no auth configured |
| `AITM_AUTH_PROXY_HEADER`, `AITM_ROLE_MAP` | empty | Single sign-on through a reverse proxy |
| `AITM_DB_PATH` | empty | SQLite file for saved analyses |
| `AITM_RETENTION_DAYS` | 0 | Delete saved analyses older than this |
| `AITM_RATE_LIMIT_PER_MIN` | 60 | Per-client requests per minute |
| `AITM_TRUST_PROXY` | 0 | Trust `X-Forwarded-For` and SSO headers (only behind your proxy) |
| `AITM_LLM_PROVIDER` | `none` | `ollama` or another OpenAI-compatible name to enable the LLM layer |
| `AITM_LLM_BASE_URL` | `http://localhost:11434/v1` | Any OpenAI-compatible base URL |
| `AITM_LLM_MODEL` | `qwen2.5:3b` | Model name at that endpoint |

CLI for admins: `aitm keygen --name alice --role admin`, `aitm check-config`,
`aitm db backup|restore|migrate`.

## Deploy

- **Docker Compose**: `compose.yaml` at the repository root, with `tls`, `monitoring` and `llm`
  profiles. Settings come from `.env` (copy `.env.example`).
- **Kubernetes / Helm**: `helm install aitm deploy/helm/aitm -n aitm --create-namespace --set secrets.existingSecret=<secret>`
  (non-root, read-only root FS, NetworkPolicy, HPA, PDB, optional persistence with nightly backups,
  SSO, Ingress, ServiceMonitor and PrometheusRule). Company example: `deploy/helm/aitm/values-enterprise.yaml`.
  Plain manifests: `deploy/k8s/aitm.yaml`.
- **Air-gapped**: `scripts/airgap-bundle.sh` makes one tarball with the image, chart and wheels.
- **CI**: GitHub Actions (`.github/workflows/ci.yml`) and GitLab CI (`.gitlab-ci.yml`) run lint, tests,
  Bandit, Semgrep, pip-audit, hadolint, Trivy, SBOM, Helm/kubeconform, and threat-model this repo.
  Images go to your private GHCR on pushes to main. Keyless signing is off by default because it writes to
  the public Sigstore log; set the repository variable `COSIGN_SIGN=true` to turn it on.
  Use it in other repos with the composite action in `action.yml`. Pushing a `v*` tag runs
  `.github/workflows/release.yml`: multi-arch image, SBOM, Helm chart and wheels on a GitHub release.

## Docs

- [Admin guide for teams and companies](docs/ENTERPRISE.md)
- [Interactive demo and admin guide](docs/demo/index.html) (open the file in a browser)
- [Design and self threat model](docs/DESIGN.md)
- [Runbook](docs/RUNBOOK.md)
- [LLM options and prices](docs/LLM-OPTIONS.md)
- [Security scan results](reports/SECURITY-SCANS.md)
- [Changelog](CHANGELOG.md), [security policy](SECURITY.md), [contributing](CONTRIBUTING.md)

## License

MIT. Bundles Mermaid (MIT), see `src/aitm/web/static/mermaid.LICENSE.txt`.
