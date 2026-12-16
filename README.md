# AI Threat Modeling (aitm)

Describe a system in YAML or JSON (or plain English) and get a threat model back: **STRIDE** per element,
the **OWASP Top 10 for LLM Applications (2025)** for AI parts, and **LINDDUN** privacy threats. Each threat
has a severity, a status (open, mitigated by a declared control, or accepted), and concrete mitigations.
You also get a Mermaid data-flow diagram, a 0–100 risk score, and exports to Markdown, JSON and SARIF.

The rule engine (33 rules) runs fully offline with no LLM. An optional LLM layer, off by default, can
suggest extra threats or draft a model from prose through any OpenAI-compatible endpoint (local Ollama,
Groq, OpenRouter, Gemini, DeepSeek, Mistral, OpenAI…). LLM output is schema-validated and tagged `llm`.

## Quick start

```bash
pip install -e .
aitm analyze src/aitm/examples/rag-support-agent.yaml            # Markdown report to stdout
aitm analyze model.yaml -f sarif -o aitm.sarif --fail-on high    # CI gate (exit 1 on open high+)
aitm describe "A chatbot that uses RAG over our docs and can call a refund tool"  # draft a model
aitm serve --port 8000                                           # web UI + API
```

Or with Docker:

```bash
docker build -t aitm .
docker run --rm -p 8000:8000 --read-only --cap-drop ALL aitm
```

Open http://localhost:8000, pick an example, press **Analyze**.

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

Set `AITM_API_KEYS=key1,key2` to require `X-API-Key` on `/api/*`.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `AITM_API_KEYS` | empty (open) | Comma-separated API keys |
| `AITM_RATE_LIMIT_PER_MIN` | 60 | Per-client requests per minute |
| `AITM_MAX_BODY_BYTES` | 1048576 | Request size limit |
| `AITM_TRUST_PROXY` | 0 | Trust `X-Forwarded-For` (only behind your ingress) |
| `AITM_LLM_PROVIDER` | `none` | `openai-compatible` to enable the LLM layer |
| `AITM_LLM_BASE_URL` | `http://localhost:11434/v1` | Any OpenAI-compatible base URL |
| `AITM_LLM_MODEL` | `qwen2.5:3b` | Model name at that endpoint |
| `AITM_LLM_API_KEY` | empty | Key for hosted providers |
| `AITM_LLM_MAX_CALLS_PER_HOUR` | 60 | Hard budget on LLM calls |

## Deploy

- **Docker Compose** with Prometheus and Grafana: `deploy/compose/docker-compose.yml`
  (`GRAFANA_ADMIN_PASSWORD=... docker compose -f deploy/compose/docker-compose.yml up -d --build`,
  add `--profile llm` for a local Ollama).
- **Kubernetes / Helm**: `helm install aitm deploy/helm/aitm -n aitm --create-namespace --set secrets.apiKeys=...`
  (non-root, read-only root FS, NetworkPolicy, HPA, PDB, optional Ingress/ServiceMonitor/PrometheusRule).
  Plain manifests: `deploy/k8s/aitm.yaml`.
- **CI**: GitHub Actions (`.github/workflows/ci.yml`) and GitLab CI (`.gitlab-ci.yml`) run lint, tests,
  Bandit, Semgrep, pip-audit, hadolint, Trivy, SBOM, Helm/kubeconform, and threat-model this repo.
  Images go to your private GHCR on pushes to main. Keyless signing is off by default because it writes to
  the public Sigstore log; set the repository variable `COSIGN_SIGN=true` to turn it on.
  Use it in other repos with the composite action in `action.yml`.

## Docs

- [Design and self threat model](docs/DESIGN.md)
- [Runbook](docs/RUNBOOK.md)
- [LLM options and prices](docs/LLM-OPTIONS.md)
- [Security scan results](reports/SECURITY-SCANS.md)

## License

MIT. Bundles Mermaid (MIT), see `src/aitm/web/static/mermaid.LICENSE.txt`.
