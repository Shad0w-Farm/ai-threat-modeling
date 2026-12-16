# Design

## Goals

1. Produce a useful threat model from a small, reviewable system description, with no network access and no cost.
2. Cover classic and AI-specific risk: STRIDE, OWASP Top 10 for LLM Applications 2025, LINDDUN (privacy).
3. Be deterministic and explainable: every threat names the rule, the element, why it fired, and which controls
   would mitigate it. An LLM may add ideas but never replaces the rules.
4. Fit into engineering workflow: CLI and CI gate, SARIF for code-scanning UIs, Markdown for reviews, an API and a UI.

## Architecture

```mermaid
flowchart LR
  subgraph clients[Clients]
    UI[Web UI<br/>vanilla JS + vendored Mermaid]
    CLI[aitm CLI / CI action]
  end
  SSO[SSO proxy<br/>oauth2-proxy / ingress auth]
  subgraph svc[aitm service - FastAPI]
    MW[Middleware<br/>rate limit, body limit,<br/>security headers, request id, metrics]
    AU[Auth and roles<br/>API keys, hashed keys file,<br/>SSO headers → viewer/analyst/admin]
    S[(SQLite store<br/>saved analyses, migrations,<br/>retention, online backup)]
    P[Parser<br/>safe YAML/JSON → Pydantic SystemModel]
    E[Rule engine<br/>33 rules: STRIDE, OWASP LLM, LINDDUN]
    A[Acceptances + scoring<br/>likelihood × impact, risk 0-100]
    D[Diagram<br/>Mermaid DFD]
    X[Exporters<br/>Markdown, JSON, SARIF]
    L[LLM assist - optional<br/>OpenAI-compatible client,<br/>guarded prompts, schema-checked output]
  end
  LLM[(Ollama / hosted LLM)]
  PROM[(Prometheus)] --> GRAF[Grafana]
  UI --> SSO --> MW --> AU --> P --> E --> A --> X
  CLI --> P
  A -. save .-> S
  A --> D
  E -. optional .-> L -. https .-> LLM
  PROM -. scrape /metrics .-> MW
```

- **Model** (`models.py`): trust zones (trust 0–10), components (12 types including `llm`, `agent`, `vector_store`, `tool`),
  data flows, accepted risks. Validation rejects unknown references and duplicate ids; strings are normalized.
- **Engine** (`engine/`): a `Context` precomputes inbound/outbound flows and helpers such as "crosses a trust boundary",
  "takes untrusted input", "feeds an AI component". Each rule is a predicate plus metadata (likelihood, impact,
  mitigating controls, mitigation text). Internet exposure raises likelihood; secrets or payment data raise impact.
  Severity = likelihood × impact (≥20 critical, ≥12 high, ≥6 medium, ≥3 low). A threat is *mitigated* when the
  element (or, for a flow, its target) declares one of the rule's controls; *accepted* when an unexpired acceptance
  matches. Threat ids are stable hashes of rule and element, so diffs between runs are meaningful.
- **LLM layer** (`llm/`): one OpenAI-compatible client covers local and hosted models. It is off by default and has
  an hourly call budget. See "Self threat model" for its guards.
- **Auth** (`auth.py`): every API route needs a role (`viewer` < `analyst` < `admin`). Callers are identified by
  an API key (plain from the environment, or SHA-256 hashes from a keys file; compared as digests against every key)
  or by headers from a trusted SSO proxy, mapped from groups to roles. With nothing configured the caller is an
  anonymous admin, so a laptop works out of the box; `AITM_REQUIRE_AUTH=1` turns that off.
- **Store** (`store.py`): optional SQLite in WAL mode with `PRAGMA user_version` migrations. SQLite was chosen over
  Postgres so that a fork runs with no extra service; it limits a stateful deployment to one writer (one replica),
  which is plenty for the load. Saves, deletes and denied requests go to the `aitm.audit` log.
- **Delivery**: one Python package; the container is distroless, non-root (uid 65532), read-only root filesystem,
  amd64 and arm64. Compose at the repo root for one-command start; Helm for clusters; an offline bundle for
  air-gapped networks. See [ENTERPRISE.md](ENTERPRISE.md).

## Tool choices (all free)

| Need | Choice | Why |
|---|---|---|
| Language / API | Python 3.13, FastAPI, Pydantic v2 | Typed validation of untrusted input, OpenAPI for free |
| Diagram | Mermaid (vendored) | Text diagrams that diff well; no CDN at runtime |
| Tests | pytest, pytest-cov (≥85% gate) | 108 tests, ~98% coverage |
| Storage | SQLite (stdlib) | No extra service to run; online backup API |
| Auth | API keys, hashed keys file, SSO headers from oauth2-proxy or the ingress | Works with any identity provider, no vendor SDK |
| SAST / deps | Ruff (incl. bandit rules), Bandit, Semgrep CE rules, pip-audit | Free, CI-friendly |
| Container | Distroless Python base, hadolint, Trivy, CycloneDX SBOM, cosign keyless (opt-in) | Smallest attack surface, signed images |
| Deploy | Docker Compose, Helm, plain manifests, kubeconform | Works locally and on any cluster |
| Operate | Prometheus metrics, JSON logs with request id, Grafana dashboard, alert rules | Standard and free |
| LLM | Ollama (local) by default; any OpenAI-compatible endpoint | Zero cost locally, no lock-in |

## Self threat model

The app threat-models itself in CI (`threatmodels/aitm.yaml`, gate `--fail-on critical`). Current result:
**29 threats: 24 mitigated, 5 accepted, 0 open, risk 0/100.**

Main design controls:

| Threat | Control |
|---|---|
| Malicious model files (YAML bombs, huge payloads) | `yaml.safe_load`, 1 MiB body limit (also for chunked bodies), Pydantic `extra=forbid`, id regex |
| Abuse / DoS | Token-bucket rate limit per client; proxy headers trusted only when configured; HPA and limits |
| XSS in the UI | No `innerHTML`; CSP `script-src 'self'`; Mermaid `securityLevel: strict`; SVG parsed with DOMParser |
| Injection into reports | Markdown escaping of `|<>`; labels sanitized for Mermaid |
| Prompt injection (LLM01) via the model text | User text fenced as untrusted data; the LLM can only return JSON that passes the schema |
| Insecure output handling (LLM05) | Categories from an allow-list, element ids must exist, max 15 threats, markup stripped, tagged `llm` |
| Unbounded consumption (LLM10) | Hourly call budget, token metrics and alert, max tokens, timeout |
| Data leaving to an LLM provider | LLM off by default; local Ollama preferred; provider error bodies not echoed |
| Supply chain | Pinned base image digests, SBOM, Trivy, pip-audit, Dependabot, signed images |
| Secrets | Kubernetes Secret or `existingSecret`; keys can be stored only as hashes; compared as digests; no secrets in logs |
| Spoofing users | SSO with MFA through the company identity provider; SSO headers trusted only with `AITM_TRUST_PROXY=1` |
| Elevation of privilege | Role check on every route; delete needs admin; denied calls audited |
| Tampering with saved data | Parameterized SQL; LIKE wildcards escaped; restore runs an integrity check; schema newer than the app refused |
| Repudiation | Each saved analysis records who created it; audit log for saves, deletes and denials |
| Data loss | Online backups (CronJob in Helm), retention policy, PVC kept on uninstall |

**Open (residual) risks**: none at high or critical in the current model.

**Accepted risks** (recorded in the model with an owner)

- `STRIDE-S-03` CI pipeline: API keys are shared secrets, not mTLS. They are hashed, scoped to `analyst`, audited,
  rate limited and rotated. Revisit by the end of 2027 (workload identity for CI).
- `STRIDE-T-01` ingress: no WAF; the app validates every request. Add a WAF before exposing to the internet.
- `STRIDE-I-04` ingress→app and Prometheus→app over plain HTTP inside the cluster, limited by NetworkPolicy.
  Turn on mesh mTLS where available.
- `STRIDE-I-04` app→database: a local file on the pod's own volume, not a network flow. Use an encrypted
  StorageClass for encryption at rest.

## Limits

- Rules reason only about what the model declares. A missing component or control yields missing or wrong findings.
- Controls are keywords: declaring `waf` does not prove a WAF is configured well.
- `describe` without an LLM is a keyword heuristic that produces a starting draft, not a finished model.
