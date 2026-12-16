# Running aitm in a company (admin guide)

This guide is for whoever installs and runs aitm: on a laptop, on one server, on Kubernetes, or on a
network with no internet. Everything here is free and open source. Nothing needs an account, and no
step sends data outside your network unless you turn on an external LLM yourself.

An interactive version of this guide, with a live demo and a config generator, is in
[`docs/demo/index.html`](demo/index.html). Open it in any browser; it works offline.

## Contents

1. [Pick a deployment](#1-pick-a-deployment)
2. [Laptop or single server (Docker Compose)](#2-laptop-or-single-server-docker-compose)
3. [Kubernetes (Helm)](#3-kubernetes-helm)
4. [Air-gapped networks](#4-air-gapped-networks)
5. [Authentication, roles and single sign-on](#5-authentication-roles-and-single-sign-on)
6. [HTTPS](#6-https)
7. [Saved analyses, retention and backups](#7-saved-analyses-retention-and-backups)
8. [Upgrades](#8-upgrades)
9. [Monitoring and audit](#9-monitoring-and-audit)
10. [Optional LLM](#10-optional-llm)
11. [Hardening checklist](#11-hardening-checklist)
12. [If you forked the repository](#12-if-you-forked-the-repository)
13. [Settings reference](#13-settings-reference)

## 1. Pick a deployment

| You want | Use | Saved analyses | Scale |
|---|---|---|---|
| Try it on a laptop | `docker compose up -d` | yes, in a Docker volume | 1 instance |
| A team server | Compose with `tls` and `monitoring` profiles | yes | 1 instance |
| A company service | Helm with `values-enterprise.yaml` | yes, on a PersistentVolume, nightly backup | 1 replica |
| A stateless API for CI pipelines | Helm with persistence off | no (analyze and report only) | 2 to 6 replicas (HPA) |
| No internet at all | The air-gap bundle, then either of the above | as above | as above |
| Just the CLI in a pipeline | `pip install` or the container, or the GitHub Action | no | n/a |

Saved analyses use SQLite, which has a single writer. That is why a deployment with persistence runs
one replica. aitm is small (one request is milliseconds of CPU), so one replica serves a large team.
If you need more, run a stateless pool for CI next to one stateful instance for the UI.

## 2. Laptop or single server (Docker Compose)

Needs Docker with Compose v2.

```bash
git clone https://github.com/<owner>/ai-threat-modeling.git && cd ai-threat-modeling
cp .env.example .env          # optional; every setting has a safe default
docker compose up -d          # or: make up
open http://localhost:8000    # the UI; the API is under /api/v1, docs at /docs
```

The app listens on `127.0.0.1` only. To reach it from other machines, use the `tls` profile below or
set `AITM_BIND=0.0.0.0` behind a firewall.

Profiles add optional parts:

```bash
docker compose --profile tls up -d          # HTTPS on https://localhost:8443 (Caddy, local CA)
docker compose --profile monitoring up -d   # Prometheus :9090 and Grafana :3000 with a dashboard
docker compose --profile llm up -d          # a local Ollama for the optional LLM (see section 10)
make up-all                                 # tls + monitoring together
```

The app container runs as a non-root user with a read-only filesystem, no Linux capabilities and
`no-new-privileges`. Its only writable places are the `aitm-data` volume and a tmpfs.

Useful commands:

```bash
make check                          # print the effective settings (auth, storage, LLM)
make keygen NAME=alice ROLE=admin   # make an API key and its hashed entry
make backup                         # online backup into ./backups
make logs                           # follow the logs
make down                           # stop; the data volume stays
```

Without Docker: `python3 -m venv .venv && .venv/bin/pip install .` then
`AITM_DB_PATH=./aitm.db .venv/bin/aitm serve`. Python 3.11 or newer.

## 3. Kubernetes (Helm)

The chart is in `deploy/helm/aitm`. It refuses to install without authentication, so first create
a Secret with at least one key:

```bash
kubectl create namespace aitm
kubectl -n aitm create secret generic aitm-secrets \
  --from-literal=AITM_API_KEYS="admin:admin:$(openssl rand -hex 24)"
helm upgrade --install aitm deploy/helm/aitm -n aitm --set secrets.existingSecret=aitm-secrets
```

For a company cluster, start from `deploy/helm/aitm/values-enterprise.yaml`. It sets:

- single sign-on through the ingress (oauth2-proxy or your identity provider), with a group-to-role map
- hashed API keys for pipelines, from a Secret made with `aitm keygen`
- a PersistentVolume for saved analyses, one-year retention and a nightly backup CronJob
- TLS through cert-manager, a NetworkPolicy, a ServiceMonitor and alert rules

```bash
cp deploy/helm/aitm/values-enterprise.yaml my-values.yaml   # edit hosts, registry, groups
docker run --rm --entrypoint python3 aitm:local -m aitm keygen --name ci --role analyst   # repeat per key
#   -> save the printed YAML entries to keys.yaml; give each plain key to its owner
kubectl -n aitm create secret generic aitm-keys --from-file=keys.yaml
helm upgrade --install aitm deploy/helm/aitm -n aitm -f my-values.yaml
```

The chart blocks unsafe combinations at install time:

- `requireAuth` on with no keys and no SSO
- SSO headers without `trustProxy` (anyone could send the header)
- persistence with autoscaling (SQLite has one writer)

No Helm? `deploy/k8s/aitm.yaml` is the chart rendered with defaults; the header says how to apply it.

What the chart sets for every pod: non-root uid 65532, read-only root filesystem, all capabilities
dropped, seccomp `RuntimeDefault`, no service account token, resource limits, liveness and readiness
probes, a PodDisruptionBudget (stateless mode) and a default-deny NetworkPolicy.

## 4. Air-gapped networks

On a machine with internet access:

```bash
./scripts/airgap-bundle.sh        # or: make airgap
# -> airgap/aitm-airgap-<version>.tar.gz (image, Helm chart, Python wheels, compose files, docs, SHA256SUMS)
```

To include the optional images (Caddy, Prometheus, Grafana, Ollama), pull them first:
`docker compose --profile tls --profile monitoring --profile llm pull`.

Copy the tarball across, then on the offline side:

```bash
tar xzf aitm-airgap-<version>.tar.gz && cd aitm-airgap-<version>
sha256sum -c SHA256SUMS
docker load -i images/aitm.tar                 # and images/extra.tar if present
cp .env.example .env && echo "AITM_IMAGE=aitm:<version>" >> .env
docker compose up -d --no-build
```

For Kubernetes, push the loaded image to your internal registry and install the packaged chart:

```bash
docker tag aitm:<version> registry.internal/security/aitm:<version>
docker push registry.internal/security/aitm:<version>
helm upgrade --install aitm charts/aitm-<version>.tgz -n aitm -f my-values.yaml \
  --set image.repository=registry.internal/security/aitm
```

Without containers: `pip install --no-index --find-links wheels aitm`.

aitm makes no outbound calls of its own. With the LLM off (the default) it needs no network at all.

## 5. Authentication, roles and single sign-on

There are three roles. Each includes the ones below it.

| Role | Can |
|---|---|
| `viewer` | open the UI, list rules and examples, read saved analyses and their reports |
| `analyst` | everything a viewer can, plus run analyses, draft models with the LLM, and save |
| `admin` | everything, plus delete saved analyses |

Callers prove who they are in one of three ways. You can combine them.

**Plain API keys** (`AITM_API_KEYS`): a comma-separated list of `name:role:key`. A bare key gets
`AITM_API_KEY_DEFAULT_ROLE`. Keys must be at least 16 characters. Callers send
`X-API-Key: <key>` or `Authorization: Bearer <key>`.

**Hashed API keys** (`AITM_API_KEYS_FILE`): a YAML file with only SHA-256 hashes, so a leaked config
file does not leak keys. Make entries with `aitm keygen`:

```bash
$ python3 -m aitm keygen --name ci-pipeline --role analyst
# API key for 'ci-pipeline' (role analyst). Shown once: give it to the client, do not commit it.
# aitm_XfXJQ-3sAH...
# Add this entry to the file referenced by AITM_API_KEYS_FILE:
- name: ci-pipeline
  role: analyst
  sha256: 6bf0c0ab91...
```

**Single sign-on through a reverse proxy**: put oauth2-proxy, Pomerium, Authelia or your ingress's
external auth in front of aitm. The proxy signs the user in with your identity provider (Entra ID,
Okta, Google, Keycloak...) and passes their identity in headers:

```bash
AITM_TRUST_PROXY=1
AITM_AUTH_PROXY_HEADER=X-Forwarded-Email
AITM_AUTH_PROXY_GROUPS_HEADER=X-Forwarded-Groups
AITM_ROLE_MAP=security-admins=admin,appsec=analyst
AITM_AUTH_PROXY_DEFAULT_ROLE=viewer
```

Only turn this on when the proxy is the sole way in and it removes those headers from incoming
requests. `deploy/proxy/nginx.conf.example` is a working nginx and oauth2-proxy setup; the Helm
enterprise values do the same with ingress-nginx annotations.

**No auth configured**: every caller is an anonymous admin and the app logs a warning at startup.
That is fine on a laptop. Set `AITM_REQUIRE_AUTH=1` (the Helm default) to make the app refuse to
start without auth.

Check what is in effect at any time with `aitm check-config`, or in the UI under Settings, which
shows who you are signed in as and your role.

## 6. HTTPS

- **Compose:** `docker compose --profile tls up -d` puts Caddy in front on port 8443 with a
  certificate from Caddy's own local CA. For a real hostname, edit `deploy/proxy/Caddyfile` and
  replace `tls internal` with your certificate files or your internal ACME server.
- **Kubernetes:** terminate TLS at the ingress. The enterprise values use cert-manager with a
  `ClusterIssuer` named `company-ca`.
- **nginx:** see `deploy/proxy/nginx.conf.example`.

Keep `/metrics`, `/healthz` and `/readyz` off the public listener. The examples above block them.

## 7. Saved analyses, retention and backups

Set `AITM_DB_PATH` (Compose and the Helm persistence option do this) to turn on saving. The UI gets
a **Saved** tab and the API gets `/api/v1/analyses`.

- **Retention:** `AITM_RETENTION_DAYS=365` deletes saved analyses older than a year, at startup
  and each time an analysis is saved. `0` keeps everything.
- **Online backup** (safe while the app runs):
  `python3 -m aitm db backup /data/backup-2026-12-16.db`, or `make backup` with Compose. The Helm
  CronJob does this nightly and keeps the newest N files on the same volume. Copy them off the
  volume with your usual backup tool (Velero, a storage snapshot, or `kubectl cp`).
- **Restore:** stop the app, then
  `python3 -m aitm db restore /data/backup-2026-12-16.db`. The restore checks the backup's
  integrity first and refuses a file from a newer aitm version.
- **Database file:** standard SQLite in WAL mode. You can inspect it with any SQLite tool.

## 8. Upgrades

1. Read `CHANGELOG.md` for the version you are moving to.
2. Take a backup (section 7).
3. Compose: `git pull && docker compose up -d --build` (or change `AITM_IMAGE`).
   Helm: `helm upgrade aitm deploy/helm/aitm -n aitm -f my-values.yaml`.
4. The app migrates the database schema at startup. `python3 -m aitm db migrate` does it by hand.
5. Rolling back: an older version refuses to open a database that a newer version migrated, so roll
   back by restoring the backup from step 2 along with the older image.

Stateless deployments roll with zero downtime (two replicas and a PodDisruptionBudget). Persistent
ones use the `Recreate` strategy, so expect a few seconds of downtime.

## 9. Monitoring and audit

- `GET /metrics` serves Prometheus metrics: requests, latency, analyses, threats per analysis,
  open critical threats, rate-limited requests, and LLM calls and tokens by outcome. `deploy/monitoring` has a Prometheus config, alert rules and a Grafana
  dashboard, all used by the Compose `monitoring` profile. Helm can create a `ServiceMonitor` and a
  `PrometheusRule`.
- `GET /healthz` is liveness and `GET /readyz` is readiness (it fails if the database is unreachable).
- Logs are JSON lines on stdout, one per request, with the user and role. Ship them with your usual
  collector (Fluent Bit, Vector, Promtail).
- Audit events go to the `aitm.audit` logger: `analysis.saved`, `analysis.deleted` and `denied`
  (a caller tried something their role does not allow). Filter on `"logger": "aitm.audit"`.

## 10. Optional LLM

aitm's rules engine finds threats on its own. An LLM is only used for two extras: drafting a model from
a plain-English description, and adding extra threats the rules missed. It is off by default.

The free option runs on your own hardware:

```bash
docker compose --profile llm up -d
docker compose exec ollama ollama pull qwen2.5:3b
# in .env
AITM_LLM_PROVIDER=ollama
AITM_LLM_BASE_URL=http://ollama:11434/v1
AITM_LLM_MODEL=qwen2.5:3b
docker compose up -d
```

Any OpenAI-compatible endpoint works the same way (vLLM, LiteLLM, LocalAI, or a hosted API). A hosted
API sends your architecture descriptions to that provider and usually costs money; see
`docs/LLM-OPTIONS.md` before you set a key. `AITM_LLM_MAX_CALLS_PER_HOUR` caps calls either way.

## 11. Hardening checklist

- [ ] `AITM_REQUIRE_AUTH=1` (Helm default)
- [ ] API keys stored hashed (`AITM_API_KEYS_FILE`) or in a secret manager, never in git
- [ ] SSO only behind a proxy that strips the identity headers, with `AITM_TRUST_PROXY=1`
- [ ] HTTPS in front; `/metrics`, `/healthz` and `/readyz` not exposed publicly
- [ ] Image pinned by digest, scanned (Trivy), and from your own registry
- [ ] Persistence on a backed-up volume; a restore tested at least once
- [ ] Retention set to match your data policy
- [ ] NetworkPolicy on, LLM egress only if you use an external LLM
- [ ] Logs and audit events shipped to your SIEM
- [ ] Rate limit (`AITM_RATE_LIMIT_PER_MIN`) and body size (`AITM_MAX_BODY_BYTES`) suit your users
- [ ] `aitm check-config` reviewed after every config change

## 12. If you forked the repository

- CI (`.github/workflows/ci.yml`) runs as is on a fork. It pushes the image to
  `ghcr.io/<your-account>/<your-repo>`, which is free for your own packages.
- Change `image.repository` in `deploy/helm/aitm/values.yaml` to your image, or set it at install.
- Releases: bump `version` in `pyproject.toml`, add a `CHANGELOG.md` entry, then push a tag:
  `git tag v0.2.0 && git push origin v0.2.0`. The release workflow builds amd64 and arm64 images,
  an SBOM, the Helm chart and an offline wheel bundle, and attaches them to a GitHub release.
- Image signing with cosign is off by default because keyless signing records the image in the
  public Sigstore log. Turn it on with the repository variable `COSIGN_SIGN=true`.
- On GitLab, `.gitlab-ci.yml` covers test, scan, build and Helm checks.

## 13. Settings reference

All settings are environment variables. Helm maps them from `values.yaml`.

| Variable | Default | What it does |
|---|---|---|
| `AITM_REQUIRE_AUTH` | `0` (Helm: on) | Refuse to start with no auth method |
| `AITM_API_KEYS` | empty | `name:role:key,...` or bare keys |
| `AITM_API_KEY_DEFAULT_ROLE` | `analyst` | Role for bare keys |
| `AITM_API_KEYS_FILE` | empty | YAML file of hashed keys from `aitm keygen` |
| `AITM_TRUST_PROXY` | `0` | Trust `X-Forwarded-For` and the SSO headers |
| `AITM_AUTH_PROXY_HEADER` | empty | Header holding the signed-in user |
| `AITM_AUTH_PROXY_GROUPS_HEADER` | empty | Header holding the user's groups |
| `AITM_ROLE_MAP` | empty | `group=role,...` |
| `AITM_AUTH_PROXY_DEFAULT_ROLE` | `viewer` | Role for SSO users in no mapped group |
| `AITM_DB_PATH` | empty (Compose: `/data/aitm.db`) | SQLite file; empty turns saving off |
| `AITM_RETENTION_DAYS` | `0` | Delete saved analyses older than this |
| `AITM_RATE_LIMIT_PER_MIN` | `60` (Compose: `120`) | Requests per minute per client |
| `AITM_MAX_BODY_BYTES` | `1048576` | Largest request body |
| `AITM_LOG_LEVEL` | `INFO` | Log level |
| `AITM_LLM_PROVIDER` | `none` | `none`, `ollama` or another OpenAI-compatible name |
| `AITM_LLM_BASE_URL` | `http://localhost:11434/v1` | LLM endpoint |
| `AITM_LLM_MODEL` | `qwen2.5:3b` | Model name |
| `AITM_LLM_API_KEY` | empty | Key for a hosted LLM (may cost money) |
| `AITM_LLM_MAX_CALLS_PER_HOUR` | `60` | LLM call budget |
| `AITM_LLM_TIMEOUT` | `120` | Seconds per LLM call |
| `AITM_LLM_MAX_TOKENS` | `2048` | Max tokens per LLM answer |
| `AITM_LLM_TEMPERATURE` | `0.1` | Sampling temperature |
