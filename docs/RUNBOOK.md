# Runbook

Service: `aitm`. Health: `GET /healthz` (process up), `GET /readyz` (ready to serve; fails if the database is
unreachable). Metrics: `GET /metrics`. Logs: JSON on stdout, one line per request with `request_id` (also
returned in the `X-Request-ID` header), the user and the role. Audit events use the logger `aitm.audit`.

Two modes. **Stateless** (no `AITM_DB_PATH`): restarting a pod loses nothing. **With saved analyses**
(`AITM_DB_PATH`, Helm `persistence.enabled`): one replica, SQLite on a volume; see Backups below.
Installation and configuration are in [ENTERPRISE.md](ENTERPRISE.md).

## Everyday operations

| Task | Command |
|---|---|
| Status | `kubectl -n aitm get deploy,pods,hpa` |
| Logs for one request | `kubectl -n aitm logs -l app.kubernetes.io/name=aitm --since=1h \| grep <request_id>` |
| Restart | `kubectl -n aitm rollout restart deploy/aitm` |
| Upgrade | `helm upgrade aitm deploy/helm/aitm -n aitm --set image.digest=sha256:...` |
| Roll back | `helm rollback aitm -n aitm` |
| Check settings | `kubectl -n aitm exec deploy/aitm -- python3 -m aitm check-config` |
| New API key | `python3 -m aitm keygen --name <who> --role viewer\|analyst\|admin`; add the YAML entry to the keys Secret, restart |
| Rotate API keys | Add the new key next to the old one, restart, move clients, remove the old key, restart |
| Turn the LLM off | `helm upgrade ... --set config.llm.provider=none` (reports fall back to rules only) |
| Local stack | `docker compose up -d` (add `--profile tls --profile monitoring`, or `make up-all`) |
| Who did what | `kubectl -n aitm logs deploy/aitm \| grep aitm.audit` |

## Alerts

### AitmDown
Prometheus cannot scrape the service for 2 minutes.
1. `kubectl -n aitm get pods` and `kubectl describe pod` for crash loops, OOMKilled or image pull errors.
2. Check the last rollout: `helm history aitm -n aitm`; roll back if it started after a release.
3. If pods are healthy, check the NetworkPolicy allows the Prometheus namespace (`networkPolicy.ingressFrom`).

### AitmHighErrorRate
More than 5% of requests return 5xx for 5 minutes.
1. Find failing routes on the Grafana "Responses by status" panel.
2. Read logs for those requests (`level":"ERROR"`). A bad input should give 4xx; a 5xx is a bug: capture the
   input (without secrets), roll back if it started with a release, open an issue with the request id.

### AitmSlowAnalyses
p95 of `/api/v1/analyze` above 10 s. Usually the LLM.
1. Check "LLM calls by outcome". If the LLM is slow, lower `AITM_LLM_TIMEOUT`, use a smaller model, or turn the LLM off.
2. Without the LLM, analysis takes milliseconds; check CPU throttling (`kubectl top pods`) and the HPA.

### AitmLLMFailing
All LLM calls fail for 15 minutes. Reports still work (rules only), so this is not urgent.
Check the endpoint is reachable (NetworkPolicy `llmEgress`), the key is valid, the model name exists, and the
provider's status page. Outcomes: `error` (network, HTTP or the hourly budget reached; the log line says which) and `bad_output` (not valid JSON).

### AitmLLMTokenSpike
More than 2M LLM tokens in an hour. On a paid provider this costs money.
1. Check who is calling (rate-limit and request logs by client).
2. Lower `AITM_LLM_MAX_CALLS_PER_HOUR` or turn the LLM off until understood. Rotate keys if abused.

### AitmRateLimited
Clients are being rejected with 429. Usually a CI job in a loop or a missing `AITM_TRUST_PROXY=1` behind an
ingress (all clients look like one IP). Fix the client or the setting; raise the limit only if traffic is legitimate.

### Someone gets 403
The audit log has a `denied` event with the user, their role and the role the route needs. Give them a key
with a higher role, or add their group to `AITM_ROLE_MAP`. A 401 means no valid key or SSO header reached the
app: check the proxy passes the header and `AITM_TRUST_PROXY=1` is set.

## Backups and data
Stateless mode: nothing to back up. Threat models live in the users' repositories; dashboards and alert rules
are in git.

With saved analyses:

| Task | Command |
|---|---|
| Backup now (online) | `kubectl -n aitm exec deploy/aitm -- python3 -m aitm db backup /data/backups/manual.db` |
| Backup (Compose) | `make backup` (writes to `./backups`) |
| Nightly backups | Helm `persistence.backup.enabled: true`; files in `/data/backups`, newest N kept |
| Copy a backup off the volume | `kubectl -n aitm cp <pod>:/data/backups/<file> ./<file>` (or your volume snapshot tool) |
| Restore | Scale to 0, mount the volume in a one-off pod, `python3 -m aitm db restore <file>`, scale back to 1 |
| Schema version | `python3 -m aitm check-config` shows it; migrations run at startup |

The restore checks the file's integrity and refuses a database from a newer aitm version. Test a restore at
least once a quarter.

## Security incidents
- Suspected key leak: rotate keys (above), review logs for the leaked key's period.
- Vulnerable dependency: Dependabot opens a PR; CI blocks images with fixable HIGH/CRITICAL CVEs.
- Prompt injection reported: LLM output can only add schema-checked threats tagged `llm`; collect the input and add a test.
