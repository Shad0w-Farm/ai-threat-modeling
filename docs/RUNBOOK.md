# Runbook

Service: `aitm` (stateless). Health: `GET /healthz` (process up), `GET /readyz` (ready to serve).
Metrics: `GET /metrics`. Logs: JSON on stdout, one line per request with `request_id` (also returned in the
`X-Request-ID` header). No database and no persistent volume: restarting a pod loses nothing.

## Everyday operations

| Task | Command |
|---|---|
| Status | `kubectl -n aitm get deploy,pods,hpa` |
| Logs for one request | `kubectl -n aitm logs -l app.kubernetes.io/name=aitm --since=1h \| grep <request_id>` |
| Restart | `kubectl -n aitm rollout restart deploy/aitm` |
| Upgrade | `helm upgrade aitm deploy/helm/aitm -n aitm --set image.digest=sha256:...` |
| Roll back | `helm rollback aitm -n aitm` |
| Rotate API keys | Update the Secret (add the new key next to the old one, comma separated), restart, move clients, remove the old key, restart |
| Turn the LLM off | `helm upgrade ... --set config.llm.provider=none` (reports fall back to rules only) |
| Local stack | `GRAFANA_ADMIN_PASSWORD=... docker compose -f deploy/compose/docker-compose.yml up -d` |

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

## Backups and data
Nothing to back up. Threat models live in the users' repositories. Grafana dashboards and alert rules are in git.

## Security incidents
- Suspected key leak: rotate keys (above), review logs for the leaked key's period.
- Vulnerable dependency: Dependabot opens a PR; CI blocks images with fixable HIGH/CRITICAL CVEs.
- Prompt injection reported: LLM output can only add schema-checked threats tagged `llm`; collect the input and add a test.
