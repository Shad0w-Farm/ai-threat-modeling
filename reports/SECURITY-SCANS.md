# Security scan results

Run on 2026-12-16 against version 0.2.0 on `main`. All tools are free. CI re-runs them on every push.

| Check | Tool | Result |
|---|---|---|
| Unit and integration tests | pytest | 108 passed, 97.7% line coverage (gate 85%) |
| Lint, incl. security rules (S) | Ruff | Clean |
| Python SAST (src and scripts) | Bandit | No issues |
| SAST (Python, browser JS, secrets, Dockerfile) | Semgrep community rules | Runs in CI on every push (0 real findings at 0.1.0) |
| Runtime dependency CVEs | pip-audit (pyproject deps) | No known vulnerabilities |
| Dockerfile lint | hadolint | Clean |
| Image CVEs and secrets | Trivy image (distroless Debian 13 base) | 0 fixable HIGH/CRITICAL, 0 secrets |
| Kubernetes / Helm misconfiguration | Trivy config (default and enterprise values) | 0 HIGH/CRITICAL; 2 MEDIUM accepted (below) |
| Manifest schema | helm lint --strict, kubeconform -strict | Valid, incl. all 32 value combinations the demo page generates |
| Offline install | `scripts/airgap-bundle.sh` | Bundle loads, starts with auth on, wheels install with `--no-index` |
| Self threat model | aitm (`--fail-on high`) | 29 threats: 24 mitigated, 5 accepted, 0 open, risk 0 |

## Triage

- **Trivy KSV-01010 (MEDIUM) "secrets in env"**: false positive. It matches env names containing `KEY`
  (`AITM_API_KEYS_FILE`, `AITM_LLM_API_KEY`); the values come from a Kubernetes Secret, not the manifest.
- **Trivy KSV-0125 (MEDIUM) "trusted registries"**: policy check; `ghcr.io/shad0w-farm` is not on Trivy's default
  list. Accepted; enforce with an admission policy in the target cluster.
- **Semgrep `missing-image-version` (Dockerfile)**: false positive. `FROM` uses build args that default to images
  pinned by digest.
- **Semgrep parse errors on Helm templates**: expected, templates are not plain YAML. Rendered output is scanned instead.
- **Trivy image, unfixed OS CVEs**: all in Debian 13 base packages with no fix released. The image has no shell or
  package manager; CI fails as soon as a fix exists (`--ignore-unfixed`). Dependabot and digest pins keep the base
  current.
- **pip-audit on the dev environment**: advisories in Semgrep's own dependencies are dev tools and not in the image.
  Runtime dependencies are clean.
