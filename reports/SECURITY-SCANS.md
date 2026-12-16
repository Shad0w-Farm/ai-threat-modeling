# Security scan results

Run on 2026-12-16 against commit on `main`. All tools are free. CI re-runs them on every push.

| Check | Tool | Result |
|---|---|---|
| Unit and integration tests | pytest | 90 passed, 97.7% line coverage (gate 85%) |
| Lint, incl. security rules (S) | Ruff | Clean |
| Python SAST | Bandit | No issues |
| SAST (Python, FastAPI, browser JS, secrets, Dockerfile, Kubernetes) | Semgrep community rules | 0 real findings (2 false positives, below) |
| Runtime dependency CVEs | pip-audit (pyproject deps) | No known vulnerabilities |
| Dockerfile lint | hadolint | Clean |
| Image CVEs | Trivy image (distroless Debian 13 base) | 0 fixable HIGH/CRITICAL; 0 in Python packages |
| Kubernetes / Helm misconfiguration | Trivy config | 0 HIGH/CRITICAL; 1 MEDIUM (below) |
| Manifest schema | helm lint --strict, kubeconform -strict | Valid (8 resources by default, 11 with all options) |
| Self threat model | aitm (`--fail-on critical`) | 25 threats: 20 mitigated, 3 accepted, 2 open high |

## Triage

- **Semgrep `missing-image-version` (Dockerfile, 2)**: false positive. `FROM` uses build args that default to
  images pinned by digest.
- **Semgrep, earlier run**: the one real finding was `innerHTML` in `app.js` (rendering the Mermaid SVG). Fixed: the SVG
  is parsed with `DOMParser` and imported as nodes; the page also has CSP `script-src 'self'`.
- **Semgrep parse errors on Helm templates**: expected, templates are not plain YAML. Rendered output is scanned instead.
- **Trivy KSV-0125 (MEDIUM) "trusted registries"**: policy check; `ghcr.io/shad0w-farm` is not on Trivy's default
  list. Accepted; enforce with an admission policy in the target cluster.
- **Trivy image, unfixed OS CVEs (39 HIGH, 148 MEDIUM, 57 LOW, 13 UNKNOWN)**: all in Debian 13 base packages with no fix
  released. The image has no shell or package manager; CI fails as soon as a fix exists (`--ignore-unfixed`).
  Dependabot and digest pins keep the base current.
- **pip-audit on the dev environment**: `mcp` and `wcmatch` advisories come from Semgrep's own dependencies, which are
  dev tools and not in the image. Runtime dependencies are clean.
