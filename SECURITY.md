# Security policy

## Supported versions

Security fixes go into the latest minor release. Upgrade to get them.

## Reporting a vulnerability

Please report privately, not in a public issue. Use GitHub's
**Security > Report a vulnerability** on this repository. Include the version, how to reproduce it,
and the impact you see. You should get an answer within a week.

## How aitm protects itself

- Authentication and roles on every API route; `AITM_REQUIRE_AUTH` to refuse unauthenticated starts.
- API keys compared as SHA-256 digests in constant time; a hashed keys file so plain keys need not
  be stored.
- Input limits: request body size, YAML parsed with `safe_load`, models validated with strict schemas,
  per-client rate limit.
- LLM output treated as untrusted: schema-validated, never executed, with an hourly call budget.
- Container runs as non-root on a read-only filesystem with no capabilities; distroless base pinned
  by digest.
- CI runs Bandit, Semgrep, pip-audit, Trivy (image, filesystem and config), hadolint and the tool's
  own threat model on every push. `reports/SECURITY-SCANS.md` has the latest results.

The tool's own threat model is in `threatmodels/aitm.yaml` and `docs/DESIGN.md`.
