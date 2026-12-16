# Contributing

Thanks for helping. Everything you need runs locally and costs nothing.

```bash
make dev        # venv, editable install, server with auto-reload on :8000
make test       # pytest with coverage (must stay at or above 85%)
make lint       # ruff check and format check
make scan       # bandit, pip-audit and the tool's own threat model
make helm       # lint and render the Helm chart (needs helm)
```

- Keep pull requests small and focused, with a test for each change in behavior.
- New threat rules go in `src/aitm/engine/rules.py` with a test that a matching model triggers them and a
  clean model does not.
- New settings: read them in one place, add them to `.env.example`, `compose.yaml`, the Helm
  `configmap.yaml` and `values.yaml`, and the settings table in `docs/ENTERPRISE.md`.
- Database changes: bump `SCHEMA_VERSION` in `src/aitm/store.py` and add a migration step. Never
  change an existing step.
- Add a line to `CHANGELOG.md` under the next version.
- Do not commit secrets, real architecture files from your employer, or API keys. CI scans for secrets.
