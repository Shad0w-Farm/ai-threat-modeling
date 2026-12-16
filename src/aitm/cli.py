"""Command line: threat modeling as code, for laptops and CI pipelines.

aitm analyze model.yaml --format markdown -o threat-model.md
aitm analyze model.yaml --format sarif -o aitm.sarif --fail-on high
aitm describe "React app calling a FastAPI backend with Postgres and an LLM" > model.yaml
aitm serve --port 8000
aitm keygen --name ci --role analyst          # new API key + hashed entry for AITM_API_KEYS_FILE
aitm check-config                             # validate env settings before deploying
aitm db backup /backups/aitm-$(date +%F).db   # online backup when AITM_DB_PATH is set
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml
from pydantic import ValidationError

from aitm import __version__
from aitm.describe import describe_to_model
from aitm.engine import build_report, run_rules
from aitm.export import to_json, to_markdown, to_sarif
from aitm.llm import LLMError, assist, build_provider
from aitm.models import SEVERITY_ORDER, Severity, Status, SystemModel


def _load(path: str) -> SystemModel:
    text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    return SystemModel.model_validate(data)


def cmd_analyze(a: argparse.Namespace) -> int:
    try:
        model = _load(a.model)
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        print(f"error: cannot load model: {exc}", file=sys.stderr)
        return 2
    threats = run_rules(model, set(a.framework) if a.framework else None)
    notes: list[str] = []
    llm_model = None
    if a.llm:
        provider = build_provider()
        if provider is None:
            print("error: --llm given but AITM_LLM_PROVIDER is not set", file=sys.stderr)
            return 2
        try:
            extra, notes = assist.enrich(provider, model, threats)
            threats += extra
            llm_model = provider.model
        except LLMError as exc:
            notes = [f"LLM enrichment skipped: {exc}"]
    report = build_report(model, threats, llm_model=llm_model, llm_notes=notes)
    if a.format == "markdown":
        out = to_markdown(report)
    elif a.format == "sarif":
        out = json.dumps(to_sarif(report, a.model if a.model != "-" else "threatmodel.yaml"), indent=2)
    else:
        out = to_json(report)
    if a.output:
        Path(a.output).write_text(out, encoding="utf-8")
    else:
        print(out)
    s = report.summary
    print(
        f"aitm: {s.total} threats, {s.open} open ({', '.join(f'{k} {v}' for k, v in s.by_severity.items() if v)})"
        f", risk {s.risk_score}/100",
        file=sys.stderr,
    )
    if a.fail_on:
        floor = SEVERITY_ORDER[Severity(a.fail_on)]
        if any(t.status == Status.open and SEVERITY_ORDER[t.severity] >= floor for t in report.threats):
            print(f"aitm: failing because open threats at or above '{a.fail_on}' remain", file=sys.stderr)
            return 1
    return 0


def cmd_describe(a: argparse.Namespace) -> int:
    text = sys.stdin.read() if a.text == "-" else a.text
    model = None
    if a.llm:
        provider = build_provider()
        if provider is None:
            print("error: --llm given but AITM_LLM_PROVIDER is not set", file=sys.stderr)
            return 2
        try:
            model = assist.describe(provider, text)
        except LLMError as exc:
            print(f"warning: LLM failed ({exc}); using keyword heuristic", file=sys.stderr)
    model = model or describe_to_model(text, a.name)
    print(yaml.safe_dump(model.model_dump(mode="json", exclude_none=True), sort_keys=False))
    return 0


def cmd_keygen(a: argparse.Namespace) -> int:
    from aitm.auth import ROLES, hash_key, new_key

    if a.role not in ROLES:  # pragma: no cover - argparse already restricts this
        return 2
    key = new_key()
    print(f"# API key for '{a.name}' (role {a.role}). Shown once: give it to the client, do not commit it.")
    print(f"# {key}")
    print("# Add this entry to the file referenced by AITM_API_KEYS_FILE:")
    print(yaml.safe_dump([{"name": a.name, "role": a.role, "sha256": hash_key(key)}], sort_keys=False).rstrip())
    return 0


def cmd_check_config(_: argparse.Namespace) -> int:
    from aitm.api import Settings
    from aitm.auth import AuthConfigError
    from aitm.store import Store, StoreError

    try:
        s = Settings()
    except (AuthConfigError, ValueError) as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    a = s.auth
    print(
        f"auth: {'enabled' if a.enabled else 'OFF (everyone is admin)'}; api keys: {len(a.keys)}; "
        f"sso header: {a.proxy_header or '-'}; trust proxy: {a.trust_proxy}"
    )
    print(f"rate limit: {s.rate_per_min}/min per client; max body: {s.max_body} bytes")
    print(f"llm: {s.llm.provider} ({s.llm.model if s.llm.provider != 'none' else 'rules only'})")
    if s.db_path:
        try:
            st = Store(s.db_path, s.retention_days)
            print(f"storage: {s.db_path} (schema v{st.version()}, {st.count()} analyses)")
            st.close()
        except (StoreError, OSError) as exc:
            print(f"config error: database: {exc}", file=sys.stderr)
            return 2
    else:
        print("storage: off (stateless)")
    return 0


def cmd_db(a: argparse.Namespace) -> int:
    import os

    from aitm.store import Store, StoreError, restore

    path = a.db or os.environ.get("AITM_DB_PATH", "")
    if not path:
        print("error: set AITM_DB_PATH or pass --db", file=sys.stderr)
        return 2
    try:
        if a.action == "backup":
            st = Store(path)
            out = st.backup(a.file)
            st.close()
            print(f"backup written to {out}")
        elif a.action == "restore":
            restore(a.file, path)
            print(f"restored {a.file} into {path}; start the app to apply any migrations")
        else:
            st = Store(path)
            print(f"database {path} is at schema v{st.version()}")
            st.close()
    except (StoreError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_serve(a: argparse.Namespace) -> int:  # pragma: no cover - thin wrapper
    import uvicorn

    uvicorn.run(
        "aitm.api:create_app",
        factory=True,
        host=a.host,
        port=a.port,
        proxy_headers=False,
        server_header=False,
        log_config=None,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="aitm", description="AI threat modeling")
    p.add_argument("--version", action="version", version=f"aitm {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    an = sub.add_parser("analyze", help="threat model a YAML/JSON system model")
    an.add_argument("model", help="path to model.yaml, or - for stdin")
    an.add_argument("-f", "--format", choices=["markdown", "json", "sarif"], default="markdown")
    an.add_argument("-o", "--output")
    an.add_argument("--framework", action="append", choices=["STRIDE", "OWASP-LLM", "LINDDUN"])
    an.add_argument("--fail-on", choices=[s.value for s in Severity if s != Severity.info])
    an.add_argument("--llm", action="store_true", help="add LLM-suggested threats (needs AITM_LLM_* env)")
    an.set_defaults(func=cmd_analyze)

    de = sub.add_parser("describe", help="draft a model from a plain-English description")
    de.add_argument("text", help="description text, or - for stdin")
    de.add_argument("--name")
    de.add_argument("--llm", action="store_true")
    de.set_defaults(func=cmd_describe)

    sv = sub.add_parser("serve", help="run the web UI and API")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.set_defaults(func=cmd_serve)

    kg = sub.add_parser("keygen", help="create an API key and its hashed config entry")
    kg.add_argument("--name", required=True)
    kg.add_argument("--role", choices=["viewer", "analyst", "admin"], default="analyst")
    kg.set_defaults(func=cmd_keygen)

    cc = sub.add_parser("check-config", help="validate the AITM_* environment settings")
    cc.set_defaults(func=cmd_check_config)

    db = sub.add_parser("db", help="database maintenance (when AITM_DB_PATH is set)")
    db.add_argument("action", choices=["backup", "restore", "migrate"])
    db.add_argument("file", nargs="?", help="backup file (for backup and restore)")
    db.add_argument("--db", help="database path (default: AITM_DB_PATH)")
    db.set_defaults(func=cmd_db)

    a = p.parse_args(argv)
    if a.cmd == "db" and a.action in {"backup", "restore"} and not a.file:
        p.error(f"db {a.action} needs a file")
    return a.func(a)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
