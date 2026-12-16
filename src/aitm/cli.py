"""Command line: threat modeling as code, for laptops and CI pipelines.

aitm analyze model.yaml --format markdown -o threat-model.md
aitm analyze model.yaml --format sarif -o aitm.sarif --fail-on high
aitm describe "React app calling a FastAPI backend with Postgres and an LLM" > model.yaml
aitm serve --port 8000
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

    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
