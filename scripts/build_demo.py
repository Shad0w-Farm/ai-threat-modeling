"""Build docs/demo/index.html: an offline, interactive demo and admin guide.

Runs the real rule engine on the bundled examples and inlines the results, so the page needs no
server and no network. Run after changing rules, examples or the template:

    python scripts/build_demo.py
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from aitm import __version__
from aitm.engine import RULES, analyze
from aitm.engine.context import Context
from aitm.models import SystemModel

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ["rag-support-agent", "web-shop", "aitm-self"]
TEMPLATE = ROOT / "docs" / "demo" / "template.html"
OUT = ROOT / "docs" / "demo" / "index.html"


def example(name: str) -> dict:
    text = (ROOT / "src" / "aitm" / "examples" / f"{name}.yaml").read_text(encoding="utf-8")
    model = SystemModel.model_validate(yaml.safe_load(text))
    ctx = Context.build(model)
    report = analyze(model)
    flows = {f.id: f for f in model.data_flows}
    threats = []
    for t in report.threats:
        if t.element_kind == "flow":
            f = flows[t.element_id]
            owners = [f.id, f.target]  # controls on the flow or its receiving end close it
            implicit = (["tls"] if f.is_encrypted else []) + (["mtls"] if f.protocol.lower() == "mtls" else [])
        else:
            owners, implicit = [t.element_id], []
        threats.append(
            {
                "id": t.id,
                "rule": t.rule_id,
                "title": t.title,
                "desc": t.description,
                "fw": t.framework,
                "cat": t.category.split(":", 1)[1],
                "el": t.element_id,
                "kind": t.element_kind,
                "sev": t.severity.value,
                "l": t.likelihood,
                "i": t.impact,
                "status": t.status.value,
                "mit": t.mitigations,
                "ctl": t.controls,
                "refs": t.references,
                "acc": t.acceptance,
                "owners": owners,
                "implicit": implicit,
            }
        )
    return {
        "key": name,
        "name": model.name,
        "desc": " ".join((model.description or "").split()),
        "yaml": text,
        "zones": [{"id": z.id, "name": z.name or z.id, "trust": z.trust} for z in model.trust_zones],
        "comps": [
            {
                "id": c.id,
                "name": c.label,
                "type": c.type.value,
                "zone": c.trust_zone,
                "ctl": list(c.controls),
                "web": c.internet_facing,
                "data": list(c.data),
            }
            for c in model.components
        ],
        "flows": [
            {
                "id": f.id,
                "s": f.source,
                "t": f.target,
                "p": f.protocol,
                "ctl": list(f.controls),
                "x": ctx.crosses_boundary(f),
            }
            for f in model.data_flows
        ],
        "threats": threats,
        "summary": report.summary.model_dump(),
    }


def main() -> None:
    data = {
        "version": __version__,
        "rules": [
            {"id": r.id, "fw": r.framework, "cat": r.category, "title": r.title, "ctl": list(r.controls)} for r in RULES
        ],
        "examples": [example(n) for n in EXAMPLES],
    }
    blob = json.dumps(data, separators=(",", ":"), ensure_ascii=False).replace("</", "<\\/")
    html = TEMPLATE.read_text(encoding="utf-8").replace("__DATA__", blob).replace("__VERSION__", __version__)
    OUT.write_text(html, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(html) // 1024} KiB)")


if __name__ == "__main__":
    main()
