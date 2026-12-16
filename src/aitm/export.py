"""Report exporters: Markdown (human), SARIF 2.1.0 (code scanning UIs), JSON."""

from __future__ import annotations

import json

from aitm import __version__
from aitm.models import Severity, Status, ThreatReport

SARIF_LEVEL = {
    Severity.critical: "error",
    Severity.high: "error",
    Severity.medium: "warning",
    Severity.low: "note",
    Severity.info: "note",
}
SECURITY_SCORE = {
    Severity.critical: "9.5",
    Severity.high: "8.0",
    Severity.medium: "5.5",
    Severity.low: "3.0",
    Severity.info: "1.0",
}


def _md(s: str) -> str:
    """Escape characters that would break a Markdown table cell or inject HTML."""
    return s.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;").replace("\n", " ")


def to_markdown(r: ThreatReport) -> str:
    s = r.summary
    out = [
        f"# Threat model: {_md(r.model_name)}",
        "",
        f"Generated {r.generated_at} by aitm {r.engine_version}"
        + (f" with LLM `{_md(r.llm_model)}`" if r.llm_used and r.llm_model else " (rule engine only)")
        + ".",
        "",
        "## Summary",
        "",
        f"- **Risk score:** {s.risk_score}/100",
        f"- **Threats:** {s.total} total, {s.open} open, {s.mitigated} mitigated, {s.accepted} accepted",
        "- **Open by severity:** " + ", ".join(f"{k} {v}" for k, v in s.by_severity.items()),
        "- **By framework:** " + ", ".join(f"{k} {v}" for k, v in s.by_framework.items()),
        "",
        "## Data-flow diagram",
        "",
        "```mermaid",
        r.mermaid,
        "```",
        "",
        "## Threats",
        "",
        "| ID | Severity | Status | Category | Element | Threat |",
        "|---|---|---|---|---|---|",
    ]
    for t in r.threats:
        out.append(
            f"| {t.id} | {t.severity.value} | {t.status.value} | {_md(t.category)} | {_md(t.element_id)} "
            f"| {_md(t.title)} |"
        )
    out += ["", "## Details", ""]
    for t in r.threats:
        if t.status != Status.open:
            continue
        out += [
            f"### {t.id} {_md(t.title)}",
            "",
            f"*{_md(t.category)} | severity {t.severity.value} (likelihood {t.likelihood}, impact {t.impact})"
            f" | source {t.source}*",
            "",
            _md(t.description),
            "",
            "Mitigations:",
            *[f"- {_md(m)}" for m in t.mitigations],
            "",
            "Closing control keys: " + ", ".join(f"`{_md(c)}`" for c in t.controls),
            "",
            "References: " + ", ".join(_md(x) for x in t.references) if t.references else "",
            "",
        ]
    accepted = [t for t in r.threats if t.status == Status.accepted]
    if accepted:
        out += ["## Accepted risks", ""]
        out += [f"- {t.id} {_md(t.title)}: {_md(t.acceptance or '')}" for t in accepted]
        out.append("")
    if r.suggested_controls:
        out += ["## Suggested controls (add to the model and re-run)", ""]
        for el, ctrls in r.suggested_controls.items():
            out.append(f"- `{_md(el)}`: " + ", ".join(f"`{_md(c)}`" for c in ctrls))
        out.append("")
    if r.llm_notes:
        out += ["## LLM notes", "", *[f"- {_md(n)}" for n in r.llm_notes], ""]
    return "\n".join(out)


def to_sarif(r: ThreatReport, model_path: str = "threatmodel.yaml") -> dict:
    rules: dict[str, dict] = {}
    results = []
    for t in r.threats:
        if t.status != Status.open:
            continue
        rules.setdefault(
            t.rule_id,
            {
                "id": t.rule_id,
                "name": t.rule_id.replace("-", ""),
                "shortDescription": {"text": t.category},
                "helpUri": "https://owasp.org/www-community/Threat_Modeling",
                "help": {"text": " ".join(t.mitigations)},
                "properties": {
                    "tags": ["security", "threat-model", t.framework],
                    "security-severity": SECURITY_SCORE[t.severity],
                },
            },
        )
        results.append(
            {
                "ruleId": t.rule_id,
                "level": SARIF_LEVEL[t.severity],
                "message": {"text": f"{t.title}: {t.description}"},
                "locations": [
                    {
                        "physicalLocation": {"artifactLocation": {"uri": model_path}, "region": {"startLine": 1}},
                        "logicalLocations": [{"name": t.element_id, "kind": t.element_kind}],
                    }
                ],
                "partialFingerprints": {"threatId": t.id},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "aitm",
                        "version": __version__,
                        "informationUri": "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def to_json(r: ThreatReport) -> str:
    return json.dumps(r.model_dump(mode="json"), indent=2)
