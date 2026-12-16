"""Runs the rule catalogue over a system model and scores the results."""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from datetime import UTC, date, datetime

from aitm import __version__
from aitm.engine.context import Context
from aitm.engine.diagram import to_mermaid
from aitm.engine.rules import RULES, Rule
from aitm.models import (
    SEVERITY_ORDER,
    Component,
    DataFlow,
    Severity,
    Status,
    Summary,
    SystemModel,
    Threat,
    ThreatReport,
)

SEVERITY_WEIGHT = {Severity.critical: 10, Severity.high: 6, Severity.medium: 3, Severity.low: 1, Severity.info: 0}


def severity_from(likelihood: int, impact: int) -> Severity:
    score = likelihood * impact
    if score >= 20:
        return Severity.critical
    if score >= 12:
        return Severity.high
    if score >= 6:
        return Severity.medium
    if score >= 3:
        return Severity.low
    return Severity.info


def _threat_id(rule_id: str, element_id: str) -> str:
    digest = hashlib.sha256(f"{rule_id}|{element_id}".encode()).hexdigest()[:8]
    return f"T-{digest}"


def _flow_label(ctx: Context, f: DataFlow) -> str:
    return f.name or f"{ctx.comp(f.source).label} -> {ctx.comp(f.target).label}"


def _apply(ctx: Context, rule: Rule, element: Component | DataFlow) -> Threat:
    likelihood, impact = rule.likelihood, rule.impact
    if isinstance(element, Component):
        kind, eid, name = "component", element.id, element.label
        if element.internet_facing:
            likelihood += 1
        sensitive = ctx.sensitive(element)
        if sensitive & {"credentials", "secrets", "payment", "phi", "keys"}:
            impact += 1
        controls_present = set(element.controls)
        fmt = {"name": name, "sensitive": ", ".join(sorted(sensitive)) or "none"}
    else:
        kind, eid, name = "flow", element.id or "", _flow_label(ctx, element)
        if ctx.inbound_to_higher_trust(element):
            likelihood += 1
        if element.sensitive:
            impact += 1
        target = ctx.comp(element.target)
        # flow threats can be closed by controls on the flow or on its receiving end
        controls_present = set(element.controls) | set(target.controls)
        if element.is_encrypted:
            controls_present.add("tls")
        if element.protocol.lower() == "mtls":
            controls_present.add("mtls")
        fmt = {
            "name": name,
            "protocol": element.protocol,
            "target": target.label,
            "sensitive": ", ".join(sorted(element.sensitive)) or "none",
        }
    likelihood, impact = min(likelihood, 5), min(impact, 5)
    mitigated = bool(controls_present & set(rule.controls))
    return Threat(
        id=_threat_id(rule.id, eid),
        rule_id=rule.id,
        title=rule.title.format(**fmt),
        description=rule.description.format(**fmt),
        category=f"{rule.framework}:{rule.category}",
        framework=rule.framework,
        element_id=eid,
        element_kind=kind,
        severity=severity_from(likelihood, impact),
        likelihood=likelihood,
        impact=impact,
        status=Status.mitigated if mitigated else Status.open,
        mitigations=list(rule.mitigations),
        controls=list(rule.controls),
        references=list(rule.references),
    )


def run_rules(model: SystemModel, frameworks: set[str] | None = None, today: date | None = None) -> list[Threat]:
    ctx = Context.build(model)
    threats: list[Threat] = []
    for rule in RULES:
        if frameworks and rule.framework not in frameworks:
            continue
        elements = model.components if rule.applies_to == "component" else model.data_flows
        for el in elements:
            if rule.matches(ctx, el):
                threats.append(_apply(ctx, rule, el))
    return sort_threats(apply_acceptances(model, threats, today))


def apply_acceptances(model: SystemModel, threats: list[Threat], today: date | None = None) -> list[Threat]:
    """Mark open threats the model owner explicitly accepted (until an optional expiry date)."""
    today = today or datetime.now(UTC).date()
    live = {}
    for a in model.accepted_risks:
        if a.expires and date.fromisoformat(a.expires) < today:
            continue
        live[(a.rule_id, a.element_id)] = a
    for t in threats:
        a = live.get((t.rule_id, t.element_id))
        if a and t.status == Status.open:
            t.status = Status.accepted
            t.acceptance = (
                a.reason + (f" (owner: {a.owner})" if a.owner else "") + (f" (until {a.expires})" if a.expires else "")
            )
    return threats


def sort_threats(threats: list[Threat]) -> list[Threat]:
    return sorted(
        threats, key=lambda t: (t.status != Status.open, -SEVERITY_ORDER[t.severity], t.rule_id, t.element_id)
    )


def summarize(threats: list[Threat]) -> Summary:
    open_threats = [t for t in threats if t.status == Status.open]
    weight = sum(SEVERITY_WEIGHT[t.severity] for t in open_threats)
    max_weight = sum(SEVERITY_WEIGHT[t.severity] for t in threats) or 1
    # risk = share of the possible weighted risk that is still open, scaled by how much there is
    scale = min(1.0, weight / 150)
    risk = round(100 * (0.5 * weight / max_weight + 0.5 * scale)) if open_threats else 0
    return Summary(
        total=len(threats),
        open=len(open_threats),
        mitigated=sum(1 for t in threats if t.status == Status.mitigated),
        accepted=sum(1 for t in threats if t.status == Status.accepted),
        by_severity={s.value: sum(1 for t in open_threats if t.severity == s) for s in Severity},
        by_framework=dict(Counter(t.framework for t in threats)),
        risk_score=risk,
    )


def suggested_controls(threats: list[Threat]) -> dict[str, list[str]]:
    """For each element, the first control key of every open threat: adding these closes them."""
    out: dict[str, set[str]] = defaultdict(set)
    for t in threats:
        if t.status == Status.open and t.controls:
            out[t.element_id].add(t.controls[0])
    return {k: sorted(v) for k, v in sorted(out.items())}


def analyze(model: SystemModel, frameworks: set[str] | None = None) -> ThreatReport:
    threats = run_rules(model, frameworks)
    return build_report(model, threats)


def build_report(
    model: SystemModel, threats: list[Threat], llm_model: str | None = None, llm_notes: list[str] | None = None
) -> ThreatReport:
    threats = sort_threats(threats)
    return ThreatReport(
        model_name=model.name,
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
        engine_version=__version__,
        llm_used=llm_model is not None,
        llm_model=llm_model,
        llm_notes=llm_notes or [],
        summary=summarize(threats),
        threats=threats,
        suggested_controls=suggested_controls(threats),
        mermaid=to_mermaid(model, threats),
    )
