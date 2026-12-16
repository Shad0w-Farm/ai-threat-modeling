from __future__ import annotations

import pytest
from pydantic import ValidationError

from aitm.engine import RULES, analyze, run_rules
from aitm.engine.analyzer import severity_from, summarize
from aitm.models import Severity, Status, SystemModel

from .conftest import load_example


def model(**kw) -> SystemModel:
    base = {"name": "t", "components": [{"id": "a", "type": "process"}], "data_flows": []}
    base.update(kw)
    return SystemModel.model_validate(base)


# ---------------------------------------------------------------- model validation
def test_duplicate_ids_rejected():
    with pytest.raises(ValidationError, match="duplicate"):
        model(components=[{"id": "a", "type": "process"}, {"id": "a", "type": "data_store"}])


def test_unknown_flow_endpoint_rejected():
    with pytest.raises(ValidationError, match="unknown source"):
        model(data_flows=[{"source": "a", "target": "zzz"}])


@pytest.mark.parametrize("bad", ["has space", "x" * 65, "<script>", ""])
def test_bad_ids_rejected(bad):
    with pytest.raises(ValidationError):
        model(components=[{"id": bad, "type": "process"}])


def test_extra_fields_rejected():
    with pytest.raises(ValidationError):
        model(components=[{"id": "a", "type": "process", "evil": 1}])


def test_default_zones_and_flow_ids():
    m = model(
        components=[{"id": "u", "type": "external_entity", "trust_zone": "internet"}, {"id": "a", "type": "process"}],
        data_flows=[{"source": "u", "target": "a"}],
    )
    assert m.trust("internet") == 0
    assert m.trust("internal") == 6
    assert m.data_flows[0].id == "flow1"


def test_tags_and_controls_normalised():
    m = model(components=[{"id": "a", "type": "process", "controls": ["Rate Limiting", "WAF", "waf", " "]}])
    assert m.components[0].controls == ["rate_limiting", "waf"]


@pytest.mark.parametrize(
    "proto,enc", [("https", True), ("HTTP", False), ("mtls", True), ("postgres", False), ("postgres+tls", True)]
)
def test_encryption_inferred_from_protocol(proto, enc):
    m = model(
        components=[{"id": "a", "type": "process"}, {"id": "b", "type": "data_store"}],
        data_flows=[{"source": "a", "target": "b", "protocol": proto}],
    )
    assert m.data_flows[0].is_encrypted is enc


# ---------------------------------------------------------------- rule catalogue
def test_rule_catalogue_well_formed():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))
    for r in RULES:
        assert r.framework in {"STRIDE", "OWASP-LLM", "LINDDUN"}
        assert r.controls and r.mitigations and r.description
        assert 1 <= r.likelihood <= 5 and 1 <= r.impact <= 5


def test_all_owasp_llm_top10_covered():
    codes = {r.category.split(":")[0] for r in RULES if r.framework == "OWASP-LLM"}
    assert codes == {f"LLM{n:02d}" for n in range(1, 11)}


def test_all_stride_categories_covered():
    cats = {r.category for r in RULES if r.framework == "STRIDE"}
    assert cats == {
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information disclosure",
        "Denial of service",
        "Elevation of privilege",
    }


@pytest.mark.parametrize(
    "score,sev",
    [
        ((5, 4), Severity.critical),
        ((4, 3), Severity.high),
        ((3, 2), Severity.medium),
        ((1, 3), Severity.low),
        ((1, 2), Severity.info),
    ],
)
def test_severity(score, sev):
    assert severity_from(*score) == sev


# ---------------------------------------------------------------- behaviour
def _ids(threats, element=None):
    return {t.rule_id for t in threats if element is None or t.element_id == element}


def test_plaintext_flow_flagged_and_tls_not():
    m = model(
        components=[{"id": "a", "type": "process"}, {"id": "b", "type": "data_store", "data": ["pii"]}],
        data_flows=[
            {"id": "p", "source": "a", "target": "b", "protocol": "http"},
            {"id": "s", "source": "a", "target": "b", "protocol": "https"},
        ],
    )
    t = run_rules(m)
    assert "STRIDE-I-04" in _ids(t, "p")
    assert "STRIDE-I-04" not in _ids(t, "s")


def test_controls_mitigate_threat():
    base = {"id": "api", "type": "process", "internet_facing": True}
    open_ = run_rules(model(components=[base]))
    closed = run_rules(model(components=[{**base, "controls": ["rate_limiting"]}]))
    dos_open = next(t for t in open_ if t.rule_id == "STRIDE-D-01")
    dos_closed = next(t for t in closed if t.rule_id == "STRIDE-D-01")
    assert dos_open.status == Status.open
    assert dos_closed.status == Status.mitigated
    assert dos_open.id == dos_closed.id  # stable ids across runs


def test_internet_facing_raises_likelihood():
    inner = next(t for t in run_rules(model(components=[{"id": "x", "type": "process"}])) if t.rule_id == "STRIDE-T-02")
    outer = next(
        t
        for t in run_rules(model(components=[{"id": "x", "type": "process", "internet_facing": True}]))
        if t.rule_id == "STRIDE-T-02"
    )
    assert outer.likelihood == inner.likelihood + 1


def test_ai_rules_fire_on_rag_example(rag):
    t = run_rules(rag)
    agent = _ids(t, "agent")
    assert {"LLM01-01", "LLM01-02", "LLM02-01", "LLM05-01", "LLM06-01", "LLM10-01"} <= agent
    assert "LLM04-01" in _ids(t, "kb")
    assert "LLM08-01" in _ids(t, "kb")
    assert "LINDDUN-D-01" in _ids(t, "f_agent_llm")


def test_non_ai_system_has_no_llm_threats(shop):
    assert not [t for t in run_rules(shop) if t.framework == "OWASP-LLM"]


def test_framework_filter(rag):
    t = run_rules(rag, {"LINDDUN"})
    assert t and all(x.framework == "LINDDUN" for x in t)


def test_unauthenticated_webhook_flagged(shop):
    t = run_rules(shop)
    assert any(x.rule_id == "STRIDE-S-04" for x in t)


def test_self_model_mostly_mitigated():
    r = analyze(load_example("aitm-self"))
    assert r.summary.mitigated > r.summary.open


def test_summary_and_suggestions(rag):
    r = analyze(rag)
    s = r.summary
    assert s.total == len(r.threats) == s.open + s.mitigated
    assert 0 < s.risk_score <= 100
    assert r.suggested_controls["agent"]
    # open threats sort first, highest severity first
    assert r.threats[0].status == Status.open and r.threats[0].severity == Severity.critical


def test_fixing_suggested_controls_closes_rule_threats(rag):
    first = analyze(rag)
    data = rag.model_dump()
    for c in data["components"]:
        c["controls"] = sorted(set(c["controls"]) | set(first.suggested_controls.get(c["id"], [])))
    for f in data["data_flows"]:
        f["controls"] = sorted(set(f["controls"]) | set(first.suggested_controls.get(f["id"], [])))
    second = analyze(SystemModel.model_validate(data))
    assert second.summary.open == 0
    assert second.summary.risk_score == 0


def test_summarize_empty():
    assert summarize([]).risk_score == 0


def test_mermaid_sanitises_labels():
    m = model(name="x", components=[{"id": "a", "type": "process", "name": 'evil"]--> click a call alert(1)<b>'}])
    r = analyze(m)
    assert "<b>" not in r.mermaid and '"]' not in r.mermaid.split("\n")[2].replace('("', "").rstrip('")')
    assert r.mermaid.startswith("flowchart LR")


# ---------------------------------------------------------------- risk acceptance
def _accept(expires=None, element="api"):
    return {
        "name": "t",
        "components": [{"id": "api", "type": "process", "internet_facing": True}],
        "accepted_risks": [
            {
                "rule_id": "STRIDE-D-01",
                "element_id": element,
                "reason": "Behind a CDN with DDoS protection",
                "owner": "ops",
                **({"expires": expires} if expires else {}),
            }
        ],
    }


def test_accepted_risk_not_open():
    from datetime import date

    r = analyze(SystemModel.model_validate(_accept(expires="2030-01-01")))
    t = next(x for x in r.threats if x.rule_id == "STRIDE-D-01")
    assert t.status == Status.accepted and "CDN" in t.acceptance and "ops" in t.acceptance
    assert r.summary.accepted == 1 and r.summary.open == r.summary.total - 1 - r.summary.mitigated
    expired = run_rules(SystemModel.model_validate(_accept(expires="2020-01-01")), today=date(2026, 1, 1))
    assert next(x for x in expired if x.rule_id == "STRIDE-D-01").status == Status.open


def test_accepted_risk_unknown_element_rejected():
    with pytest.raises(ValidationError, match="unknown element"):
        SystemModel.model_validate(_accept(element="ghost"))


def test_accepted_risk_shows_in_markdown():
    from aitm.export import to_markdown

    md = to_markdown(analyze(SystemModel.model_validate(_accept())))
    assert "## Accepted risks" in md and "Behind a CDN" in md


def test_accepted_risk_unquoted_yaml_date():
    import yaml

    raw = yaml.safe_dump(_accept(expires="2030-01-01")).replace("'2030-01-01'", "2030-01-01")
    m = SystemModel.model_validate(yaml.safe_load(raw))
    assert m.accepted_risks[0].expires == "2030-01-01"
