from __future__ import annotations

import json

from aitm.describe import describe_to_model
from aitm.engine import analyze
from aitm.export import to_json, to_markdown, to_sarif
from aitm.models import ComponentType, SystemModel


def test_markdown_has_sections(rag):
    md = to_markdown(analyze(rag))
    for h in ("# Threat model:", "## Summary", "```mermaid", "## Threats", "## Suggested controls"):
        assert h in md


def test_markdown_escapes_cells():
    m = SystemModel.model_validate(
        {
            "name": "a|b <script>",
            "components": [{"id": "x", "type": "process", "name": "p|q<img src=x>", "internet_facing": True}],
        }
    )
    md = to_markdown(analyze(m))
    assert "<script>" not in md and "<img" not in md
    assert "a\\|b" in md


def test_sarif_structure(rag):
    r = analyze(rag)
    s = to_sarif(r, "models/rag.yaml")
    run = s["runs"][0]
    assert s["version"] == "2.1.0"
    assert len(run["results"]) == r.summary.open
    rule_ids = {x["id"] for x in run["tool"]["driver"]["rules"]}
    assert all(res["ruleId"] in rule_ids for res in run["results"])
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "models/rag.yaml"


def test_json_roundtrip(rag):
    data = json.loads(to_json(analyze(rag)))
    assert data["summary"]["total"] == len(data["threats"])


def test_describe_heuristic_finds_ai_stack():
    m = describe_to_model(
        "Users chat through a React frontend and a FastAPI backend. A LangGraph agent uses "
        "GPT with RAG over pgvector, calls tools, stores orders in Postgres, pays with Stripe."
    )
    types = {c.type for c in m.components}
    assert {
        ComponentType.agent,
        ComponentType.llm,
        ComponentType.vector_store,
        ComponentType.data_store,
        ComponentType.third_party_api,
        ComponentType.tool,
    } <= types
    assert m.data_flows
    r = analyze(m)
    assert any(t.framework == "OWASP-LLM" for t in r.threats)


def test_describe_minimal_text_still_valid():
    m = describe_to_model("Something nobody recognises at all.", name="X")
    assert m.name == "X"
    assert {c.id for c in m.components} == {"user", "api"}
