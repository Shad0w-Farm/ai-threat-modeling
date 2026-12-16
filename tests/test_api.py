from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aitm.api import Settings, create_app
from aitm.auth import AuthSettings

from .conftest import EXAMPLES, FakeProvider

RAG_YAML = (EXAMPLES / "rag-support-agent.yaml").read_text()


def make_client(**env) -> TestClient:
    s = Settings()
    s.auth = AuthSettings.from_env({"AITM_API_KEYS": ",".join(env.get("api_keys", [])), **env.get("auth_env", {})})
    s.db_path = env.get("db_path", "")
    s.rate_per_min = env.get("rate", 1000)
    s.max_body = env.get("max_body", 1024 * 1024)
    s.trust_proxy = env.get("trust_proxy", False)
    return TestClient(create_app(s))


@pytest.fixture
def client() -> TestClient:
    return make_client()


def test_health_ready_metrics(client):
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/readyz").json()["rules"] >= 30
    client.get("/api/v1/info")
    m = client.get("/metrics")
    assert m.status_code == 200 and "aitm_http_requests_total" in m.text


def test_ui_served_with_security_headers(client):
    r = client.get("/")
    assert r.status_code == 200 and "AI Threat Modeling" in r.text
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert client.get("/static/app.js").status_code == 200
    assert len(r.headers["x-request-id"]) == 32


def test_request_id_echo_only_if_safe(client):
    assert client.get("/healthz", headers={"x-request-id": "abc123"}).headers["x-request-id"] == "abc123"
    assert client.get("/healthz", headers={"x-request-id": "bad\nid"}).headers["x-request-id"] != "bad\nid"


def test_rules_and_examples(client):
    rules = client.get("/api/v1/rules").json()
    assert len(rules) >= 30 and {"id", "framework", "controls"} <= set(rules[0])
    ex = client.get("/api/v1/examples").json()
    assert {"rag-support-agent", "web-shop", "aitm-self"} <= {e["id"] for e in ex}


def test_analyze_yaml_and_json(client):
    r = client.post("/api/v1/analyze", json={"model_yaml": RAG_YAML})
    assert r.status_code == 200
    body = r.json()
    assert body["summary"]["total"] > 40 and body["mermaid"].startswith("flowchart")
    r2 = client.post("/api/v1/analyze", json={"model": {"name": "x", "components": [{"id": "a", "type": "llm"}]}})
    assert r2.status_code == 200


def test_analyze_framework_filter(client):
    body = client.post("/api/v1/analyze", json={"model_yaml": RAG_YAML, "frameworks": ["OWASP-LLM"]}).json()
    assert {t["framework"] for t in body["threats"]} == {"OWASP-LLM"}


@pytest.mark.parametrize(
    "payload,needle",
    [
        ({"model_yaml": "name: [unclosed"}, "invalid YAML"),
        ({"model_yaml": "- just a list"}, "mapping"),
        ({}, "exactly one"),
        ({"model_yaml": "name: x", "model": {"name": "x"}}, "exactly one"),
        ({"model": {"name": "x", "components": [{"id": "a", "type": "spaceship"}]}}, "not valid"),
    ],
)
def test_analyze_rejects_bad_input(client, payload, needle):
    r = client.post("/api/v1/analyze", json=payload)
    assert r.status_code == 422
    assert needle in str(r.json())


def test_yaml_is_safe_loaded(client):
    evil = "!!python/object/apply:os.system ['echo pwned']"
    assert client.post("/api/v1/analyze", json={"model_yaml": evil}).status_code == 422


def test_report_formats(client):
    md = client.post("/api/v1/report?format=markdown", json={"model_yaml": RAG_YAML})
    assert md.status_code == 200 and md.text.startswith("# Threat model")
    sarif = client.post("/api/v1/report?format=sarif", json={"model_yaml": RAG_YAML}).json()
    assert sarif["version"] == "2.1.0"
    js = client.post("/api/v1/report?format=json", json={"model_yaml": RAG_YAML}).json()
    assert "summary" in js
    assert client.post("/api/v1/report?format=exe", json={"model_yaml": RAG_YAML}).status_code == 422


def test_describe_heuristic(client):
    r = client.post(
        "/api/v1/describe", json={"text": "Users talk to a chatbot backed by an LLM and Postgres.", "name": "Bot"}
    )
    body = r.json()
    assert r.status_code == 200 and body["source"] == "heuristic" and body["model"]["name"] == "Bot"
    assert "components:" in body["yaml"]


def test_llm_requested_but_not_configured(client):
    r = client.post("/api/v1/analyze", json={"model_yaml": RAG_YAML, "use_llm": True})
    assert r.status_code == 400 and "no LLM" in r.json()["detail"]


def test_llm_enrichment_through_api():
    fake = FakeProvider(
        {
            "threats": [
                {
                    "element_id": "agent",
                    "category": "OWASP-LLM:LLM06",
                    "title": "x",
                    "description": "y",
                    "likelihood": 3,
                    "impact": 3,
                }
            ]
        }
    )
    s = Settings()
    s.rate_per_min = 1000
    import aitm.api as api_mod

    orig = api_mod.build_provider
    api_mod.build_provider = lambda settings: fake
    try:
        c = TestClient(create_app(s))
        body = c.post("/api/v1/analyze", json={"model_yaml": RAG_YAML, "use_llm": True}).json()
        assert body["llm_used"] and body["llm_model"] == "fake-model"
        assert any(t["source"] == "llm" for t in body["threats"])
        d = c.post("/api/v1/describe", json={"text": "a chatbot with an llm", "use_llm": True}).json()
        assert d["source"] == "heuristic (LLM failed)"  # fake returns an enrichment, not a model
        fake.text = "garbage"
        bad = c.post("/api/v1/analyze", json={"model_yaml": RAG_YAML, "use_llm": True}).json()
        assert bad["llm_notes"][0].startswith("LLM enrichment skipped")
        assert c.get("/api/v1/info").json()["llm"]["enabled"] is True
    finally:
        api_mod.build_provider = orig


def test_api_key_required():
    c = make_client(api_keys=["s3cret-key-0123456789"])
    assert c.get("/healthz").status_code == 200  # probes stay open
    assert c.get("/api/v1/info").status_code == 401
    assert c.get("/api/v1/info", headers={"x-api-key": "wrong"}).status_code == 401
    assert c.get("/api/v1/info", headers={"x-api-key": "s3cret-key-0123456789"}).json()["auth_required"] is True
    assert c.get("/").status_code == 200  # UI shell loads; it asks for the key


def test_rate_limit():
    c = make_client(rate=3)
    codes = [c.get("/api/v1/info").status_code for _ in range(5)]
    assert codes[:3] == [200, 200, 200] and codes[-1] == 429
    assert c.get("/healthz").status_code == 200  # probes are not rate limited


def test_rate_limit_uses_forwarded_for_only_when_trusted():
    c = make_client(rate=1, trust_proxy=True)
    assert c.get("/api/v1/info", headers={"x-forwarded-for": "1.1.1.1"}).status_code == 200
    assert c.get("/api/v1/info", headers={"x-forwarded-for": "2.2.2.2"}).status_code == 200
    assert c.get("/api/v1/info", headers={"x-forwarded-for": "1.1.1.1"}).status_code == 429


def test_body_limit_content_length_and_chunked():
    c = make_client(max_body=2000)
    big = {"model_yaml": "x" * 5000}
    assert c.post("/api/v1/analyze", json=big).status_code == 413

    def gen():
        for _ in range(10):
            yield b"a" * 500

    r = c.post("/api/v1/analyze", content=gen(), headers={"content-type": "application/json"})
    assert r.status_code == 413


def test_unknown_route_404(client):
    assert client.get("/nope").status_code == 404


def test_static_dir_exists():
    from aitm.api import STATIC_DIR

    assert Path(STATIC_DIR, "mermaid.min.js").exists()
