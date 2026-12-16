from __future__ import annotations

import io
import json

import pytest

from aitm.cli import main

from .conftest import EXAMPLES, FakeProvider

RAG = str(EXAMPLES / "rag-support-agent.yaml")
SELF = str(EXAMPLES / "aitm-self.yaml")


def test_analyze_markdown_to_file(tmp_path, capsys):
    out = tmp_path / "tm.md"
    assert main(["analyze", RAG, "-o", str(out)]) == 0
    assert out.read_text().startswith("# Threat model")
    assert "threats" in capsys.readouterr().err


def test_analyze_json_stdout(capsys):
    assert main(["analyze", RAG, "-f", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["total"] > 0


def test_analyze_sarif_and_fail_on(tmp_path):
    out = tmp_path / "x.sarif"
    assert main(["analyze", RAG, "-f", "sarif", "-o", str(out), "--fail-on", "high"]) == 1
    assert json.loads(out.read_text())["version"] == "2.1.0"


def test_fail_on_passes_when_clean_enough():
    # the self model has no open critical threats left at 'critical' floor? it has one; use framework filter
    assert main(["analyze", SELF, "--framework", "OWASP-LLM", "--fail-on", "high", "-o", "/dev/null"]) == 0


def test_stdin_and_bad_model(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("name: x\ncomponents: []\n"))
    assert main(["analyze", "-"]) == 2
    assert "cannot load model" in capsys.readouterr().err
    assert main(["analyze", "/no/such/file.yaml"]) == 2


def test_describe(capsys):
    assert main(["describe", "A Flask API with Redis and an OpenAI LLM", "--name", "Demo"]) == 0
    out = capsys.readouterr().out
    assert "name: Demo" in out and "type: llm" in out


def test_llm_flag_without_provider(monkeypatch, capsys):
    monkeypatch.delenv("AITM_LLM_PROVIDER", raising=False)
    assert main(["analyze", RAG, "--llm"]) == 2
    assert main(["describe", "x y z llm", "--llm"]) == 2


def test_llm_flag_with_provider(monkeypatch, capsys):
    fake = FakeProvider({"threats": [], "notes": ["n"]})
    monkeypatch.setattr("aitm.cli.build_provider", lambda: fake)
    assert main(["analyze", RAG, "--llm", "-f", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["llm_used"] is True
    fake.text = "nonsense"
    assert main(["analyze", RAG, "--llm", "-f", "json"]) == 0
    assert "skipped" in capsys.readouterr().out
    assert main(["describe", "chatbot with llm", "--llm"]) == 0  # falls back to heuristic
    assert "warning" in capsys.readouterr().err


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "aitm" in capsys.readouterr().out
