from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import yaml

from aitm.llm.provider import LLMResult, LLMSettings, OpenAICompatibleProvider
from aitm.models import SystemModel

EXAMPLES = Path(__file__).resolve().parents[1] / "src" / "aitm" / "examples"


def load_example(name: str) -> SystemModel:
    return SystemModel.model_validate(yaml.safe_load((EXAMPLES / f"{name}.yaml").read_text()))


@pytest.fixture
def rag() -> SystemModel:
    return load_example("rag-support-agent")


@pytest.fixture
def shop() -> SystemModel:
    return load_example("web-shop")


class FakeProvider:
    """Stands in for an LLM: returns canned text and records prompts."""

    name = "fake"
    model = "fake-model"

    def __init__(self, text: str | dict) -> None:
        self.text = text if isinstance(text, str) else json.dumps(text)
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str, max_tokens: int | None = None) -> LLMResult:
        self.calls.append((system, user))
        return LLMResult(text=self.text, prompt_tokens=10, completion_tokens=5)


def mock_openai(handler) -> OpenAICompatibleProvider:
    settings = LLMSettings(
        provider="openai_compatible", base_url="http://llm.test/v1", api_key="k", model="m", max_calls_per_hour=3
    )
    return OpenAICompatibleProvider(settings, transport=httpx.MockTransport(handler))
