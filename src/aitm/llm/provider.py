"""Provider-agnostic LLM client.

One OpenAI-compatible HTTP client covers almost every option: a local Ollama, a LiteLLM proxy,
Groq, OpenRouter, Google Gemini (OpenAI endpoint), DeepSeek, Mistral, OpenAI and others.
Nothing is called unless AITM_LLM_PROVIDER is set, so the app costs nothing by default.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from typing import Protocol

import httpx


class LLMError(RuntimeError):
    pass


class BudgetExceeded(LLMError):
    pass


@dataclass
class LLMResult:
    text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0


class LLMProvider(Protocol):
    name: str
    model: str

    def complete(self, system: str, user: str, max_tokens: int | None = None) -> LLMResult: ...


@dataclass
class LLMSettings:
    provider: str = "none"
    base_url: str = "http://localhost:11434/v1"
    api_key: str | None = None
    model: str = "qwen2.5:3b"
    timeout: float = 120.0
    max_tokens: int = 2048
    temperature: float = 0.1
    max_calls_per_hour: int = 60

    @classmethod
    def from_env(cls) -> LLMSettings:
        env = os.environ
        return cls(
            provider=env.get("AITM_LLM_PROVIDER", "none").strip().lower(),
            base_url=env.get("AITM_LLM_BASE_URL", cls.base_url).rstrip("/"),
            api_key=env.get("AITM_LLM_API_KEY") or None,
            model=env.get("AITM_LLM_MODEL", cls.model),
            timeout=float(env.get("AITM_LLM_TIMEOUT", cls.timeout)),
            max_tokens=int(env.get("AITM_LLM_MAX_TOKENS", cls.max_tokens)),
            temperature=float(env.get("AITM_LLM_TEMPERATURE", cls.temperature)),
            max_calls_per_hour=int(env.get("AITM_LLM_MAX_CALLS_PER_HOUR", cls.max_calls_per_hour)),
        )

    @property
    def enabled(self) -> bool:
        return self.provider not in {"", "none", "off", "disabled"}


class _HourlyBudget:
    """Caps calls per rolling hour so a bug or abuse cannot run up a bill."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self._calls: list[float] = []
        self._lock = threading.Lock()

    def take(self) -> None:
        now = time.monotonic()
        with self._lock:
            self._calls = [t for t in self._calls if now - t < 3600]
            if len(self._calls) >= self.limit:
                raise BudgetExceeded(f"LLM call budget of {self.limit}/hour reached")
            self._calls.append(now)


class OpenAICompatibleProvider:
    name = "openai_compatible"

    def __init__(self, settings: LLMSettings, transport: httpx.BaseTransport | None = None) -> None:
        self.settings = settings
        self.model = settings.model
        self._budget = _HourlyBudget(settings.max_calls_per_hour)
        headers = {"Content-Type": "application/json"}
        if settings.api_key:
            headers["Authorization"] = f"Bearer {settings.api_key}"
        self._client = httpx.Client(
            base_url=settings.base_url,
            headers=headers,
            timeout=settings.timeout,
            transport=transport,
            follow_redirects=False,
        )

    def complete(self, system: str, user: str, max_tokens: int | None = None) -> LLMResult:
        self._budget.take()
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": self.settings.temperature,
            "max_tokens": max_tokens or self.settings.max_tokens,
            "response_format": {"type": "json_object"},
        }
        try:
            resp = self._client.post("/chat/completions", json=body)
            if resp.status_code == 400 and "response_format" in resp.text:
                body.pop("response_format")  # some providers do not support JSON mode
                resp = self._client.post("/chat/completions", json=body)
        except httpx.HTTPError as exc:
            raise LLMError(f"LLM request failed: {type(exc).__name__}") from exc
        if resp.status_code != 200:
            # never echo the response body: it can contain the prompt or provider details
            raise LLMError(f"LLM returned HTTP {resp.status_code}")
        try:
            data = resp.json()
            text = data["choices"][0]["message"]["content"] or ""
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LLMError("LLM response was not in the expected format") from exc
        usage = data.get("usage") or {}
        return LLMResult(
            text=text,
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
        )


def build_provider(settings: LLMSettings | None = None) -> LLMProvider | None:
    settings = settings or LLMSettings.from_env()
    if not settings.enabled:
        return None
    if settings.provider in {
        "openai_compatible",
        "openai",
        "ollama",
        "litellm",
        "groq",
        "openrouter",
        "gemini",
        "deepseek",
        "mistral",
    }:
        return OpenAICompatibleProvider(settings)
    raise ValueError(f"unknown AITM_LLM_PROVIDER '{settings.provider}'")
