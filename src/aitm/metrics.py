"""Prometheus metrics."""

from prometheus_client import Counter, Gauge, Histogram

REQUESTS = Counter("aitm_http_requests_total", "HTTP requests", ["method", "route", "status"])
LATENCY = Histogram(
    "aitm_http_request_duration_seconds",
    "HTTP request latency",
    ["route"],
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120),
)
ANALYSES = Counter("aitm_analyses_total", "Threat model analyses", ["llm"])
THREATS_FOUND = Histogram(
    "aitm_threats_per_analysis", "Threats found per analysis", buckets=(0, 5, 10, 20, 40, 80, 160, 320)
)
OPEN_CRITICAL = Counter("aitm_open_critical_threats_total", "Open critical threats reported")
LLM_CALLS = Counter("aitm_llm_calls_total", "LLM calls", ["op", "outcome"])
LLM_TOKENS = Counter("aitm_llm_tokens_total", "LLM tokens used", ["kind"])
RATE_LIMITED = Counter("aitm_rate_limited_total", "Requests rejected by the rate limiter")
LLM_ENABLED = Gauge("aitm_llm_enabled", "1 if an LLM provider is configured")
