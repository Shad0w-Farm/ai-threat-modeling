"""Turn a plain-English system description into a draft model without an LLM.

It spots well-known technologies by keyword and wires them into a typical request path.
The result is a starting point to edit, not a finished model; the LLM path does this better.
"""

from __future__ import annotations

import re

from aitm.models import SystemModel

# keyword regex -> (id, name, type, zone, data)
CATALOG: list[tuple[str, str, str, str, str, list[str]]] = [
    (
        r"\b(users?|customers?|clients?|browser|mobile app|employees?)\b",
        "user",
        "User",
        "external_entity",
        "internet",
        ["pii"],
    ),
    (r"\b(admins?|operators?)\b", "admin", "Administrator", "external_entity", "internet", ["credentials"]),
    (
        r"\b(api gateway|apigee|kong|nginx|ingress|load balancer|alb|cloudfront|cdn)\b",
        "gateway",
        "API gateway",
        "api_gateway",
        "dmz",
        [],
    ),
    (
        r"\b(keycloak|okta|auth0|entra|azure ad|cognito|identity provider|sso|oidc)\b",
        "idp",
        "Identity provider",
        "identity_provider",
        "dmz",
        ["credentials", "tokens"],
    ),
    (r"\b(frontend|react|angular|vue|next\.?js|web app|website|ui)\b", "web", "Web frontend", "process", "dmz", []),
    (
        r"\b(backend|api|service|microservices?|fastapi|flask|django|spring|node\.?js|express|server)\b",
        "api",
        "Backend API",
        "process",
        "internal",
        [],
    ),
    (r"\b(agent|agentic|langgraph|crewai|autogen|orchestrator)\b", "agent", "AI agent", "agent", "internal", []),
    (
        r"\b(llm|gpt|claude|gemini|llama|mistral|openai|anthropic|bedrock|vertex ai|ollama|language model)\b",
        "llm",
        "LLM",
        "llm",
        "third_party",
        [],
    ),
    (
        r"\b(rag|vector|embeddings?|pgvector|pinecone|weaviate|qdrant|chroma|milvus|faiss)\b",
        "vectors",
        "Vector store",
        "vector_store",
        "internal",
        [],
    ),
    (r"\b(tools?|plugins?|function calling|mcp)\b", "tools", "Agent tools", "tool", "internal", []),
    (
        r"\b(postgres(?:ql)?|mysql|database|db|mongodb|dynamodb|sql server|oracle|cosmos)\b",
        "db",
        "Database",
        "data_store",
        "restricted",
        ["pii"],
    ),
    (r"\b(s3|gcs|blob storage|bucket|object storage)\b", "objects", "Object storage", "data_store", "internal", []),
    (r"\b(redis|memcached|cache)\b", "cache", "Cache", "data_store", "internal", []),
    (r"\b(kafka|rabbitmq|pub/?sub|sqs|queue|event bus)\b", "queue", "Message queue", "queue", "internal", []),
    (
        r"\b(stripe|paypal|payment|checkout)\b",
        "payments",
        "Payment provider",
        "third_party_api",
        "third_party",
        ["payment"],
    ),
    (r"\b(vault|secrets? manager|kms)\b", "secrets", "Secrets manager", "data_store", "restricted", ["secrets"]),
    (
        r"\b(model registry|mlflow|hugging ?face|fine-?tun\w*|training data)\b",
        "models",
        "Model registry",
        "model_registry",
        "internal",
        [],
    ),
]

ZONES = [
    {"id": "internet", "name": "Internet", "trust": 0},
    {"id": "third_party", "name": "Third-party services", "trust": 3},
    {"id": "dmz", "name": "DMZ / edge", "trust": 4},
    {"id": "internal", "name": "Internal network", "trust": 7},
    {"id": "restricted", "name": "Restricted data zone", "trust": 9},
]


def describe_to_model(text: str, name: str | None = None) -> SystemModel:
    low = text.lower()
    found: dict[str, dict] = {}
    for pattern, cid, cname, ctype, zone, data in CATALOG:
        if re.search(pattern, low) and cid not in found:
            found[cid] = {"id": cid, "name": cname, "type": ctype, "trust_zone": zone, "data": data}
    if "user" not in found and "admin" not in found:
        found["user"] = {
            "id": "user",
            "name": "User",
            "type": "external_entity",
            "trust_zone": "internet",
            "data": ["pii"],
        }
    if "api" not in found and "agent" not in found:
        found["api"] = {"id": "api", "name": "Backend API", "type": "process", "trust_zone": "internal", "data": []}

    flows: list[dict] = []

    def flow(src: str, dst: str, data: list[str] | None = None, protocol: str = "https") -> None:
        if src in found and dst in found and src != dst:
            flows.append({"source": src, "target": dst, "protocol": protocol, "data": data or []})

    entry = next((c for c in ("gateway", "web", "api", "agent") if c in found), "api")
    for person in ("user", "admin"):
        flow(person, entry, ["pii", "credentials"] if person == "user" else ["credentials"])
        if "idp" in found:
            flow(person, "idp", ["credentials"])
    chain = [c for c in ("gateway", "web", "api", "agent") if c in found]
    for a, b in zip(chain, chain[1:], strict=False):
        flow(a, b, ["pii"])
    core = "api" if "api" in found else chain[-1]
    brain = "agent" if "agent" in found else core
    if "agent" in found and core != "agent":
        flow(core, "agent", ["pii"])
    flow(brain, "llm", ["pii"])
    flow("llm", brain)
    flow("vectors", brain)
    flow(core, "vectors")
    flow(brain, "tools")
    flow("tools", brain)
    for store in ("db", "objects", "cache", "secrets"):
        flow(core, store, ["pii"] if store == "db" else [], protocol="postgres+tls" if store == "db" else "https")
    flow(core, "queue")
    flow(core, "payments", ["payment"])
    flow("models", "llm")
    flow("idp", entry, ["tokens"])

    title = name or (text.strip().split(".")[0][:80] if text.strip() else "Draft system")
    return SystemModel.model_validate(
        {
            "name": title,
            "description": text[:10000],
            "trust_zones": [z for z in ZONES if any(c["trust_zone"] == z["id"] for c in found.values())],
            "components": list(found.values()),
            "data_flows": flows,
        }
    )
