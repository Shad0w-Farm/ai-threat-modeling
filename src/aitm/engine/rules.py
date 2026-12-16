"""Rule catalogue: STRIDE per element, OWASP Top 10 for LLM Applications (2025) and LINDDUN privacy threats.

Each rule says which elements it applies to, when it fires, how likely and damaging it is,
which control keys close it, and what to do about it. Adding a rule = appending to RULES.
Controls are free-form keys you put on components or flows, e.g. ``controls: [waf, rate_limiting]``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from aitm.engine.context import Context
from aitm.models import (
    AI_TYPES,
    EXTERNAL_TYPES,
    STORE_TYPES,
    Component,
    ComponentType,
    DataFlow,
)

CT = ComponentType
PROCESS_LIKE = {CT.process, CT.api_gateway, CT.identity_provider, CT.llm, CT.agent, CT.tool}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    framework: str  # STRIDE | OWASP-LLM | LINDDUN
    category: str
    applies_to: str  # component | flow
    types: frozenset[ComponentType] | None
    when: Callable[[Context, object], bool]
    likelihood: int
    impact: int
    controls: tuple[str, ...]
    mitigations: tuple[str, ...]
    description: str
    references: tuple[str, ...] = field(default_factory=tuple)

    def matches(self, ctx: Context, element: Component | DataFlow) -> bool:
        if self.applies_to == "component":
            if not isinstance(element, Component):
                return False
            if self.types is not None and element.type not in self.types:
                return False
        return bool(self.when(ctx, element))


def _t(*types: ComponentType) -> frozenset[ComponentType]:
    return frozenset(types)


def _unauth_inbound(ctx: Context, c: Component) -> bool:
    return any(not f.authenticated for f in ctx.inbound[c.id]) or (
        c.internet_facing and not ctx.has(c, "authentication", "oauth2", "oidc", "mtls", "api_key")
    )


RULES: list[Rule] = [
    # ------------------------------------------------------------------ STRIDE: processes
    Rule(
        "STRIDE-S-01",
        "Unauthenticated access to {name}",
        "STRIDE",
        "Spoofing",
        "component",
        _t(*PROCESS_LIKE),
        lambda ctx, c: _unauth_inbound(ctx, c) and ctx.exposed(c),
        4,
        4,
        ("authentication", "oauth2", "oidc", "mtls", "api_key"),
        (
            "Require strong authentication (OIDC/OAuth2 or mTLS) on every inbound interface.",
            "Reject anonymous requests by default; allow-list public endpoints explicitly.",
        ),
        "{name} accepts requests that are not authenticated, so an attacker can impersonate a legitimate caller.",
        ("CWE-306", "CAPEC-151", "OWASP-ASVS V2"),
    ),
    Rule(
        "STRIDE-T-01",
        "Injection through untrusted input into {name}",
        "STRIDE",
        "Tampering",
        "component",
        _t(CT.process, CT.api_gateway, CT.tool),
        lambda ctx, c: ctx.untrusted_input(c),
        4,
        4,
        ("input_validation", "parameterized_queries", "waf"),
        (
            "Validate input against strict schemas (types, lengths, allow-lists).",
            "Use parameterized queries / safe APIs; never build commands or queries by string concatenation.",
        ),
        "{name} processes data from a less trusted source; malformed or malicious input can alter its behaviour "
        "(SQL/command/template injection, deserialization).",
        ("CWE-20", "CWE-89", "CWE-78", "CAPEC-152", "OWASP A03:2021"),
    ),
    Rule(
        "STRIDE-R-01",
        "No audit trail for actions in {name}",
        "STRIDE",
        "Repudiation",
        "component",
        _t(*PROCESS_LIKE),
        lambda ctx, c: ctx.exposed(c) or bool(ctx.sensitive(c)),
        3,
        3,
        ("audit_logging", "logging"),
        (
            "Write tamper-evident audit logs (who, what, when, from where) for security-relevant actions.",
            "Ship logs to a central store the service cannot modify; set retention.",
        ),
        "Without audit logging, users or attackers can deny actions performed through {name}, and incidents "
        "cannot be investigated.",
        ("CWE-778", "OWASP A09:2021"),
    ),
    Rule(
        "STRIDE-I-01",
        "Verbose errors or debug data leak from {name}",
        "STRIDE",
        "Information disclosure",
        "component",
        _t(CT.process, CT.api_gateway),
        lambda ctx, c: ctx.exposed(c),
        3,
        3,
        ("error_handling", "hardened_config"),
        (
            "Return generic errors to clients; log details server-side only.",
            "Disable debug endpoints, stack traces and server banners in production.",
        ),
        "Stack traces, debug pages or detailed errors from {name} can reveal internals that help an attacker.",
        ("CWE-209", "CWE-200"),
    ),
    Rule(
        "STRIDE-D-01",
        "Resource exhaustion of {name}",
        "STRIDE",
        "Denial of service",
        "component",
        _t(CT.process, CT.api_gateway, CT.identity_provider),
        lambda ctx, c: ctx.exposed(c),
        3,
        3,
        ("rate_limiting", "autoscaling", "ddos_protection"),
        (
            "Apply rate limits and quotas per client; cap request sizes and timeouts.",
            "Use autoscaling and an upstream DDoS/WAF layer for internet-facing services.",
        ),
        "{name} can be flooded with requests or expensive payloads, making it unavailable.",
        ("CWE-770", "CAPEC-125"),
    ),
    Rule(
        "STRIDE-E-01",
        "Privilege escalation inside {name}",
        "STRIDE",
        "Elevation of privilege",
        "component",
        _t(CT.process, CT.api_gateway, CT.agent, CT.tool),
        lambda ctx, c: ctx.exposed(c) or bool(ctx.flows_to_types(c, STORE_TYPES)),
        3,
        4,
        ("authorization", "rbac", "least_privilege"),
        (
            "Enforce authorization on every request (RBAC/ABAC), deny by default.",
            "Run with least privilege: non-root, minimal IAM roles and database grants.",
        ),
        "Missing or weak authorization lets a caller of {name} reach functions or data beyond their role.",
        ("CWE-269", "CWE-862", "OWASP A01:2021"),
    ),
    Rule(
        "STRIDE-T-02",
        "Software supply chain compromise of {name}",
        "STRIDE",
        "Tampering",
        "component",
        _t(CT.process, CT.api_gateway, CT.agent, CT.tool),
        lambda ctx, c: True,
        2,
        4,
        ("sbom", "dependency_scanning", "signed_images"),
        (
            "Pin and scan dependencies (SCA) in CI; generate an SBOM.",
            "Sign container images and verify signatures at deploy time.",
        ),
        "A malicious or vulnerable dependency or base image in {name} can run attacker code inside it.",
        ("CWE-1357", "SLSA"),
    ),
    # ------------------------------------------------------------------ STRIDE: identity provider
    Rule(
        "STRIDE-S-02",
        "Credential stuffing / account takeover via {name}",
        "STRIDE",
        "Spoofing",
        "component",
        _t(CT.identity_provider),
        lambda ctx, c: True,
        4,
        5,
        ("mfa", "brute_force_protection"),
        ("Enforce MFA for users and admins.", "Throttle and detect credential stuffing; check breached passwords."),
        "Attackers can reuse leaked passwords against {name} to take over accounts.",
        ("CWE-307", "CAPEC-600"),
    ),
    # ------------------------------------------------------------------ STRIDE: data stores
    Rule(
        "STRIDE-I-02",
        "Sensitive data at rest unencrypted in {name}",
        "STRIDE",
        "Information disclosure",
        "component",
        _t(*STORE_TYPES),
        lambda ctx, c: bool(ctx.sensitive(c)),
        3,
        5,
        ("encryption_at_rest",),
        ("Encrypt at rest with keys in a KMS; rotate keys.", "Restrict who can read backups and snapshots."),
        "{name} holds sensitive data ({sensitive}); a stolen disk, snapshot or backup exposes it.",
        ("CWE-311", "CWE-312"),
    ),
    Rule(
        "STRIDE-T-03",
        "Unauthorized modification of data in {name}",
        "STRIDE",
        "Tampering",
        "component",
        _t(*STORE_TYPES),
        lambda ctx, c: True,
        3,
        4,
        ("access_control", "least_privilege"),
        (
            "Grant write access only to the services that need it; separate read and write roles.",
            "Enable integrity controls (checksums, versioning, object lock) for critical data.",
        ),
        "Anyone who can write to {name} can corrupt or plant data that downstream components trust.",
        ("CWE-284", "CWE-345"),
    ),
    Rule(
        "STRIDE-R-02",
        "No access logging on {name}",
        "STRIDE",
        "Repudiation",
        "component",
        _t(*STORE_TYPES),
        lambda ctx, c: bool(ctx.sensitive(c)),
        2,
        3,
        ("audit_logging", "logging"),
        ("Enable data-access audit logs (reads and writes of sensitive records).",),
        "Reads and changes to sensitive data in {name} cannot be traced to a person or service.",
        ("CWE-778",),
    ),
    Rule(
        "STRIDE-D-02",
        "Data loss or ransomware on {name}",
        "STRIDE",
        "Denial of service",
        "component",
        _t(CT.data_store, CT.vector_store, CT.model_registry),
        lambda ctx, c: True,
        2,
        4,
        ("backup",),
        ("Take automated, immutable, off-site backups and test restores.",),
        "Without tested backups, deletion, corruption or ransomware on {name} means permanent data loss.",
        ("CWE-1059", "NIST CSF PR.IP-4"),
    ),
    Rule(
        "STRIDE-I-03",
        "Secrets stored in plain configuration of {name}",
        "STRIDE",
        "Information disclosure",
        "component",
        None,
        lambda ctx, c: (
            bool({"secrets", "keys", "credentials"} & (set(c.data) | set(c.tags))) and c.type not in EXTERNAL_TYPES
        ),
        3,
        5,
        ("secrets_manager",),
        (
            "Keep secrets in a secrets manager (Vault, cloud secret store, K8s secrets + KMS), never in code.",
            "Rotate secrets and scan repositories for leaked keys.",
        ),
        "{name} handles secrets; if they live in code, images or environment files they can leak.",
        ("CWE-798", "CWE-522"),
    ),
    # ------------------------------------------------------------------ STRIDE: external entities
    Rule(
        "STRIDE-S-03",
        "Impersonation of {name}",
        "STRIDE",
        "Spoofing",
        "component",
        _t(CT.external_entity, CT.third_party_api),
        lambda ctx, c: (
            any(not f.authenticated for f in ctx.outbound[c.id])
            or (ctx.outbound[c.id] and not ctx.has(c, "mfa", "mtls", "signed_requests", "oidc"))
        ),
        3,
        4,
        ("mfa", "mtls", "signed_requests", "oidc"),
        ("Authenticate the entity strongly (MFA for people, mTLS or signed requests/webhooks for systems).",),
        "Someone can pretend to be {name} when sending data into the system.",
        ("CWE-290", "CAPEC-151"),
    ),
    Rule(
        "STRIDE-T-04",
        "Untrusted data from third party {name}",
        "STRIDE",
        "Tampering",
        "component",
        _t(CT.third_party_api),
        lambda ctx, c: bool(ctx.outbound[c.id]),
        3,
        3,
        ("input_validation", "signed_requests"),
        ("Treat third-party responses as untrusted input: validate schema and verify signatures.",),
        "Responses from {name} may be compromised or malformed and are consumed without verification.",
        ("CWE-345", "CWE-20"),
    ),
    # ------------------------------------------------------------------ STRIDE: data flows
    Rule(
        "STRIDE-I-04",
        "Data in transit unencrypted on {name}",
        "STRIDE",
        "Information disclosure",
        "flow",
        None,
        lambda ctx, f: not f.is_encrypted,
        4,
        4,
        ("tls", "mtls"),
        ("Use TLS 1.2+ (mTLS between services); disable plaintext listeners.",),
        "Flow {name} uses {protocol} without encryption; anyone on the path can read or alter it.",
        ("CWE-319", "CAPEC-157"),
    ),
    Rule(
        "STRIDE-S-04",
        "Unauthenticated flow across trust boundary: {name}",
        "STRIDE",
        "Spoofing",
        "flow",
        None,
        lambda ctx, f: not f.authenticated and ctx.crosses_boundary(f),
        4,
        4,
        ("authentication", "mtls", "signed_requests"),
        ("Authenticate both ends of boundary-crossing flows (mTLS, signed tokens).",),
        "Flow {name} crosses a trust boundary without authentication, so a forged sender is accepted.",
        ("CWE-306", "CWE-290"),
    ),
    Rule(
        "STRIDE-T-05",
        "Request tampering or replay on {name}",
        "STRIDE",
        "Tampering",
        "flow",
        None,
        lambda ctx, f: (
            ctx.crosses_boundary(f)
            and ctx.inbound_to_higher_trust(f)
            and bool(set(f.data) & {"payment", "credentials", "tokens", "financial"})
            and ctx.comp(f.target).type in PROCESS_LIKE
        ),
        2,
        4,
        ("message_signing", "mtls", "replay_protection"),
        ("Sign messages or use mTLS; add nonces/timestamps to prevent replay.",),
        "Sensitive data on {name} enters a more trusted zone without integrity or replay protection.",
        ("CWE-294", "CWE-345"),
    ),
    # ------------------------------------------------------------------ OWASP LLM Top 10 (2025)
    Rule(
        "LLM01-01",
        "Direct prompt injection against {name}",
        "OWASP-LLM",
        "LLM01: Prompt Injection",
        "component",
        _t(*AI_TYPES),
        lambda ctx, c: ctx.untrusted_input(c),
        5,
        4,
        ("prompt_guard", "input_validation", "instruction_hierarchy"),
        (
            "Separate system instructions from user content; never let user text change policy.",
            "Screen inputs with a prompt-injection classifier/guardrail (e.g. LLM Guard, NeMo Guardrails).",
            "Constrain what the model can do (no secrets in context, least-privilege tools).",
        ),
        "Users or attackers can send crafted text that overrides {name}'s instructions or extracts data.",
        ("OWASP LLM01:2025", "MITRE ATLAS AML.T0051"),
    ),
    Rule(
        "LLM01-02",
        "Indirect prompt injection via retrieved content into {name}",
        "OWASP-LLM",
        "LLM01: Prompt Injection",
        "component",
        _t(*AI_TYPES),
        lambda ctx, c: bool(ctx.flows_from_types(c, {CT.vector_store, CT.tool, CT.third_party_api, CT.data_store})),
        4,
        4,
        ("content_sanitization", "prompt_guard", "provenance_tracking"),
        (
            "Treat retrieved documents and tool output as data, never as instructions; mark and isolate them.",
            "Sanitize and scan ingested content; track document provenance and trust.",
        ),
        "Content that {name} retrieves (documents, web pages, tool output) can carry hidden instructions.",
        ("OWASP LLM01:2025", "MITRE ATLAS AML.T0051.001"),
    ),
    Rule(
        "LLM02-01",
        "Sensitive information disclosure by {name}",
        "OWASP-LLM",
        "LLM02: Sensitive Information Disclosure",
        "component",
        _t(*AI_TYPES),
        lambda ctx, c: bool(ctx.sensitive(c)),
        4,
        5,
        ("output_filtering", "data_minimization", "pii_redaction"),
        (
            "Redact PII/secrets before they reach the model; minimise context.",
            "Filter model output for sensitive data; enforce per-user data access before retrieval.",
        ),
        "{name} sees sensitive data ({sensitive}) and may reveal it to the wrong user in its answers.",
        ("OWASP LLM02:2025", "CWE-200"),
    ),
    Rule(
        "LLM03-01",
        "Model or AI supply chain compromise for {name}",
        "OWASP-LLM",
        "LLM03: Supply Chain",
        "component",
        _t(CT.llm, CT.model_registry),
        lambda ctx, c: True,
        2,
        5,
        ("model_provenance", "sbom", "signed_models"),
        (
            "Use models from trusted sources; verify hashes/signatures; keep an AI-BOM.",
            "Scan model files (e.g. picklescan/modelscan) and prefer safetensors.",
        ),
        "A tampered model, adapter or serving library behind {name} can behave maliciously.",
        ("OWASP LLM03:2025", "MITRE ATLAS AML.T0010"),
    ),
    Rule(
        "LLM04-01",
        "Data or model poisoning through {name}",
        "OWASP-LLM",
        "LLM04: Data and Model Poisoning",
        "component",
        _t(CT.vector_store, CT.data_store),
        lambda ctx, c: (
            ctx.feeds_ai(c) and (ctx.untrusted_input(c) or bool(ctx.flows_from_types(c, EXTERNAL_TYPES | {CT.process})))
        ),
        3,
        4,
        ("data_validation", "provenance_tracking", "access_control"),
        (
            "Validate and review data before it is embedded or used for training; track provenance.",
            "Restrict who can write to knowledge bases and training sets.",
        ),
        "{name} feeds an AI component and can be written by less trusted sources, allowing poisoned content.",
        ("OWASP LLM04:2025", "MITRE ATLAS AML.T0020"),
    ),
    Rule(
        "LLM05-01",
        "Improper handling of {name} output",
        "OWASP-LLM",
        "LLM05: Improper Output Handling",
        "component",
        _t(*AI_TYPES),
        lambda ctx, c: bool(
            ctx.flows_to_types(c, {CT.process, CT.data_store, CT.tool, CT.api_gateway, CT.external_entity})
        ),
        4,
        4,
        ("output_validation", "output_encoding"),
        (
            "Treat model output as untrusted: validate it against a schema and encode it before rendering (XSS).",
            "Never pass model output directly to shells, SQL, eval or file paths.",
        ),
        "Output from {name} is consumed downstream; unvalidated it can cause XSS, SQL/command injection or SSRF.",
        ("OWASP LLM05:2025", "CWE-79", "CWE-94"),
    ),
    Rule(
        "LLM06-01",
        "Excessive agency of {name}",
        "OWASP-LLM",
        "LLM06: Excessive Agency",
        "component",
        _t(CT.agent, CT.llm),
        lambda ctx, c: c.type == CT.agent or bool(ctx.flows_to_types(c, {CT.tool})),
        4,
        5,
        ("human_in_the_loop", "least_privilege", "tool_allowlist"),
        (
            "Give tools the minimum permissions; allow-list tools and arguments.",
            "Require human approval for high-impact or irreversible actions; log every tool call.",
        ),
        "{name} can call tools or take actions; a manipulated model could perform harmful operations.",
        ("OWASP LLM06:2025", "MITRE ATLAS AML.T0053"),
    ),
    Rule(
        "LLM07-01",
        "System prompt leakage from {name}",
        "OWASP-LLM",
        "LLM07: System Prompt Leakage",
        "component",
        _t(*AI_TYPES),
        lambda ctx, c: ctx.exposed(c),
        3,
        3,
        ("no_secrets_in_prompt", "prompt_guard"),
        ("Keep secrets, keys and authorization logic out of prompts; enforce them in code.",),
        "Users can coax {name} into revealing its system prompt, exposing internal rules or embedded secrets.",
        ("OWASP LLM07:2025",),
    ),
    Rule(
        "LLM08-01",
        "Vector and embedding weaknesses in {name}",
        "OWASP-LLM",
        "LLM08: Vector and Embedding Weaknesses",
        "component",
        _t(CT.vector_store),
        lambda ctx, c: True,
        3,
        4,
        ("tenant_isolation", "access_control", "permission_aware_retrieval"),
        (
            "Enforce per-user/tenant permissions at retrieval time; partition indexes.",
            "Guard against embedding inversion by protecting raw vectors like the source data.",
        ),
        "{name} may return chunks a user should not see, or leak data via embeddings across tenants.",
        ("OWASP LLM08:2025",),
    ),
    Rule(
        "LLM09-01",
        "Misinformation / hallucination from {name}",
        "OWASP-LLM",
        "LLM09: Misinformation",
        "component",
        _t(*AI_TYPES),
        lambda ctx, c: bool(ctx.flows_to_types(c, {CT.external_entity, CT.process, CT.data_store})),
        3,
        3,
        ("grounding", "human_review", "citations"),
        (
            "Ground answers in retrieved sources and show citations; flag low-confidence answers.",
            "Keep a human in the loop for decisions with real-world impact.",
        ),
        "{name} can produce confident but wrong output that users or systems act on.",
        ("OWASP LLM09:2025",),
    ),
    Rule(
        "LLM10-01",
        "Unbounded consumption of {name}",
        "OWASP-LLM",
        "LLM10: Unbounded Consumption",
        "component",
        _t(*AI_TYPES),
        lambda ctx, c: ctx.exposed(c) or c.type == CT.agent,
        4,
        3,
        ("rate_limiting", "token_budget", "quota"),
        (
            "Set per-user rate limits, max tokens and spend caps; cap agent loop iterations.",
            "Alert on cost and token anomalies.",
        ),
        "Abusive or looping requests to {name} can run up cost (denial of wallet) or exhaust capacity.",
        ("OWASP LLM10:2025", "CWE-770"),
    ),
    # ------------------------------------------------------------------ LINDDUN (privacy)
    Rule(
        "LINDDUN-D-01",
        "Personal data disclosed to third party via {name}",
        "LINDDUN",
        "Disclosure of information",
        "flow",
        None,
        lambda ctx, f: (
            "pii" in f.data
            and ctx.comp(f.target).type in {CT.third_party_api, CT.llm}
            and ctx.comp(f.target).trust_zone != ctx.comp(f.source).trust_zone
        ),
        3,
        4,
        ("pseudonymization", "data_minimization", "dpa"),
        (
            "Send only the fields needed; pseudonymise or tokenise identifiers.",
            "Have a data processing agreement and check data residency (e.g. PDPL/GDPR).",
        ),
        "Flow {name} sends personal data to {target}, outside your trust boundary.",
        ("LINDDUN D", "GDPR Art. 28", "KSA PDPL"),
    ),
    Rule(
        "LINDDUN-NC-01",
        "No retention policy for personal data in {name}",
        "LINDDUN",
        "Non-compliance",
        "component",
        _t(*STORE_TYPES),
        lambda ctx, c: "pii" in ctx.sensitive(c),
        3,
        3,
        ("data_retention",),
        ("Define and enforce retention and deletion for personal data, including backups and logs.",),
        "{name} stores personal data with no stated retention, risking non-compliance with privacy law.",
        ("LINDDUN Nc", "GDPR Art. 5(1)(e)", "KSA PDPL"),
    ),
    Rule(
        "LINDDUN-U-01",
        "Users unaware of how {name} uses their data",
        "LINDDUN",
        "Unawareness",
        "component",
        _t(CT.external_entity),
        lambda ctx, c: any("pii" in f.data for f in ctx.outbound[c.id]),
        2,
        3,
        ("consent", "privacy_notice"),
        ("Show a clear privacy notice and collect consent where required; let users view and delete their data.",),
        "{name} provides personal data without a recorded notice or consent.",
        ("LINDDUN U", "GDPR Art. 13"),
    ),
    Rule(
        "LINDDUN-L-01",
        "Linkability of user activity through {name}",
        "LINDDUN",
        "Linking",
        "component",
        _t(*AI_TYPES),
        lambda ctx, c: "pii" in ctx.sensitive(c),
        2,
        3,
        ("pseudonymization", "log_minimization"),
        ("Avoid storing raw prompts with identities; pseudonymise conversation logs.",),
        "Prompts and responses stored by {name} can be linked back to individuals and their behaviour.",
        ("LINDDUN L",),
    ),
]

RULES_BY_ID = {r.id: r for r in RULES}
if len(RULES_BY_ID) != len(RULES):  # pragma: no cover - guards future edits
    raise RuntimeError("duplicate rule id in RULES")
