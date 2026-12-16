"""Data models: the architecture you describe (input) and the threat model we produce (output)."""

from __future__ import annotations

import re
from datetime import date
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")

SENSITIVE_DATA = {"pii", "credentials", "secrets", "payment", "phi", "tokens", "keys", "financial", "biometric"}


class ComponentType(str, Enum):
    external_entity = "external_entity"
    process = "process"
    data_store = "data_store"
    api_gateway = "api_gateway"
    queue = "queue"
    identity_provider = "identity_provider"
    third_party_api = "third_party_api"
    llm = "llm"
    agent = "agent"
    vector_store = "vector_store"
    tool = "tool"
    model_registry = "model_registry"


EXTERNAL_TYPES = {ComponentType.external_entity, ComponentType.third_party_api}
STORE_TYPES = {ComponentType.data_store, ComponentType.vector_store, ComponentType.queue, ComponentType.model_registry}
AI_TYPES = {ComponentType.llm, ComponentType.agent}


class TrustZone(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    name: str | None = None
    trust: int = Field(5, ge=0, le=10, description="0 = untrusted (internet), 10 = most trusted")

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not ID_RE.match(v):
            raise ValueError("ids may use letters, digits, _ . - (max 64)")
        return v


class Component(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    name: str | None = None
    type: ComponentType
    trust_zone: str = "internal"
    description: str | None = Field(None, max_length=2000)
    internet_facing: bool = False
    tags: list[str] = Field(default_factory=list, max_length=50)
    controls: list[str] = Field(default_factory=list, max_length=100)
    data: list[str] = Field(default_factory=list, max_length=50, description="data classes held")

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not ID_RE.match(v):
            raise ValueError("ids may use letters, digits, _ . - (max 64)")
        return v

    @field_validator("tags", "controls", "data")
    @classmethod
    def _norm(cls, v: list[str]) -> list[str]:
        return sorted({s.strip().lower().replace(" ", "_")[:64] for s in v if s and s.strip()})

    @property
    def label(self) -> str:
        return self.name or self.id


class DataFlow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str | None = None
    source: str
    target: str
    name: str | None = None
    protocol: str = "https"
    data: list[str] = Field(default_factory=list, max_length=50)
    encrypted: bool | None = None
    authenticated: bool = True
    controls: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("data", "controls")
    @classmethod
    def _norm(cls, v: list[str]) -> list[str]:
        return sorted({s.strip().lower().replace(" ", "_")[:64] for s in v if s and s.strip()})

    @property
    def is_encrypted(self) -> bool:
        if self.encrypted is not None:
            return self.encrypted
        return self.protocol.lower() in {
            "https",
            "tls",
            "mtls",
            "grpcs",
            "wss",
            "sftp",
            "ssh",
            "amqps",
            "kafka+tls",
            "postgres+tls",
            "mysql+tls",
            "rediss",
        }

    @property
    def sensitive(self) -> set[str]:
        return set(self.data) & SENSITIVE_DATA


class AcceptedRisk(BaseModel):
    """A threat the owner has reviewed and accepted, with a reason. It stops counting as open."""

    model_config = ConfigDict(extra="forbid")
    rule_id: str = Field(..., max_length=64)
    element_id: str = Field(..., max_length=64)
    reason: str = Field(..., min_length=10, max_length=1000)
    owner: str | None = Field(None, max_length=100)
    expires: str | None = Field(None, pattern=r"^\d{4}-\d{2}-\d{2}$", description="YYYY-MM-DD; expired = open again")

    @field_validator("expires", mode="before")
    @classmethod
    def _date_to_str(cls, v: object) -> object:
        # YAML reads an unquoted 2027-06-30 as a date; accept it and keep the ISO string
        return v.isoformat() if isinstance(v, date) else v


class SystemModel(BaseModel):
    """Architecture-as-code input."""

    model_config = ConfigDict(extra="forbid")
    name: str = Field(..., max_length=200)
    description: str | None = Field(None, max_length=10000)
    trust_zones: list[TrustZone] = Field(default_factory=list, max_length=50)
    components: list[Component] = Field(..., min_length=1, max_length=300)
    data_flows: list[DataFlow] = Field(default_factory=list, max_length=1000)
    accepted_risks: list[AcceptedRisk] = Field(default_factory=list, max_length=500)

    @model_validator(mode="after")
    def _check_refs(self) -> SystemModel:
        ids = [c.id for c in self.components]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"duplicate component ids: {sorted(dupes)}")
        known = set(ids)
        zones = {z.id for z in self.trust_zones}
        for c in self.components:
            if c.trust_zone not in zones:
                # zones are optional; unknown zones get a default trust level
                self.trust_zones.append(TrustZone(id=c.trust_zone, trust=_default_trust(c.trust_zone)))
                zones.add(c.trust_zone)
        for i, f in enumerate(self.data_flows):
            if f.source not in known or f.target not in known:
                raise ValueError(f"data flow {f.id or i}: unknown source/target '{f.source}' -> '{f.target}'")
            if not f.id:
                f.id = f"flow{i + 1}"
        elements = known | {f.id for f in self.data_flows}
        for a in self.accepted_risks:
            if a.element_id not in elements:
                raise ValueError(f"accepted risk for unknown element '{a.element_id}'")
        return self

    def component(self, cid: str) -> Component:
        return next(c for c in self.components if c.id == cid)

    def trust(self, zone: str) -> int:
        return next((z.trust for z in self.trust_zones if z.id == zone), 5)


def _default_trust(zone: str) -> int:
    z = zone.lower()
    if z in {"internet", "public", "external", "untrusted"}:
        return 0
    if z in {"dmz", "edge", "partner", "third_party", "saas"}:
        return 3
    if z in {"restricted", "secure", "vault", "pci"}:
        return 9
    return 6


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


SEVERITY_ORDER = {Severity.critical: 4, Severity.high: 3, Severity.medium: 2, Severity.low: 1, Severity.info: 0}


class Status(str, Enum):
    open = "open"
    mitigated = "mitigated"
    accepted = "accepted"


class Threat(BaseModel):
    id: str
    rule_id: str
    title: str
    description: str
    category: str  # e.g. "STRIDE:Spoofing", "OWASP-LLM:LLM01", "LINDDUN:Linking"
    framework: str
    element_id: str
    element_kind: str  # component | flow
    severity: Severity
    likelihood: int = Field(ge=1, le=5)
    impact: int = Field(ge=1, le=5)
    status: Status
    mitigations: list[str]
    controls: list[str] = Field(description="control keys that mitigate this threat")
    references: list[str] = Field(default_factory=list)
    source: str = "rules"  # rules | llm
    acceptance: str | None = None


class Summary(BaseModel):
    total: int
    open: int
    mitigated: int
    accepted: int = 0
    by_severity: dict[str, int]
    by_framework: dict[str, int]
    risk_score: int = Field(description="0-100, higher is riskier (open threats weighted by severity)")


class ThreatReport(BaseModel):
    model_name: str
    generated_at: str
    engine_version: str
    llm_used: bool = False
    llm_model: str | None = None
    llm_notes: list[str] = Field(default_factory=list)
    summary: Summary
    threats: list[Threat]
    suggested_controls: dict[str, list[str]] = Field(
        default_factory=dict, description="component/flow id -> control keys that would close open threats"
    )
    mermaid: str
