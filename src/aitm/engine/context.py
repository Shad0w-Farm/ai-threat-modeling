"""Precomputed facts about a system model that rules query."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from aitm.models import (
    AI_TYPES,
    EXTERNAL_TYPES,
    SENSITIVE_DATA,
    Component,
    ComponentType,
    DataFlow,
    SystemModel,
)


@dataclass
class Context:
    model: SystemModel
    inbound: dict[str, list[DataFlow]] = field(default_factory=lambda: defaultdict(list))
    outbound: dict[str, list[DataFlow]] = field(default_factory=lambda: defaultdict(list))

    @classmethod
    def build(cls, model: SystemModel) -> Context:
        ctx = cls(model=model)
        for f in model.data_flows:
            ctx.outbound[f.source].append(f)
            ctx.inbound[f.target].append(f)
        return ctx

    # ---- component helpers -------------------------------------------------
    def comp(self, cid: str) -> Component:
        return self.model.component(cid)

    def trust_of(self, c: Component) -> int:
        return self.model.trust(c.trust_zone)

    def exposed(self, c: Component) -> bool:
        """Reachable from a less trusted zone, from the internet, or from an external entity."""
        if c.internet_facing:
            return True
        for f in self.inbound[c.id]:
            src = self.comp(f.source)
            if src.type in EXTERNAL_TYPES or self.trust_of(src) < self.trust_of(c):
                return True
        return False

    def untrusted_input(self, c: Component) -> bool:
        """Receives data that originates outside its trust level (users, third parties, retrieved content)."""
        if c.internet_facing:
            return True
        for f in self.inbound[c.id]:
            src = self.comp(f.source)
            if src.type in EXTERNAL_TYPES or self.trust_of(src) < self.trust_of(c):
                return True
            if src.type in {ComponentType.vector_store, ComponentType.tool}:
                return True
        return False

    def sensitive(self, c: Component) -> set[str]:
        held = set(c.data) | set(c.tags)
        for f in self.inbound[c.id] + self.outbound[c.id]:
            held |= set(f.data)
        return held & SENSITIVE_DATA

    def flows_to_types(self, c: Component, types: set[ComponentType]) -> list[DataFlow]:
        return [f for f in self.outbound[c.id] if self.comp(f.target).type in types]

    def flows_from_types(self, c: Component, types: set[ComponentType]) -> list[DataFlow]:
        return [f for f in self.inbound[c.id] if self.comp(f.source).type in types]

    def feeds_ai(self, c: Component) -> bool:
        return bool(self.flows_to_types(c, AI_TYPES))

    def has(self, c: Component, *controls: str) -> bool:
        return any(k in c.controls for k in controls)

    # ---- flow helpers -------------------------------------------------------
    def crosses_boundary(self, f: DataFlow) -> bool:
        return self.comp(f.source).trust_zone != self.comp(f.target).trust_zone

    def inbound_to_higher_trust(self, f: DataFlow) -> bool:
        return self.trust_of(self.comp(f.source)) < self.trust_of(self.comp(f.target))

    def flow_has(self, f: DataFlow, *controls: str) -> bool:
        return any(k in f.controls for k in controls)
