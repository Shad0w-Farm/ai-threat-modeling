"""Data-flow diagram as Mermaid flowchart, grouped by trust zone, with open-threat counts."""

from __future__ import annotations

import re
from collections import Counter

from aitm.models import ComponentType, Status, SystemModel, Threat

CT = ComponentType
_SAFE = re.compile(r"[^A-Za-z0-9 _.,:/()+-]")


def _txt(s: str) -> str:
    """Mermaid labels: strip characters that could break the syntax or inject markup."""
    return _SAFE.sub("", s)[:60] or "-"


def _node_id(cid: str) -> str:
    return "n_" + re.sub(r"[^A-Za-z0-9_]", "_", cid)


def _shape(t: ComponentType, label: str) -> str:
    if t in {CT.data_store, CT.vector_store, CT.model_registry}:
        return f'[("{label}")]'
    if t in {CT.external_entity, CT.third_party_api}:
        return f'["{label}"]'
    if t in {CT.llm, CT.agent}:
        return f'{{{{"{label}"}}}}'
    if t == CT.queue:
        return f'[/"{label}"/]'
    return f'("{label}")'


def to_mermaid(model: SystemModel, threats: list[Threat]) -> str:
    open_counts = Counter(t.element_id for t in threats if t.status == Status.open)
    lines = ["flowchart LR"]
    zones: dict[str, list] = {}
    for c in model.components:
        zones.setdefault(c.trust_zone, []).append(c)
    for zid, comps in zones.items():
        z = next((z for z in model.trust_zones if z.id == zid), None)
        title = _txt(f"{(z.name if z and z.name else zid)} (trust {model.trust(zid)})")
        lines.append(f'  subgraph {_node_id("zone_" + zid)}["{title}"]')
        for c in comps:
            n = open_counts.get(c.id, 0)
            label = _txt(c.label) + (f" - {n} open" if n else "")
            lines.append(f"    {_node_id(c.id)}{_shape(c.type, label)}")
        lines.append("  end")
    for f in model.data_flows:
        n = open_counts.get(f.id or "", 0)
        bits = [_txt(f.protocol)]
        if f.data:
            bits.append(_txt(",".join(f.data)))
        if n:
            bits.append(f"{n} open")
        arrow = "-->" if f.is_encrypted else "-.->"
        lines.append(f'  {_node_id(f.source)} {arrow}|"{" / ".join(bits)}"| {_node_id(f.target)}')
    ai = [c for c in model.components if c.type in {CT.llm, CT.agent}]
    if ai:
        lines.append("  classDef ai fill:#efe7ff,stroke:#7c3aed")
        lines.append("  class " + ",".join(_node_id(c.id) for c in ai) + " ai")
    risky = [c for c in model.components if open_counts.get(c.id, 0) >= 5]
    if risky:
        lines.append("  classDef risky stroke:#dc2626,stroke-width:3px")
        lines.append("  class " + ",".join(_node_id(c.id) for c in risky) + " risky")
    return "\n".join(lines)
