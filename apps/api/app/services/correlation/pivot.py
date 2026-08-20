"""The pivot rule table and ``PivotPlanner`` (ARCHITECTURE §5, step 3).

``ConnectorRegistry.for_entity_type`` already answers "which registered connectors accept
this entity type, given the case's enabled set and available keys?" and orders them by raw
reliability. The pivot table sitting in front of it is a *product* decision, not a registry
concern: for a given entity type, which sources are actually worth trying, and in what
order, before a budget-limited run has to start skipping the rest? Keeping that mapping
declarative here — rather than branching inside the orchestrator — means adding a new
connector to an existing pivot path is a one-line edit, never an engine change.

Depth is the other axis: some pivots are cheap and safe at any depth (email decomposition
is free), while an aggressive fan-out source is only worth its cost near the seed, where a
false lead is easy to prune, and undesirable four hops away, where it would attach a raft of
low-signal nodes nobody asked for.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.connectors.base import Connector
from app.connectors.registry import ConnectorRegistry
from app.connectors.registry import registry as default_registry
from app.models.enums import EntityType

#: Preferred connector order per entity type, most valuable first. Connectors accepting a
#: type but absent from its list here still run — appended after, ordered by reliability —
#: so registering a new connector never silently excludes it from pivoting.
PIVOT_RULES: dict[EntityType, list[str]] = {
    EntityType.EMAIL: ["email_derive"],
    EntityType.DOMAIN: ["crtsh", "dns", "rdap_domain"],
    EntityType.SUBDOMAIN: ["dns"],
    EntityType.IP: ["rdap_ip"],
    EntityType.USERNAME: ["username_enum"],
}

#: Connectors whose fan-out is only worth the noise near the seed. Anything not listed has
#: no depth ceiling beyond the run's own ``max_depth``.
MAX_PIVOT_DEPTH: dict[str, int] = {
    "crtsh": 2,  # a subdomain discovered from a subdomain's own cert is rarely news
    "username_enum": 2,
}


@dataclass(slots=True)
class PivotPlanner:
    """Answers "which connectors should run from this entity, at this depth?"."""

    enabled: set[str] | None = None
    available_keys: set[str] | None = None
    registry: ConnectorRegistry = default_registry

    def plan_for(self, entity_type: EntityType, depth: int) -> list[Connector]:
        candidates = self.registry.for_entity_type(
            entity_type, enabled=self.enabled, available_keys=self.available_keys
        )
        by_id = {c.descriptor.id: c for c in candidates}

        ordered: list[Connector] = []
        for cid in PIVOT_RULES.get(entity_type, []):
            connector = by_id.pop(cid, None)
            if connector is not None:
                ordered.append(connector)
        # Anything the case enabled but the pivot table didn't rank explicitly, worst-first
        # already applied by the registry's reliability sort.
        ordered.extend(by_id.values())

        return [c for c in ordered if depth <= MAX_PIVOT_DEPTH.get(c.descriptor.id, 10**9)]
