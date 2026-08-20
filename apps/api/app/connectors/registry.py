"""Connector registry and the pivot rule table.

The registry is a process-wide singleton populated at import time. The *pivot table* is the
correlation engine's decision surface: given an entity type, which connectors are worth
running? Keeping it declarative here (rather than as branching inside the engine) means
adding a data source never touches engine code.
"""

from __future__ import annotations

from collections import defaultdict

from app.connectors.base import Connector, ConnectorDescriptor
from app.models.enums import EntityType


class ConnectorRegistry:
    def __init__(self) -> None:
        self._connectors: dict[str, Connector] = {}
        self._by_input: dict[EntityType, list[str]] = defaultdict(list)

    def register(self, connector: Connector) -> Connector:
        cid = connector.descriptor.id
        if cid in self._connectors:
            raise ValueError(f"duplicate connector id: {cid}")
        self._connectors[cid] = connector
        for etype in connector.descriptor.accepts:
            self._by_input[etype].append(cid)
        return connector

    def get(self, connector_id: str) -> Connector | None:
        return self._connectors.get(connector_id)

    def all(self) -> list[Connector]:
        return list(self._connectors.values())

    def descriptors(self) -> list[ConnectorDescriptor]:
        return [c.descriptor for c in self._connectors.values()]

    def for_entity_type(
        self,
        entity_type: EntityType,
        *,
        enabled: set[str] | None = None,
        available_keys: set[str] | None = None,
    ) -> list[Connector]:
        """Connectors that can pivot from ``entity_type``.

        Filtered by (a) the case's enabled set, and (b) whether a key-gated source actually
        has a credential — running a connector that will certainly 401 wastes budget and
        leaks an identifiable request to the upstream for nothing.
        """
        result: list[Connector] = []
        for cid in self._by_input.get(entity_type, []):
            connector = self._connectors[cid]
            desc = connector.descriptor
            if enabled is not None and cid not in enabled:
                continue
            if enabled is None and not desc.enabled_by_default:
                continue
            if desc.requires_key and (available_keys is None or cid not in available_keys):
                continue
            result.append(connector)
        # Cheap/high-reliability sources first: a run that exhausts its budget should have
        # spent it on the best evidence available.
        return sorted(result, key=lambda c: -c.descriptor.reliability)


registry = ConnectorRegistry()
