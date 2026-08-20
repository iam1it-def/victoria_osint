"""Graph projection over the relational store.

All graph reads go through the ``GraphStore`` protocol ([D-3]). Today the only
implementation is Postgres/SQLite; if measurements ever justify a native graph database
we add a second implementation behind the same protocol rather than rewriting callers.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Protocol

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enums import EntityType
from app.models.graph import Entity, Relationship


@dataclass(slots=True)
class GraphFilters:
    """Server-side filtering. A 50 000-edge case must not be shipped to the browser whole."""

    entity_types: set[EntityType] | None = None
    min_confidence: float = 0.0
    source_ids: set[str] | None = None
    limit: int = 5000


@dataclass(slots=True)
class GraphNode:
    id: uuid.UUID
    type: EntityType
    value: str
    label: str
    confidence: float
    is_seed: bool
    depth: int
    attributes: dict = field(default_factory=dict)
    #: Filled by ``annotate_degrees``; the UI sizes nodes by it.
    degree: int = 0


@dataclass(slots=True)
class GraphEdge:
    id: uuid.UUID
    source: uuid.UUID
    target: uuid.UUID
    type: str
    confidence: float
    method: str
    verdict: str
    directed: bool


@dataclass(slots=True)
class GraphView:
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    version: int
    truncated: bool = False


class GraphStore(Protocol):
    async def get_case_graph(
        self, session: AsyncSession, case_id: uuid.UUID, filters: GraphFilters
    ) -> GraphView: ...

    async def neighborhood(
        self,
        session: AsyncSession,
        case_id: uuid.UUID,
        root_id: uuid.UUID,
        depth: int,
        filters: GraphFilters,
    ) -> GraphView: ...


class PostgresGraphStore:
    """Relational implementation (also used on SQLite in the local profile)."""

    async def get_case_graph(
        self, session: AsyncSession, case_id: uuid.UUID, filters: GraphFilters
    ) -> GraphView:
        node_stmt = select(Entity).where(
            Entity.case_id == case_id, Entity.confidence >= filters.min_confidence
        )
        if filters.entity_types:
            node_stmt = node_stmt.where(Entity.type.in_(list(filters.entity_types)))
        # Fetch one extra row to detect truncation without a second COUNT query.
        node_stmt = node_stmt.order_by(Entity.confidence.desc()).limit(filters.limit + 1)

        entities = list((await session.scalars(node_stmt)).all())
        truncated = len(entities) > filters.limit
        entities = entities[: filters.limit]
        node_ids = {e.id for e in entities}

        edge_stmt = select(Relationship).where(
            Relationship.case_id == case_id,
            Relationship.confidence >= filters.min_confidence,
        )
        edges = [
            edge
            for edge in (await session.scalars(edge_stmt)).all()
            # Drop dangling edges: an edge whose endpoint was filtered out would render
            # as a phantom node in the canvas.
            if edge.source_entity_id in node_ids and edge.target_entity_id in node_ids
        ]

        view = GraphView(
            nodes=[_to_node(e) for e in entities],
            edges=[_to_edge(r) for r in edges],
            version=0,
            truncated=truncated,
        )
        annotate_degrees(view)
        return view

    async def neighborhood(
        self,
        session: AsyncSession,
        case_id: uuid.UUID,
        root_id: uuid.UUID,
        depth: int,
        filters: GraphFilters,
    ) -> GraphView:
        """Breadth-first expansion around one node.

        Implemented as iterative queries rather than a recursive CTE so it behaves
        identically on SQLite and Postgres; at MVP depths (≤3) the round-trip count is
        bounded by ``depth``. Phase 1 swaps in the recursive CTE for Postgres — see
        DATA_MODEL.md — behind this same method.
        """
        frontier = {root_id}
        seen = {root_id}
        collected_edges: dict[uuid.UUID, Relationship] = {}

        for _ in range(max(depth, 0)):
            if not frontier:
                break
            stmt = select(Relationship).where(
                Relationship.case_id == case_id,
                Relationship.confidence >= filters.min_confidence,
                or_(
                    Relationship.source_entity_id.in_(list(frontier)),
                    Relationship.target_entity_id.in_(list(frontier)),
                ),
            )
            next_frontier: set[uuid.UUID] = set()
            for rel in (await session.scalars(stmt)).all():
                collected_edges[rel.id] = rel
                for endpoint in (rel.source_entity_id, rel.target_entity_id):
                    if endpoint not in seen:
                        seen.add(endpoint)
                        next_frontier.add(endpoint)
            frontier = next_frontier

        entities = list(
            (await session.scalars(select(Entity).where(Entity.id.in_(list(seen))))).all()
        )
        if filters.entity_types:
            entities = [e for e in entities if e.type in filters.entity_types]
        kept = {e.id for e in entities}

        view = GraphView(
            nodes=[_to_node(e) for e in entities],
            edges=[
                _to_edge(r)
                for r in collected_edges.values()
                if r.source_entity_id in kept and r.target_entity_id in kept
            ],
            version=0,
        )
        annotate_degrees(view)
        return view


def annotate_degrees(view: GraphView) -> None:
    """Set each node's degree in place — drives node sizing and hub detection."""
    degrees: dict[uuid.UUID, int] = {}
    for edge in view.edges:
        degrees[edge.source] = degrees.get(edge.source, 0) + 1
        degrees[edge.target] = degrees.get(edge.target, 0) + 1
    for node in view.nodes:
        node.degree = degrees.get(node.id, 0)


def _to_node(entity: Entity) -> GraphNode:
    return GraphNode(
        id=entity.id,
        type=entity.type,
        value=entity.value,
        label=entity.label or entity.value,
        confidence=entity.confidence,
        is_seed=entity.is_seed,
        depth=entity.discovered_at_depth,
        attributes=entity.attributes or {},
    )


def _to_edge(rel: Relationship) -> GraphEdge:
    return GraphEdge(
        id=rel.id,
        source=rel.source_entity_id,
        target=rel.target_entity_id,
        type=rel.type,
        confidence=rel.confidence,
        method=rel.method,
        verdict=rel.verdict,
        directed=rel.directed,
    )


#: Module-level default; injected via ``api.deps.get_graph_store`` so tests and a future
#: Neo4j read model can substitute an implementation without touching route code.
default_graph_store: GraphStore = PostgresGraphStore()
