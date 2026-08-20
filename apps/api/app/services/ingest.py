"""The ingest transaction: turns a ``ConnectorResult`` into graph state.

This is the only place a connector's findings become entities, relationships and
observations. Everything here follows from one invariant (ARCHITECTURE §2): an entity or
relationship may only exist if at least one ``Observation`` explains where it came from —
so a finding is never written to ``entities``/``relationships`` without an ``Observation``
row in the same flush, and the observation always carries a ``raw_payload_id`` when the
connector supplied raw bytes.

Confidence is never assigned by a connector's word alone: after an observation is
recorded, the subject's *entire* observation history is re-scored via
``services.scoring.score_observations``, so confidence always reflects everything known
about an entity or edge, not just the newest finding.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.base import ConnectorResult, RawRecord
from app.models.enums import SubjectType
from app.models.graph import Case, Entity, Observation, RawPayload, Relationship, Source
from app.services import normalize as norm
from app.services.blobs import BlobStore
from app.services.scoring import ScoredObservation, score_observations
from app.services.ws_hub import broadcast


@dataclass(slots=True)
class IngestSummary:
    entities_created: int = 0
    entities_touched: int = 0
    relationships_created: int = 0
    relationships_touched: int = 0
    observations_created: int = 0
    #: Newly created entities, keyed by id — the frontier the orchestrator expands next.
    new_entities: list[Entity] = field(default_factory=list)


async def ingest_connector_result(
    session: AsyncSession,
    *,
    case: Case,
    run_id: uuid.UUID | None,
    source_id: str,
    subject_entity: Entity,
    depth: int,
    result: ConnectorResult,
    blob_store: BlobStore,
) -> IngestSummary:
    """Write one connector's findings for one (connector, entity) task, atomically.

    ``subject_entity`` is the entity the connector was run against — relationship findings
    whose ``source`` matches it resolve to it directly rather than a fresh lookup, since a
    connector may address its own input with a normalised form that differs by a character
    (e.g. trailing dot) from what is already in the database.
    """
    summary = IngestSummary()

    raw_payload_ids = await _store_raw_payloads(
        session, case=case, raw=result.raw, blob_store=blob_store
    )
    default_raw_payload_id = raw_payload_ids[0] if raw_payload_ids else None

    entity_cache: dict[tuple[str, str], Entity] = {
        (subject_entity.type, subject_entity.value_normalized): subject_entity
    }

    for finding in result.entities:
        entity, created = await _resolve_entity(
            session,
            case=case,
            type_=finding.type,
            value=finding.value,
            depth=depth + 1,
            cache=entity_cache,
        )
        if created:
            summary.entities_created += 1
            summary.new_entities.append(entity)
        else:
            summary.entities_touched += 1

        if finding.attributes:
            entity.attributes = {**entity.attributes, **finding.attributes}
        if finding.label and not entity.label:
            entity.label = finding.label

        session.add(
            Observation(
                case_id=case.id,
                source_id=source_id,
                subject_type=SubjectType.ENTITY,
                subject_id=entity.id,
                raw_payload_id=default_raw_payload_id,
                run_id=run_id,
                method=finding.method,
                confidence=finding.confidence,
                excerpt=finding.rationale,
                observed_at=finding.observed_at,
            )
        )
        summary.observations_created += 1
        await session.flush()
        entity.confidence = await _rescore_entity(session, entity)

    for rel in result.relationships:
        src_entity, src_created = await _resolve_entity(
            session,
            case=case,
            type_=rel.source[0],
            value=rel.source[1],
            depth=depth,
            cache=entity_cache,
        )
        tgt_entity, tgt_created = await _resolve_entity(
            session,
            case=case,
            type_=rel.target[0],
            value=rel.target[1],
            depth=depth + 1,
            cache=entity_cache,
        )
        for created, entity in ((src_created, src_entity), (tgt_created, tgt_entity)):
            if created:
                summary.entities_created += 1
                summary.new_entities.append(entity)

        relationship, rel_created = await _resolve_relationship(
            session,
            case=case,
            source_entity=src_entity,
            target_entity=tgt_entity,
            type_=rel.type,
            directed=rel.directed,
        )
        if rel_created:
            summary.relationships_created += 1
        else:
            summary.relationships_touched += 1
        # Most recent derivation method wins for display. `RelationshipFinding.attributes`
        # has no column to land in yet — `Relationship` carries no `attributes` field, only
        # `rationale` (set below via scoring) — so per-edge attribute findings are dropped
        # here rather than silently attached to a Python attribute SQLAlchemy never persists.
        relationship.method = rel.method

        session.add(
            Observation(
                case_id=case.id,
                source_id=source_id,
                subject_type=SubjectType.RELATIONSHIP,
                subject_id=relationship.id,
                raw_payload_id=default_raw_payload_id,
                run_id=run_id,
                method=rel.method,
                confidence=rel.confidence,
                excerpt=rel.rationale,
            )
        )
        summary.observations_created += 1
        await session.flush()
        relationship.confidence, relationship.rationale = await rescore_relationship(
            session, relationship
        )

    if summary.entities_created or summary.relationships_created:
        case.graph_version += 1
        await broadcast(
            case.id,
            {
                "type": "graph_delta",
                "case_id": str(case.id),
                "graph_version": case.graph_version,
            },
        )

    return summary


async def _store_raw_payloads(
    session: AsyncSession, *, case: Case, raw: list[RawRecord], blob_store: BlobStore
) -> list[uuid.UUID]:
    ids: list[uuid.UUID] = []
    for record in raw:
        ref = await blob_store.put(record.content, content_type=record.content_type)
        existing = await session.scalar(
            select(RawPayload).where(RawPayload.case_id == case.id, RawPayload.sha256 == ref.sha256)
        )
        if existing is not None:
            ids.append(existing.id)
            continue
        payload = RawPayload(
            case_id=case.id,
            sha256=ref.sha256,
            content_type=ref.content_type,
            size_bytes=ref.size_bytes,
            storage_uri=ref.storage_uri,
            request_meta=record.request_meta,
        )
        session.add(payload)
        await session.flush()
        ids.append(payload.id)
    return ids


async def _resolve_entity(
    session: AsyncSession,
    *,
    case: Case,
    type_: str,
    value: str,
    depth: int,
    cache: dict[tuple[str, str], Entity],
) -> tuple[Entity, bool]:
    """Find-or-create by the ``(case_id, type, value_normalized)`` identity ([D-4])."""
    try:
        selector = norm.make_selector(value, type_)
    except norm.NormalizationError:
        # A connector emitted something that fails our own canonicalisation rules — keep
        # the raw value as both display and identity rather than dropping the finding.
        selector = norm.Selector(type=type_, value=value, value_normalized=value.strip().lower())

    cache_key = (selector.type, selector.value_normalized)
    cached = cache.get(cache_key)
    if cached is not None:
        return cached, False

    existing = await session.scalar(
        select(Entity).where(
            Entity.case_id == case.id,
            Entity.type == selector.type,
            Entity.value_normalized == selector.value_normalized,
        )
    )
    if existing is not None:
        cache[cache_key] = existing
        return existing, False

    entity = Entity(
        case_id=case.id,
        type=selector.type,
        value=selector.value,
        value_normalized=selector.value_normalized,
        confidence=0.0,  # set by _rescore_entity once its first observation is recorded
        is_seed=False,
        discovered_at_depth=depth,
    )
    session.add(entity)
    await session.flush()
    cache[cache_key] = entity
    return entity, True


async def _resolve_relationship(
    session: AsyncSession,
    *,
    case: Case,
    source_entity: Entity,
    target_entity: Entity,
    type_: str,
    directed: bool,
) -> tuple[Relationship, bool]:
    existing = await session.scalar(
        select(Relationship).where(
            Relationship.case_id == case.id,
            Relationship.source_entity_id == source_entity.id,
            Relationship.target_entity_id == target_entity.id,
            Relationship.type == type_,
        )
    )
    if existing is not None:
        return existing, False

    relationship = Relationship(
        case_id=case.id,
        source_entity_id=source_entity.id,
        target_entity_id=target_entity.id,
        type=type_,
        directed=directed,
        confidence=0.0,
    )
    session.add(relationship)
    await session.flush()
    return relationship, True


async def _source_lookup(session: AsyncSession, source_ids: set[str]) -> dict[str, Source]:
    if not source_ids:
        return {}
    rows = await session.scalars(select(Source).where(Source.id.in_(list(source_ids))))
    return {s.id: s for s in rows}


async def _rescore_entity(session: AsyncSession, entity: Entity) -> float:
    observations = (
        await session.scalars(
            select(Observation).where(
                Observation.subject_type == SubjectType.ENTITY, Observation.subject_id == entity.id
            )
        )
    ).all()
    sources = await _source_lookup(session, {o.source_id for o in observations})
    scored = [_to_scored(o, sources) for o in observations]
    # Entities carry no analyst verdict (only relationships do) — always machine-scored.
    return score_observations(scored).confidence


async def rescore_relationship(
    session: AsyncSession, relationship: Relationship
) -> tuple[float, list[dict[str, object]]]:
    """Recompute confidence from this edge's full observation history plus its verdict.

    Public (not ``_``-prefixed) because it's also the correct thing to call whenever an
    analyst sets ``relationship.verdict`` outside the ingest path — e.g. the confirm/reject
    endpoint — rather than duplicating the observation-fetch-and-score sequence there.
    """
    observations = (
        await session.scalars(
            select(Observation).where(
                Observation.subject_type == SubjectType.RELATIONSHIP,
                Observation.subject_id == relationship.id,
            )
        )
    ).all()
    sources = await _source_lookup(session, {o.source_id for o in observations})
    scored = [_to_scored(o, sources) for o in observations]
    result = score_observations(scored, verdict=relationship.verdict)
    return result.confidence, result.rationale


def _to_scored(observation: Observation, sources: dict[str, Source]) -> ScoredObservation:
    source = sources.get(observation.source_id)
    return ScoredObservation(
        source_id=observation.source_id,
        upstream_family=source.upstream_family if source else observation.source_id,
        source_reliability=source.reliability if source else 0.5,
        method=observation.method,
        confidence=observation.confidence,
        observed_at=observation.observed_at,
    )
