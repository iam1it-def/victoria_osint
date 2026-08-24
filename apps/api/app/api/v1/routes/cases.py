"""Case CRUD, entity seeding and the graph read endpoints."""

from __future__ import annotations

import uuid
from collections import defaultdict

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import delete, func, select

from app.api.deps import (
    CaseAdmin,
    CaseEditor,
    CaseReader,
    CurrentUser,
    GraphStoreDep,
    SessionDep,
    get_case_for_user,
    get_membership,
)
from app.models.enums import CaseStatus, EntityType, Method, Role, SubjectType, Verdict
from app.models.graph import Case, Entity, Observation, Relationship, Source
from app.models.run import InvestigationRun
from app.models.user import WorkspaceMember
from app.schemas import (
    CaseCreate,
    CaseOut,
    CaseStats,
    CaseUpdate,
    EdgeOut,
    EntityCreate,
    EntityDetailOut,
    GraphOut,
    NodeOut,
    ObservationOut,
    RelationshipCreate,
)
from app.services import normalize as norm
from app.services.graph import GraphFilters
from app.services.scoring import ScoredObservation, score_observations
from app.services.ws_hub import broadcast

router = APIRouter(tags=["cases"])


@router.post("/cases", response_model=CaseOut, status_code=status.HTTP_201_CREATED)
async def create_case(payload: CaseCreate, session: SessionDep, user: CurrentUser) -> CaseOut:
    workspace_id = payload.workspace_id
    if workspace_id is None:
        # Default to the user's first workspace — every account has one from registration.
        membership = await session.scalar(
            select(WorkspaceMember).where(WorkspaceMember.user_id == user.id).limit(1)
        )
        if membership is None:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "user has no workspace")
        workspace_id = membership.workspace_id
    else:
        membership = await session.scalar(
            select(WorkspaceMember).where(
                WorkspaceMember.workspace_id == workspace_id,
                WorkspaceMember.user_id == user.id,
            )
        )
        if membership is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "workspace not found")

    case = Case(
        workspace_id=workspace_id,
        title=payload.title,
        description=payload.description,
        priority=payload.priority,
        enabled_connectors=payload.enabled_connectors,
        created_by_id=user.id,
    )
    session.add(case)
    await session.commit()
    await session.refresh(case)
    return CaseOut.model_validate(case)


@router.get("/cases", response_model=list[CaseOut])
async def list_cases(
    session: SessionDep,
    user: CurrentUser,
    status_filter: CaseStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[CaseOut]:
    # Scoped by membership at the query level — case isolation is never left to a later check.
    workspace_ids = (
        await session.scalars(
            select(WorkspaceMember.workspace_id).where(WorkspaceMember.user_id == user.id)
        )
    ).all()
    if not workspace_ids:
        return []

    stmt = select(Case).where(Case.workspace_id.in_(list(workspace_ids)))
    if status_filter is not None:
        stmt = stmt.where(Case.status == status_filter)
    stmt = stmt.order_by(Case.updated_at.desc()).limit(limit).offset(offset)
    return [CaseOut.model_validate(c) for c in (await session.scalars(stmt)).all()]


@router.get("/cases/{case_id}", response_model=CaseOut)
async def get_case(case: CaseReader) -> CaseOut:
    return CaseOut.model_validate(case)


@router.patch("/cases/{case_id}", response_model=CaseOut)
async def update_case(payload: CaseUpdate, case: CaseEditor, session: SessionDep) -> CaseOut:
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(case, field, value)
    await session.commit()
    await session.refresh(case)
    return CaseOut.model_validate(case)


@router.delete("/cases/{case_id}", status_code=status.HTTP_204_NO_CONTENT)
async def archive_case(
    case: CaseAdmin,
    session: SessionDep,
    hard: bool = Query(
        default=False,
        description="Permanently delete the case and everything in it, instead of archiving.",
    ),
) -> None:
    if hard:
        # Explicit opt-in only: an analyst clicking "delete this case" from the case list
        # means gone, not merely hidden. Every child row (entities, relationships,
        # observations, raw payloads, runs, notes, tags) cascades via ON DELETE CASCADE.
        await session.delete(case)
        await session.commit()
        return
    # Default is a soft delete. Destroying an investigation's evidence chain on a DELETE
    # call is not a recoverable mistake by default; hard deletion above is the explicit,
    # admin-only escape hatch.
    case.status = CaseStatus.ARCHIVED
    await session.commit()


@router.get("/cases/{case_id}/stats", response_model=CaseStats)
async def case_stats(case: CaseReader, session: SessionDep) -> CaseStats:
    entity_count = await session.scalar(
        select(func.count()).select_from(Entity).where(Entity.case_id == case.id)
    )
    rel_count = await session.scalar(
        select(func.count()).select_from(Relationship).where(Relationship.case_id == case.id)
    )
    run_count = await session.scalar(
        select(func.count())
        .select_from(InvestigationRun)
        .where(InvestigationRun.case_id == case.id)
    )
    by_type = await session.execute(
        select(Entity.type, func.count()).where(Entity.case_id == case.id).group_by(Entity.type)
    )
    return CaseStats(
        entity_count=entity_count or 0,
        relationship_count=rel_count or 0,
        run_count=run_count or 0,
        entities_by_type={str(t): c for t, c in by_type.all()},
    )


@router.get("/cases/{case_id}/graph", response_model=GraphOut)
async def get_graph(
    case: CaseReader,
    session: SessionDep,
    store: GraphStoreDep,
    min_confidence: float = Query(default=0.0, ge=0.0, le=1.0),
    types: list[EntityType] | None = Query(default=None),
    limit: int = Query(default=2000, ge=1, le=20000),
) -> GraphOut:
    view = await store.get_case_graph(
        session,
        case.id,
        GraphFilters(
            entity_types=set(types) if types else None,
            min_confidence=min_confidence,
            limit=limit,
        ),
    )
    return GraphOut(
        nodes=[NodeOut.model_validate(n) for n in view.nodes],
        edges=[EdgeOut.model_validate(e) for e in view.edges],
        version=case.graph_version,
        truncated=view.truncated,
    )


@router.get("/cases/{case_id}/graph/neighborhood/{entity_id}", response_model=GraphOut)
async def get_neighborhood(
    entity_id: uuid.UUID,
    case: CaseReader,
    session: SessionDep,
    store: GraphStoreDep,
    depth: int = Query(default=1, ge=1, le=4),
    min_confidence: float = Query(default=0.0, ge=0.0, le=1.0),
) -> GraphOut:
    view = await store.neighborhood(
        session, case.id, entity_id, depth, GraphFilters(min_confidence=min_confidence)
    )
    return GraphOut(
        nodes=[NodeOut.model_validate(n) for n in view.nodes],
        edges=[EdgeOut.model_validate(e) for e in view.edges],
        version=case.graph_version,
    )


@router.post(
    "/cases/{case_id}/entities", response_model=NodeOut, status_code=status.HTTP_201_CREATED
)
async def create_entity(payload: EntityCreate, case: CaseEditor, session: SessionDep) -> NodeOut:
    """Add an analyst-supplied entity (typically the seed of an investigation)."""
    try:
        selector = norm.make_selector(payload.value, payload.type)
    except norm.NormalizationError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc

    existing = await session.scalar(
        select(Entity).where(
            Entity.case_id == case.id,
            Entity.type == selector.type,
            Entity.value_normalized == selector.value_normalized,
        )
    )
    if existing is not None:
        # Idempotent by design: re-adding a known selector returns the existing node
        # rather than a duplicate or an error.
        return _node_out(existing)

    entity = Entity(
        case_id=case.id,
        type=selector.type,
        value=selector.value,
        value_normalized=selector.value_normalized,
        label=payload.label,
        attributes=payload.attributes,
        confidence=1.0,  # the analyst asserted it
        is_seed=True,
    )
    session.add(entity)
    case.graph_version += 1
    await session.commit()
    await session.refresh(entity)
    return _node_out(entity)


@router.get("/cases/{case_id}/entities/{entity_id}", response_model=EntityDetailOut)
async def get_entity_detail(
    entity_id: uuid.UUID, case: CaseReader, session: SessionDep
) -> EntityDetailOut:
    """Node inspector payload: the entity plus every observation that supports it.

    This endpoint is the product's transparency guarantee made concrete — an analyst can
    always answer "where did this come from?" without leaving the graph.
    """
    entity = await session.get(Entity, entity_id)
    if entity is None or entity.case_id != case.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "entity not found")

    observations = (
        await session.scalars(
            select(Observation)
            .where(
                Observation.case_id == case.id,
                Observation.subject_type == SubjectType.ENTITY,
                Observation.subject_id == entity_id,
            )
            .order_by(Observation.fetched_at.desc())
        )
    ).all()

    sources = {
        s.id: s
        for s in (
            await session.scalars(
                select(Source).where(Source.id.in_([o.source_id for o in observations] or [""]))
            )
        ).all()
    }
    scored = [
        ScoredObservation(
            source_id=o.source_id,
            upstream_family=(
                sources[o.source_id].upstream_family if o.source_id in sources else o.source_id
            ),
            source_reliability=(
                sources[o.source_id].reliability if o.source_id in sources else 0.5
            ),
            method=o.method,
            confidence=o.confidence,
            observed_at=o.observed_at,
        )
        for o in observations
    ]
    result = score_observations(scored)

    return EntityDetailOut(
        entity=_node_out(entity),
        observations=[
            ObservationOut(
                id=o.id,
                source_id=o.source_id,
                method=str(o.method),
                confidence=o.confidence,
                excerpt=o.excerpt,
                observed_at=o.observed_at,
                fetched_at=o.fetched_at,
                raw_payload_id=o.raw_payload_id,
            )
            for o in observations
        ],
        rationale=result.rationale,
    )


@router.delete("/cases/{case_id}/entities/{entity_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_entity(
    entity_id: uuid.UUID,
    case: CaseEditor,
    session: SessionDep,
    cascade: bool = Query(
        default=False,
        description=(
            "false (default): remove only this entity — its own relationships go with it, "
            "but every other entity stays on the graph, now standing alone if this was its "
            "only link. true: also remove any entity that would be left with no remaining "
            "path back to another node once this one is gone (a discovered branch that "
            "existed only because of this entity)."
        ),
    ),
) -> None:
    entity = await session.get(Entity, entity_id)
    if entity is None or entity.case_id != case.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "entity not found")

    removal_ids = (
        await _cascade_removal_set(session, case.id, entity_id) if cascade else {entity_id}
    )
    await _remove_entities(session, case, removal_ids)

    await broadcast(
        case.id,
        {"type": "graph_delta", "case_id": str(case.id), "graph_version": case.graph_version},
    )


async def _cascade_removal_set(
    session: SessionDep, case_id: uuid.UUID, entity_id: uuid.UUID
) -> set[uuid.UUID]:
    """Follow outgoing relationships from ``entity_id`` and pull in every downstream entity
    that would end up with no remaining incoming path once the starting entity is gone —
    i.e. a branch of the graph that only exists *because of* it. An entity reachable from
    elsewhere too is left untouched; only the edge to it is removed."""
    rows = (
        await session.execute(
            select(Relationship.source_entity_id, Relationship.target_entity_id).where(
                Relationship.case_id == case_id
            )
        )
    ).all()
    outgoing: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
    incoming: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
    for source_id, target_id in rows:
        outgoing[source_id].append(target_id)
        incoming[target_id].append(source_id)

    to_remove = {entity_id}
    changed = True
    while changed:
        changed = False
        frontier = set()
        for node in to_remove:
            for nxt in outgoing.get(node, []):
                if nxt in to_remove:
                    continue
                sources = incoming.get(nxt, [])
                if sources and all(s in to_remove for s in sources):
                    frontier.add(nxt)
        if frontier:
            to_remove |= frontier
            changed = True
    return to_remove


async def _remove_entities(session: SessionDep, case: Case, entity_ids: set[uuid.UUID]) -> None:
    """Delete a set of entities and everything that exists only to explain them:
    their relationships (in or out) and the observations backing both. Entities cascade
    their relationships via the FK's ON DELETE CASCADE, but ``Observation`` carries no FK
    (it references entities *or* relationships by a plain subject id — see ``models.graph``),
    so it needs explicit cleanup or a deleted node would leave orphaned provenance rows behind.
    """
    relationship_ids = (
        await session.scalars(
            select(Relationship.id).where(
                Relationship.case_id == case.id,
                (Relationship.source_entity_id.in_(entity_ids))
                | (Relationship.target_entity_id.in_(entity_ids)),
            )
        )
    ).all()

    if relationship_ids:
        await session.execute(
            delete(Observation).where(
                Observation.subject_type == SubjectType.RELATIONSHIP,
                Observation.subject_id.in_(relationship_ids),
            )
        )
    await session.execute(
        delete(Observation).where(
            Observation.subject_type == SubjectType.ENTITY,
            Observation.subject_id.in_(entity_ids),
        )
    )
    await session.execute(delete(Entity).where(Entity.id.in_(entity_ids)))
    case.graph_version += 1
    await session.commit()


@router.post(
    "/cases/{case_id}/relationships", response_model=EdgeOut, status_code=status.HTTP_201_CREATED
)
async def create_relationship(
    payload: RelationshipCreate, case: CaseEditor, session: SessionDep
) -> EdgeOut:
    """Manually draw an edge between two existing entities — the analyst asserting a link
    the connectors didn't find, same trust level as a manually-added entity (no upstream
    observation; the analyst's say-so *is* the provenance)."""
    if payload.source_entity_id == payload.target_entity_id:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "an entity cannot link to itself")

    source_entity = await session.get(Entity, payload.source_entity_id)
    target_entity = await session.get(Entity, payload.target_entity_id)
    if (
        source_entity is None
        or target_entity is None
        or source_entity.case_id != case.id
        or target_entity.case_id != case.id
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "entity not found")

    existing = await session.scalar(
        select(Relationship).where(
            Relationship.case_id == case.id,
            Relationship.source_entity_id == payload.source_entity_id,
            Relationship.target_entity_id == payload.target_entity_id,
            Relationship.type == payload.type,
        )
    )
    if existing is not None:
        # Idempotent, mirroring create_entity's re-add behaviour.
        return _edge_out(existing)

    relationship = Relationship(
        case_id=case.id,
        source_entity_id=payload.source_entity_id,
        target_entity_id=payload.target_entity_id,
        type=payload.type,
        directed=payload.directed,
        confidence=payload.confidence,
        method=Method.ANALYST_ASSERTION,
        verdict=Verdict.CONFIRMED,
        rationale=[{"reason": "manually linked by analyst"}],
    )
    session.add(relationship)
    case.graph_version += 1
    await session.commit()
    await session.refresh(relationship)

    await broadcast(
        case.id,
        {"type": "graph_delta", "case_id": str(case.id), "graph_version": case.graph_version},
    )

    return _edge_out(relationship)


@router.delete("/relationships/{relationship_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_relationship(
    relationship_id: uuid.UUID, session: SessionDep, user: CurrentUser
) -> None:
    """Cut a single edge without touching either entity it connects."""
    relationship = await session.get(Relationship, relationship_id)
    if relationship is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "relationship not found")
    case = await _require_editor_for_case(session, user, relationship.case_id)

    await session.execute(
        delete(Observation).where(
            Observation.subject_type == SubjectType.RELATIONSHIP,
            Observation.subject_id == relationship.id,
        )
    )
    await session.delete(relationship)
    case.graph_version += 1
    await session.commit()

    await broadcast(
        case.id,
        {"type": "graph_delta", "case_id": str(case.id), "graph_version": case.graph_version},
    )


async def _require_editor_for_case(
    session: SessionDep, user: CurrentUser, case_id: uuid.UUID
) -> Case:
    """Same role check as the ``CaseEditor`` dependency, for endpoints keyed off a child
    row's id rather than ``{case_id}`` in the path (mirrors routes.annotations)."""
    case = await get_case_for_user(session, user, case_id)
    if user.is_superuser:
        return case
    membership = await get_membership(session, user, case.workspace_id)
    assert membership is not None
    if not Role(membership.role).can(Role.ANALYST):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "requires analyst role or higher in this workspace"
        )
    return case


def _edge_out(relationship: Relationship) -> EdgeOut:
    return EdgeOut(
        id=relationship.id,
        source=relationship.source_entity_id,
        target=relationship.target_entity_id,
        type=relationship.type,
        confidence=relationship.confidence,
        method=relationship.method,
        verdict=relationship.verdict,
        directed=relationship.directed,
    )


def _node_out(entity: Entity) -> NodeOut:
    return NodeOut(
        id=entity.id,
        type=entity.type,
        value=entity.value,
        label=entity.label or entity.value,
        confidence=entity.confidence,
        is_seed=entity.is_seed,
        depth=entity.discovered_at_depth,
        degree=0,
        attributes=entity.attributes or {},
    )
