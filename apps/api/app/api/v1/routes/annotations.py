"""Analyst annotations: notes, tags, and confirm/reject verdicts on edges."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import delete, select

from app.api.deps import (
    CaseEditor,
    CaseReader,
    CurrentUser,
    SessionDep,
    get_case_for_user,
    get_membership,
)
from app.models.collab import EntityTag, Note, Tag
from app.models.enums import Role
from app.models.graph import Case, Entity, Relationship
from app.schemas import EdgeOut, NoteCreate, NoteOut, NoteUpdate, TagCreate, TagOut, VerdictRequest
from app.services.ingest import rescore_relationship
from app.services.ws_hub import broadcast

router = APIRouter(tags=["annotations"])


# ---- Notes --------------------------------------------------------------------------------


@router.post("/cases/{case_id}/notes", response_model=NoteOut, status_code=status.HTTP_201_CREATED)
async def create_note(
    payload: NoteCreate, case: CaseEditor, session: SessionDep, user: CurrentUser
) -> NoteOut:
    if payload.entity_id is not None and payload.relationship_id is not None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "a note may be anchored to an entity or a relationship, never both",
        )
    if payload.entity_id is not None:
        entity = await session.get(Entity, payload.entity_id)
        if entity is None or entity.case_id != case.id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "entity not found")
    if payload.relationship_id is not None:
        relationship = await session.get(Relationship, payload.relationship_id)
        if relationship is None or relationship.case_id != case.id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "relationship not found")

    note = Note(
        case_id=case.id,
        author_id=user.id,
        body=payload.body,
        entity_id=payload.entity_id,
        relationship_id=payload.relationship_id,
    )
    session.add(note)
    await session.commit()
    await session.refresh(note)
    return NoteOut.model_validate(note)


@router.get("/cases/{case_id}/notes", response_model=list[NoteOut])
async def list_notes(
    case: CaseReader,
    session: SessionDep,
    entity_id: uuid.UUID | None = Query(default=None),
    relationship_id: uuid.UUID | None = Query(default=None),
) -> list[NoteOut]:
    stmt = select(Note).where(Note.case_id == case.id)
    if entity_id is not None:
        stmt = stmt.where(Note.entity_id == entity_id)
    if relationship_id is not None:
        stmt = stmt.where(Note.relationship_id == relationship_id)
    stmt = stmt.order_by(Note.created_at.desc())
    notes = (await session.scalars(stmt)).all()
    return [NoteOut.model_validate(n) for n in notes]


@router.patch("/notes/{note_id}", response_model=NoteOut)
async def update_note(
    note_id: uuid.UUID, payload: NoteUpdate, session: SessionDep, user: CurrentUser
) -> NoteOut:
    note = await _load_note_for_editor(session, user, note_id)
    note.body = payload.body
    await session.commit()
    await session.refresh(note)
    return NoteOut.model_validate(note)


@router.delete("/notes/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_note(note_id: uuid.UUID, session: SessionDep, user: CurrentUser) -> None:
    note = await _load_note_for_editor(session, user, note_id)
    await session.delete(note)
    await session.commit()


async def _load_note_for_editor(session: SessionDep, user: CurrentUser, note_id: uuid.UUID) -> Note:
    """Load a note, then authorise via its parent case (same pattern as
    ``routes.runs._load_run_for_user``). Any analyst-or-above on the case may edit any
    note — this is a shared case workspace, not per-user private notes."""
    note = await session.get(Note, note_id)
    if note is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "note not found")
    await _require_editor(session, user, note.case_id)
    return note


async def _require_editor(session: SessionDep, user: CurrentUser, case_id: uuid.UUID) -> Case:
    """Case-membership + analyst-or-above check for endpoints keyed off a child row's id
    rather than ``{case_id}`` in the path, so they can't use the ``CaseEditor`` dependency
    directly."""
    case = await get_case_for_user(session, user, case_id)
    if user.is_superuser:
        return case
    membership = await get_membership(session, user, case.workspace_id)
    assert membership is not None  # get_case_for_user already rejected non-members
    if not Role(membership.role).can(Role.ANALYST):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "requires analyst role or higher in this workspace"
        )
    return case


# ---- Tags -----------------------------------------------------------------------------------


@router.post("/cases/{case_id}/tags", response_model=TagOut, status_code=status.HTTP_201_CREATED)
async def create_tag(payload: TagCreate, case: CaseEditor, session: SessionDep) -> TagOut:
    existing = await session.scalar(
        select(Tag).where(Tag.case_id == case.id, Tag.name == payload.name)
    )
    if existing is not None:
        # Idempotent by design, mirroring cases.create_entity's upsert: re-adding a known
        # tag name returns the existing row rather than a duplicate or a 409.
        return TagOut.model_validate(existing)

    tag = Tag(case_id=case.id, name=payload.name, color=payload.color)
    session.add(tag)
    await session.commit()
    await session.refresh(tag)
    return TagOut.model_validate(tag)


@router.get("/cases/{case_id}/tags", response_model=list[TagOut])
async def list_tags(case: CaseReader, session: SessionDep) -> list[TagOut]:
    tags = (await session.scalars(select(Tag).where(Tag.case_id == case.id))).all()
    return [TagOut.model_validate(t) for t in tags]


@router.delete("/tags/{tag_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_tag(tag_id: uuid.UUID, session: SessionDep, user: CurrentUser) -> None:
    tag = await session.get(Tag, tag_id)
    if tag is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "tag not found")
    await _require_editor(session, user, tag.case_id)
    # entity_tags rows are removed by the FK's ON DELETE CASCADE.
    await session.delete(tag)
    await session.commit()


@router.post("/entities/{entity_id}/tags/{tag_id}", status_code=status.HTTP_204_NO_CONTENT)
async def attach_tag(
    entity_id: uuid.UUID, tag_id: uuid.UUID, session: SessionDep, user: CurrentUser
) -> None:
    entity, tag = await _load_entity_and_tag(session, user, entity_id, tag_id)
    existing = await session.scalar(
        select(EntityTag).where(EntityTag.entity_id == entity.id, EntityTag.tag_id == tag.id)
    )
    if existing is not None:
        return  # already attached: idempotent no-op
    session.add(EntityTag(entity_id=entity.id, tag_id=tag.id))
    await session.commit()


@router.delete("/entities/{entity_id}/tags/{tag_id}", status_code=status.HTTP_204_NO_CONTENT)
async def detach_tag(
    entity_id: uuid.UUID, tag_id: uuid.UUID, session: SessionDep, user: CurrentUser
) -> None:
    entity, tag = await _load_entity_and_tag(session, user, entity_id, tag_id)
    await session.execute(
        delete(EntityTag).where(EntityTag.entity_id == entity.id, EntityTag.tag_id == tag.id)
    )
    await session.commit()  # a no-op delete still commits cleanly; still 204 either way


async def _load_entity_and_tag(
    session: SessionDep, user: CurrentUser, entity_id: uuid.UUID, tag_id: uuid.UUID
) -> tuple[Entity, Tag]:
    entity = await session.get(Entity, entity_id)
    if entity is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "entity not found")
    await _require_editor(session, user, entity.case_id)
    tag = await session.get(Tag, tag_id)
    if tag is None or tag.case_id != entity.case_id:
        # Don't leak whether a tag id exists in a different case.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "tag not found")
    return entity, tag


# ---- Verdicts -------------------------------------------------------------------------------


@router.post("/relationships/{relationship_id}/verdict", response_model=EdgeOut)
async def set_verdict(
    relationship_id: uuid.UUID, payload: VerdictRequest, session: SessionDep, user: CurrentUser
) -> EdgeOut:
    """Confirm/reject/un-set an edge — an analytical judgement call, gated like adding
    entities. Confidence is always recomputed via ``rescore_relationship`` rather than
    reimplementing scoring here."""
    relationship = await session.get(Relationship, relationship_id)
    if relationship is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "relationship not found")
    case = await _require_editor(session, user, relationship.case_id)

    relationship.verdict = payload.verdict
    relationship.confidence, relationship.rationale = await rescore_relationship(
        session, relationship
    )
    case.graph_version += 1
    await session.commit()
    await session.refresh(relationship)

    await broadcast(
        case.id,
        {"type": "graph_delta", "case_id": str(case.id), "graph_version": case.graph_version},
    )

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
