"""Infrastructure change monitoring: create/list/update/delete monitors and their diffs."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from app.api.deps import (
    CaseEditor,
    CaseReader,
    CurrentUser,
    SessionDep,
    get_case_for_user,
    get_membership,
)
from app.models.enums import Role
from app.models.graph import Entity
from app.models.monitor import Monitor, MonitorRun
from app.schemas import MonitorCreate, MonitorOut, MonitorRunOut, MonitorUpdate
from app.services.monitoring import create_monitor

router = APIRouter(tags=["monitors"])


@router.post(
    "/cases/{case_id}/monitors", response_model=MonitorOut, status_code=status.HTTP_201_CREATED
)
async def create(
    payload: MonitorCreate, case: CaseEditor, session: SessionDep, user: CurrentUser
) -> MonitorOut:
    entity = await session.get(Entity, payload.entity_id)
    if entity is None or entity.case_id != case.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "entity not found")

    monitor = await create_monitor(
        session,
        case=case,
        entity=entity,
        interval_seconds=payload.interval_seconds,
        depth=payload.depth,
        connectors=payload.connectors,
        created_by_id=user.id,
    )
    return MonitorOut.model_validate(monitor)


@router.get("/cases/{case_id}/monitors", response_model=list[MonitorOut])
async def list_for_case(case: CaseReader, session: SessionDep) -> list[MonitorOut]:
    monitors = (await session.scalars(select(Monitor).where(Monitor.case_id == case.id))).all()
    return [MonitorOut.model_validate(m) for m in monitors]


@router.patch("/monitors/{monitor_id}", response_model=MonitorOut)
async def update(
    monitor_id: uuid.UUID, payload: MonitorUpdate, session: SessionDep, user: CurrentUser
) -> MonitorOut:
    monitor = await _load_for_editor(session, user, monitor_id)
    if payload.enabled is not None:
        monitor.enabled = payload.enabled
    if payload.interval_seconds is not None:
        monitor.interval_seconds = payload.interval_seconds
    await session.commit()
    await session.refresh(monitor)
    return MonitorOut.model_validate(monitor)


@router.delete("/monitors/{monitor_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete(monitor_id: uuid.UUID, session: SessionDep, user: CurrentUser) -> None:
    monitor = await _load_for_editor(session, user, monitor_id)
    await session.delete(monitor)
    await session.commit()


@router.get("/monitors/{monitor_id}/runs", response_model=list[MonitorRunOut])
async def list_runs(
    monitor_id: uuid.UUID, session: SessionDep, user: CurrentUser
) -> list[MonitorRunOut]:
    monitor = await _load_for_editor(session, user, monitor_id)
    runs = (
        await session.scalars(
            select(MonitorRun)
            .where(MonitorRun.monitor_id == monitor.id)
            .order_by(MonitorRun.created_at.desc())
        )
    ).all()
    return [MonitorRunOut.model_validate(r) for r in runs]


async def _load_for_editor(
    session: SessionDep, user: CurrentUser, monitor_id: uuid.UUID
) -> Monitor:
    """Load a monitor, then authorise via its parent case — same pattern as
    ``routes.annotations._require_editor`` and ``routes.runs._load_run_for_user``, since a
    monitor is keyed by its own id in the path, not ``{case_id}``."""
    monitor = await session.get(Monitor, monitor_id)
    if monitor is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "monitor not found")
    case = await get_case_for_user(session, user, monitor.case_id)
    if not user.is_superuser:
        membership = await get_membership(session, user, case.workspace_id)
        assert membership is not None  # get_case_for_user already rejected non-members
        if not Role(membership.role).can(Role.ANALYST):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, "requires analyst role or higher in this workspace"
            )
    return monitor
