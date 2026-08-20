"""Investigation run control: start, poll, cancel, and per-task progress.

A run is started against a case and a seed selector — the selector is resolved to an
entity with the same idempotent upsert `POST /cases/{id}/entities` uses, so kicking off an
investigation from a brand-new value and one already on the graph behave identically.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from app.api.deps import CaseEditor, CaseReader, CurrentUser, SessionDep, get_case_for_user
from app.models.graph import Entity
from app.models.run import InvestigationRun, RunTask
from app.schemas import InvestigateRequest, RunOut, RunTaskOut
from app.services import normalize as norm
from app.services.correlation.orchestrator import cancel_run, start_run

router = APIRouter(tags=["runs"])


@router.post(
    "/cases/{case_id}/investigate", response_model=RunOut, status_code=status.HTTP_201_CREATED
)
async def investigate(
    payload: InvestigateRequest, case: CaseEditor, session: SessionDep, user: CurrentUser
) -> RunOut:
    try:
        selector = norm.make_selector(payload.selector, payload.type)
    except norm.NormalizationError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc

    entity = await session.scalar(
        select(Entity).where(
            Entity.case_id == case.id,
            Entity.type == selector.type,
            Entity.value_normalized == selector.value_normalized,
        )
    )
    if entity is None:
        entity = Entity(
            case_id=case.id,
            type=selector.type,
            value=selector.value,
            value_normalized=selector.value_normalized,
            confidence=1.0,  # the analyst asserted it
            is_seed=True,
        )
        session.add(entity)
        case.graph_version += 1
        await session.commit()
        await session.refresh(entity)

    run = await start_run(
        session,
        case=case,
        seed_entity=entity,
        depth=payload.depth,
        started_by_id=user.id,
        enabled_connectors=set(payload.connectors) if payload.connectors else None,
    )
    return RunOut.model_validate(run)


@router.get("/cases/{case_id}/runs", response_model=list[RunOut])
async def list_runs(case: CaseReader, session: SessionDep) -> list[RunOut]:
    runs = (
        await session.scalars(
            select(InvestigationRun)
            .where(InvestigationRun.case_id == case.id)
            .order_by(InvestigationRun.created_at.desc())
        )
    ).all()
    return [RunOut.model_validate(r) for r in runs]


@router.get("/runs/{run_id}", response_model=RunOut)
async def get_run(run_id: uuid.UUID, session: SessionDep, user: CurrentUser) -> RunOut:
    run = await _load_run_for_user(session, user, run_id)
    return RunOut.model_validate(run)


@router.get("/runs/{run_id}/tasks", response_model=list[RunTaskOut])
async def list_run_tasks(
    run_id: uuid.UUID, session: SessionDep, user: CurrentUser
) -> list[RunTaskOut]:
    await _load_run_for_user(session, user, run_id)
    tasks = (
        await session.scalars(
            select(RunTask).where(RunTask.run_id == run_id).order_by(RunTask.started_at.asc())
        )
    ).all()
    return [RunTaskOut.model_validate(t) for t in tasks]


@router.post("/runs/{run_id}/cancel", response_model=RunOut)
async def cancel(run_id: uuid.UUID, session: SessionDep, user: CurrentUser) -> RunOut:
    run = await _load_run_for_user(session, user, run_id)
    run = await cancel_run(session, run)
    return RunOut.model_validate(run)


async def _load_run_for_user(session, user, run_id: uuid.UUID) -> InvestigationRun:
    run = await session.get(InvestigationRun, run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
    # Reuses the case's own membership check — a run is only visible to whoever can see
    # its case, and a non-member gets 404 rather than a 403 that would confirm it exists.
    await get_case_for_user(session, user, run.case_id)
    return run
