"""The monitor scheduler: fires due monitors, then computes diffs for runs they started.

One in-process ``asyncio`` loop, started once from ``main.py``'s lifespan — no APScheduler,
no cron, no Redis-backed beat. That is a deliberate match to [D-5]/[D-7]: the local profile
runs the whole product with zero external services, and a monitor firing every few minutes
to an hour has no throughput requirement an in-process poll can't meet. A server profile
that needs monitors to survive the API process restarting independently is exactly the kind
of thing that would justify introducing a real scheduler — not needed yet.

Each tick does two unrelated jobs, both cheap, both safe to run every poll:

1. **Fire due monitors** — find every ``Monitor`` with ``next_run_at`` in the past and
   ``enabled``, and call the same ``start_run`` a manual "Investigate" click uses.
2. **Diff finished runs** — find every ``MonitorRun`` whose underlying run has reached a
   terminal status but has no diff yet, and compute one.

Splitting diffing into its own pass (rather than awaiting the run inline in step 1) is what
lets this stay a simple poll loop: a monitored run can take anywhere from under a second to
several minutes depending on which connectors it touches, and step 1 must not block on that.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.db.session import get_sessionmaker
from app.models.enums import RunStatus, SubjectType
from app.models.graph import Case, Entity, Observation, Relationship
from app.models.monitor import Monitor, MonitorRun
from app.models.run import InvestigationRun
from app.services.correlation.orchestrator import start_run
from app.services.ws_hub import broadcast

logger = logging.getLogger("victoria.monitoring")

#: How often the loop wakes up to check for due monitors and un-diffed finished runs.
#: Independent of any individual monitor's own interval — this is just the scheduler's
#: own resolution, and it is also the practical floor on how promptly a monitor can fire.
POLL_INTERVAL_SECONDS = 30

_TERMINAL_STATUSES = (RunStatus.COMPLETED, RunStatus.FAILED, RunStatus.CANCELLED)


async def create_monitor(
    session: AsyncSession,
    *,
    case: Case,
    entity: Entity,
    interval_seconds: int,
    depth: int,
    connectors: list[str] | None,
    created_by_id: uuid.UUID | None,
) -> Monitor:
    monitor = Monitor(
        case_id=case.id,
        entity_id=entity.id,
        created_by_id=created_by_id,
        connectors=connectors,
        depth=depth,
        interval_seconds=interval_seconds,
        next_run_at=_utcnow(),  # due immediately; the scheduler picks it up on its next tick
    )
    session.add(monitor)
    await session.commit()
    await session.refresh(monitor)
    return monitor


async def run_scheduler_forever(settings: Settings) -> None:
    """The background task ``main.py`` starts once at boot. Runs until cancelled."""
    logger.info("monitor scheduler started (poll every %ds)", POLL_INTERVAL_SECONDS)
    while True:
        try:
            await scheduler_tick(settings)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - one bad tick must not kill the whole scheduler
            logger.exception("monitor scheduler tick failed")
        await asyncio.sleep(POLL_INTERVAL_SECONDS)


async def scheduler_tick(settings: Settings) -> None:
    sessionmaker = get_sessionmaker(settings)
    async with sessionmaker() as session:
        await _fire_due_monitors(session)
    async with sessionmaker() as session:
        await _diff_finished_runs(session)


async def _fire_due_monitors(session: AsyncSession) -> None:
    now = _utcnow()
    due = (
        await session.scalars(
            select(Monitor).where(Monitor.enabled.is_(True), Monitor.next_run_at <= now)
        )
    ).all()
    for monitor in due:
        entity = await session.get(Entity, monitor.entity_id)
        case = await session.get(Case, monitor.case_id) if entity else None
        if entity is None or case is None:
            # The seed entity or its case was deleted since this monitor was created —
            # nothing left to re-scan. Disable rather than error forever on every tick.
            monitor.enabled = False
            await session.commit()
            continue

        run = await start_run(
            session,
            case=case,
            seed_entity=entity,
            depth=monitor.depth,
            started_by_id=monitor.created_by_id,
            enabled_connectors=set(monitor.connectors) if monitor.connectors else None,
        )
        session.add(MonitorRun(monitor_id=monitor.id, run_id=run.id, created_at=now))
        monitor.last_run_at = now
        monitor.next_run_at = now + timedelta(seconds=monitor.interval_seconds)
        await session.commit()
        logger.info("monitor %s fired run %s", monitor.id, run.id)


async def _diff_finished_runs(session: AsyncSession) -> None:
    pending = (
        await session.scalars(select(MonitorRun).where(MonitorRun.diff_computed_at.is_(None)))
    ).all()
    for monitor_run in pending:
        run = await session.get(InvestigationRun, monitor_run.run_id)
        if run is None or run.status not in _TERMINAL_STATUSES:
            continue  # still running, or somehow gone — leave it for a later tick
        diff = await _compute_diff(session, run)
        monitor_run.diff = diff
        monitor_run.diff_computed_at = _utcnow()
        await session.commit()
        await broadcast(
            run.case_id,
            {
                "type": "monitor_diff",
                "monitor_id": str(monitor_run.monitor_id),
                "run_id": str(run.id),
                "new_entities": len(diff["new_entities"]),
                "new_relationships": len(diff["new_relationships"]),
            },
        )


async def _compute_diff(session: AsyncSession, run: InvestigationRun) -> dict:
    """ "New since last check" = subjects with an observation from this run whose own
    ``first_seen_at`` is not earlier than the run started — i.e. this run is the reason
    they exist, not just a re-corroboration of something already on the graph. A
    re-observed entity is real evidence too, but it is not a *change*, which is what a
    monitor exists to surface.
    """
    entity_obs = (
        await session.scalars(
            select(Observation.subject_id).where(
                Observation.run_id == run.id, Observation.subject_type == SubjectType.ENTITY
            )
        )
    ).all()
    new_entities = []
    for entity_id in set(entity_obs):
        entity = await session.get(Entity, entity_id)
        is_new = (
            entity is not None
            and run.started_at is not None
            and entity.first_seen_at >= run.started_at
        )
        if is_new:
            new_entities.append({"id": str(entity.id), "type": entity.type, "value": entity.value})

    rel_obs = (
        await session.scalars(
            select(Observation.subject_id).where(
                Observation.run_id == run.id, Observation.subject_type == SubjectType.RELATIONSHIP
            )
        )
    ).all()
    new_relationships = []
    for rel_id in set(rel_obs):
        rel = await session.get(Relationship, rel_id)
        if rel is not None and run.started_at is not None and rel.first_seen_at >= run.started_at:
            new_relationships.append(
                {
                    "id": str(rel.id),
                    "type": rel.type,
                    "source": str(rel.source_entity_id),
                    "target": str(rel.target_entity_id),
                }
            )

    return {"new_entities": new_entities, "new_relationships": new_relationships}


def _utcnow() -> datetime:
    return datetime.now(UTC)
