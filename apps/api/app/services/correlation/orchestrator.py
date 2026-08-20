"""RunOrchestrator (ARCHITECTURE §5): task fan-out, idempotent tasks, crash-resume, cancel.

The run loop is BFS over entities, one depth layer at a time: every task at depth *d* is
attempted before any task at depth *d+1* starts, so a budget that runs out mid-run has
always spent itself on the entities closest to the analyst's seed — the ones most likely to
matter — rather than an arbitrary subset.

Resumability is a property of ``RunTask``'s unique constraint, not of this module: a task is
looked up by ``(run_id, connector_id, entity_id)`` before it is created, so re-entering the
loop for a run that already has completed tasks (after a process crash, or because two
requests raced) is a no-op for that pair rather than a duplicate fetch, and the next BFS
layer is read back from ``Entity.discovered_at_depth`` rather than accumulated in memory, so
a skipped-because-already-succeeded task's prior discoveries are never lost on resume.
``resume_interrupted_runs`` is the other half: called once from the app's startup hook
(``main.py``'s ``lifespan``), it finds every run a prior process left ``RUNNING`` — the only
way a row can be in that state at boot is that whatever process was driving it never got to
mark it finished — and re-enters ``_execute`` for each, which is safe for exactly the reason
above.

Cancellation is cooperative: the loop checks ``run.status`` between tasks, never inside a
connector's own network call, so a task that is mid-flight always finishes its own ingest
transaction before the run stops. A cancelled run's partial graph is real, sourced graph
state — never a rollback.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.base import ConnectorContext, ConnectorError, ConnectorSkipped
from app.core.config import Settings, get_settings
from app.db.base import utcnow
from app.db.session import get_sessionmaker
from app.models.collab import Credential
from app.models.enums import RunStatus, TaskStatus
from app.models.graph import Case, Entity
from app.models.run import InvestigationRun, RunTask
from app.services.blobs import default_blob_store
from app.services.correlation.pivot import PivotPlanner
from app.services.credentials import DecryptionError, decrypt_api_key
from app.services.egress import build_http_client
from app.services.ingest import ingest_connector_result
from app.services.ws_hub import broadcast

logger = logging.getLogger("victoria.correlation")


async def start_run(
    session: AsyncSession,
    *,
    case: Case,
    seed_entity: Entity,
    depth: int,
    started_by_id: uuid.UUID | None,
    enabled_connectors: set[str] | None,
) -> InvestigationRun:
    """Create the run row, commit it, then execute in the background.

    Committing first is what lets a client polling ``GET /runs/{id}`` immediately after
    this call always find the row, even though the work itself happens outside the
    request/response cycle.
    """
    settings = get_settings()
    run = InvestigationRun(
        case_id=case.id,
        seed_entity_id=seed_entity.id,
        started_by_id=started_by_id,
        depth=min(depth, settings.max_run_depth),
        status=RunStatus.QUEUED,
        budget={
            "max_tasks": settings.max_run_tasks,
            "max_requests_per_connector": settings.max_requests_per_connector_per_run,
            "wall_clock_seconds": settings.run_wall_clock_seconds,
            # Not a budget figure, but this is the one JSON column on the run row, and
            # persisting the filter here is what lets ``resume_interrupted_runs`` replay a
            # crashed run with the exact connector set it was started with.
            "enabled_connectors": sorted(enabled_connectors) if enabled_connectors else None,
        },
    )
    session.add(run)
    await session.commit()
    await session.refresh(run)

    asyncio.create_task(_execute(run.id, enabled_connectors=enabled_connectors, settings=settings))
    return run


async def resume_interrupted_runs(settings: Settings) -> int:
    """Re-enter every run a prior process left ``RUNNING`` when this one boots.

    A run only sits in ``RUNNING`` at process start if the process that set it there is
    gone — no other explanation is possible, since ``_execute`` always transitions to a
    terminal status before returning on any path, including its own exception handler.
    Called once from ``main.py``'s lifespan, after the schema is ensured and before the
    app starts serving.
    """
    sessionmaker = get_sessionmaker(settings)
    async with sessionmaker() as session:
        stuck = (
            await session.scalars(
                select(InvestigationRun).where(InvestigationRun.status == RunStatus.RUNNING)
            )
        ).all()
    for run in stuck:
        logger.info("resuming run %s left RUNNING by a prior process", run.id)
        connectors = run.budget.get("enabled_connectors")
        asyncio.create_task(
            _execute(
                run.id,
                enabled_connectors=set(connectors) if connectors else None,
                settings=settings,
            )
        )
    return len(stuck)


async def cancel_run(session: AsyncSession, run: InvestigationRun) -> InvestigationRun:
    """Request cancellation. The loop stops at its next checkpoint, not mid-task."""
    if run.status in (RunStatus.QUEUED, RunStatus.RUNNING):
        run.status = RunStatus.CANCELLED
        await session.commit()
        await session.refresh(run)
    return run


async def _execute(
    run_id: uuid.UUID, *, enabled_connectors: set[str] | None, settings: Settings
) -> None:
    """Owns its own session and its own lifetime — a background task must never reuse the
    session of the HTTP request that spawned it, which is closed long before this runs."""
    sessionmaker = get_sessionmaker(settings)
    deadline = time.monotonic() + settings.run_wall_clock_seconds
    stats = {
        "tasks_succeeded": 0,
        "tasks_failed": 0,
        "tasks_skipped": 0,
        "entities_created": 0,
        "relationships_created": 0,
    }

    async with sessionmaker() as session:
        run = await session.get(InvestigationRun, run_id)
        if run is None:
            return
        case = await session.get(Case, run.case_id)
        assert case is not None
        run.status = RunStatus.RUNNING
        run.started_at = utcnow()
        await session.commit()

        try:
            # ConnectorRegistry.for_entity_type treats `available_keys=None` as "no
            # key-gated connector is available" — without this, every requires_key
            # connector (shodan, virustotal, hunter, hibp) would be silently excluded
            # from planning even with a credential configured, since the exclusion check
            # is `available_keys is None or cid not in available_keys`.
            available_keys = set(
                await session.scalars(
                    select(Credential.source_id).where(Credential.workspace_id == case.workspace_id)
                )
            )
            planner = PivotPlanner(enabled=enabled_connectors, available_keys=available_keys)
            connector_request_counts: dict[str, int] = {}
            max_tasks = run.budget.get("max_tasks", settings.max_run_tasks)
            per_connector_cap = run.budget.get(
                "max_requests_per_connector", settings.max_requests_per_connector_per_run
            )

            frontier = [run.seed_entity_id] if run.seed_entity_id else []
            depth = 0
            tasks_created = 0
            cancelled = False

            while frontier and depth <= run.depth and not cancelled:
                if time.monotonic() > deadline:
                    logger.info("run %s hit its wall-clock budget at depth %d", run_id, depth)
                    break

                for entity_id in frontier:
                    if tasks_created >= max_tasks or cancelled:
                        break
                    entity = await session.get(Entity, entity_id)
                    if entity is None:
                        continue

                    for connector in planner.plan_for(entity.type, depth):
                        if tasks_created >= max_tasks or time.monotonic() > deadline:
                            break
                        await session.refresh(run)
                        if run.status == RunStatus.CANCELLED:
                            cancelled = True
                            break

                        used = connector_request_counts.get(connector.descriptor.id, 0)
                        if used >= per_connector_cap:
                            stats["tasks_skipped"] += 1
                            continue

                        task = await _get_or_create_task(
                            session,
                            run_id=run.id,
                            connector_id=connector.descriptor.id,
                            entity_id=entity.id,
                            depth=depth,
                        )
                        tasks_created += 1
                        if task.status == TaskStatus.SUCCEEDED:
                            continue  # crash-resume: already ingested, never re-fetch

                        connector_request_counts[connector.descriptor.id] = used + 1
                        new_entities, created_rels = await _run_task(
                            session,
                            case=case,
                            run=run,
                            task=task,
                            connector=connector,
                            entity=entity,
                            depth=depth,
                            settings=settings,
                        )
                        if task.status == TaskStatus.SUCCEEDED:
                            stats["tasks_succeeded"] += 1
                        elif task.status == TaskStatus.FAILED:
                            stats["tasks_failed"] += 1
                        elif task.status == TaskStatus.SKIPPED:
                            stats["tasks_skipped"] += 1
                        stats["entities_created"] += len(new_entities)
                        stats["relationships_created"] += created_rels

                # Read the next layer back from the database rather than accumulating only
                # what this pass's tasks returned: a task skipped because it already
                # succeeded (crash-resume) contributes no return value, but the entities it
                # discovered before the crash are already persisted with this depth — a
                # resumed run must still walk out to them, or it silently stops one layer
                # short of where the pre-crash run had already reached.
                frontier = list(
                    (
                        await session.scalars(
                            select(Entity.id).where(
                                Entity.case_id == case.id, Entity.discovered_at_depth == depth + 1
                            )
                        )
                    ).all()
                )
                depth += 1

            await session.refresh(run)
            if run.status != RunStatus.CANCELLED:
                run.status = RunStatus.COMPLETED
            run.finished_at = utcnow()
            run.stats = stats
            await session.commit()
            await broadcast(
                case.id,
                {"type": "run_update", "run_id": str(run.id), "status": run.status, "stats": stats},
            )
        except Exception as exc:  # noqa: BLE001 - a run fails loudly, never crashes the process
            logger.exception("run %s failed", run_id)
            await session.rollback()
            failed_run = await session.get(InvestigationRun, run_id)
            if failed_run is not None:
                failed_run.status = RunStatus.FAILED
                failed_run.finished_at = utcnow()
                failed_run.error = str(exc)[:2000]
                failed_run.stats = stats
                await session.commit()
                await broadcast(
                    case.id,
                    {
                        "type": "run_update",
                        "run_id": str(failed_run.id),
                        "status": failed_run.status,
                        "stats": stats,
                    },
                )


async def _get_or_create_task(
    session: AsyncSession, *, run_id: uuid.UUID, connector_id: str, entity_id: uuid.UUID, depth: int
) -> RunTask:
    existing = await session.scalar(
        select(RunTask).where(
            RunTask.run_id == run_id,
            RunTask.connector_id == connector_id,
            RunTask.entity_id == entity_id,
        )
    )
    if existing is not None:
        return existing
    task = RunTask(
        run_id=run_id,
        connector_id=connector_id,
        entity_id=entity_id,
        depth=depth,
        status=TaskStatus.PENDING,
    )
    session.add(task)
    await session.flush()
    return task


async def _run_task(
    session: AsyncSession,
    *,
    case,
    run,
    task: RunTask,
    connector,
    entity: Entity,
    depth: int,
    settings: Settings,
) -> tuple[list[Entity], int]:
    task.status = TaskStatus.RUNNING
    task.started_at = utcnow()
    task.attempt += 1
    await session.commit()

    http = build_http_client(
        settings,
        source_id=connector.descriptor.id,
        rate_limit_per_second=connector.descriptor.rate_limit_per_second,
    )
    credential = (
        await _get_credential(session, case.workspace_id, connector.descriptor.id)
        if connector.descriptor.requires_key
        else None
    )
    api_key = _decrypt_credential(credential, settings)
    ctx = ConnectorContext(
        http=http,
        api_key=api_key,
        request_budget=settings.max_requests_per_connector_per_run,
        case_id=str(case.id),
        run_id=str(run.id),
        blob_reader=default_blob_store.get,
    )

    try:
        result = await connector.collect(ctx, entity.value)
    except ConnectorSkipped as exc:
        await _record_credential_use(session, credential, "skipped")
        return await _finish_task(session, case.id, task, TaskStatus.SKIPPED, error=str(exc))
    except ConnectorError as exc:
        await _record_credential_use(session, credential, exc.__class__.__name__)
        return await _finish_task(session, case.id, task, TaskStatus.FAILED, error=str(exc))
    except Exception as exc:  # noqa: BLE001 - one dead connector must never abort the run
        await _record_credential_use(session, credential, exc.__class__.__name__)
        return await _finish_task(
            session, case.id, task, TaskStatus.FAILED, error=f"unexpected error: {exc}"
        )
    else:
        await _record_credential_use(session, credential, "ok")

    summary = await ingest_connector_result(
        session,
        case=case,
        run_id=run.id,
        source_id=connector.descriptor.id,
        subject_entity=entity,
        depth=depth,
        result=result,
        blob_store=default_blob_store,
    )
    task.status = TaskStatus.SUCCEEDED
    task.finished_at = utcnow()
    task.result_summary = {
        "entities_created": summary.entities_created,
        "relationships_created": summary.relationships_created,
        "empty_reason": result.empty_reason,
        **result.stats,
    }
    await session.commit()
    await _broadcast_task_update(case.id, task)
    return summary.new_entities, summary.relationships_created


async def _finish_task(
    session: AsyncSession, case_id: uuid.UUID, task: RunTask, status: TaskStatus, *, error: str
) -> tuple[list[Entity], int]:
    task.status = status
    task.error = error[:2000]
    task.finished_at = utcnow()
    await session.commit()
    await _broadcast_task_update(case_id, task)
    return [], 0


async def _get_credential(
    session: AsyncSession, workspace_id: uuid.UUID, source_id: str
) -> Credential | None:
    """The workspace's stored key for this connector, if one has been configured."""
    return await session.scalar(
        select(Credential).where(
            Credential.workspace_id == workspace_id, Credential.source_id == source_id
        )
    )


def _decrypt_credential(credential: Credential | None, settings: Settings) -> str | None:
    """Best-effort decrypt: a credential that fails to decrypt (e.g. the secret key was
    rotated since it was stored) must not crash the run — it behaves as if no key were
    configured, so the connector itself raises ``ConnectorSkipped`` for it."""
    if credential is None:
        return None
    try:
        return decrypt_api_key(credential.ciphertext, credential.nonce, settings)
    except DecryptionError:
        logger.warning(
            "credential for source %s in workspace %s could not be decrypted",
            credential.source_id,
            credential.workspace_id,
        )
        return None


async def _record_credential_use(
    session: AsyncSession, credential: Credential | None, status_label: str
) -> None:
    if credential is None:
        return
    credential.last_used_at = utcnow()
    credential.last_status = status_label[:64]
    await session.commit()


async def _broadcast_task_update(case_id: uuid.UUID, task: RunTask) -> None:
    await broadcast(
        case_id,
        {
            "type": "task_update",
            "run_id": str(task.run_id),
            "task": {
                "connector_id": task.connector_id,
                "entity_id": str(task.entity_id),
                "status": task.status,
            },
        },
    )
