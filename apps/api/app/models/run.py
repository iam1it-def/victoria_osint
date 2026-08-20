"""Investigation runs and their individual connector tasks."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import GUID, Base, JSONVariant, TZDateTime, UUIDPrimaryKeyMixin, utcnow
from app.models.enums import RunStatus, TaskStatus


class InvestigationRun(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "investigation_runs"
    __table_args__ = (Index("ix_runs_case_status", "case_id", "status"),)

    case_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("cases.id", ondelete="CASCADE"), index=True
    )
    seed_entity_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("entities.id", ondelete="SET NULL"), default=None
    )
    started_by_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="SET NULL"), default=None
    )
    depth: Mapped[int] = mapped_column(Integer, default=2)
    status: Mapped[RunStatus] = mapped_column(String(16), default=RunStatus.QUEUED)
    #: Hard limits (max_tasks, per-connector request caps, wall clock). Fan-out from a
    #: popular selector is combinatorial — the budget, not the depth alone, keeps it safe.
    budget: Mapped[dict[str, Any]] = mapped_column(default=dict)
    stats: Mapped[dict[str, Any]] = mapped_column(default=dict)
    created_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(TZDateTime, default=None)
    finished_at: Mapped[datetime | None] = mapped_column(TZDateTime, default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)


class RunTask(UUIDPrimaryKeyMixin, Base):
    """One (connector, entity) unit of work.

    The uniqueness constraint is what makes a run resumable: after a crash the orchestrator
    re-plans from scratch and re-inserting an already-completed task is a no-op rather than
    a duplicate fetch.
    """

    __tablename__ = "run_tasks"
    __table_args__ = (
        UniqueConstraint("run_id", "connector_id", "entity_id", name="uq_run_task"),
        Index("ix_run_tasks_status", "run_id", "status"),
    )

    run_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("investigation_runs.id", ondelete="CASCADE"), index=True
    )
    connector_id: Mapped[str] = mapped_column(String(64))
    entity_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("entities.id", ondelete="CASCADE")
    )
    depth: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[TaskStatus] = mapped_column(String(16), default=TaskStatus.PENDING)
    attempt: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime | None] = mapped_column(TZDateTime, default=None)
    finished_at: Mapped[datetime | None] = mapped_column(TZDateTime, default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    result_summary: Mapped[dict[str, Any]] = mapped_column(JSONVariant, default=dict)
