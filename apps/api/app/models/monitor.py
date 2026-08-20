"""Infrastructure change monitoring (ARCHITECTURE Phase 3): scheduled re-scans and diffs.

A ``Monitor`` is a standing instruction to periodically re-run the correlation engine
against one entity already in a case — the same ``RunOrchestrator`` a manual "Investigate"
click uses, just triggered on a timer instead of a click. Nothing here re-implements
fan-out, budgeting or ingest; a monitor's whole job is deciding *when* to call
``services.correlation.orchestrator.start_run`` again and then, once that run finishes,
what changed.

"What changed" is answered from the provenance spine that already exists rather than a new
tracking mechanism: every entity/relationship created by a run carries an ``Observation``
row stamped with that run's id (``services.ingest``), so a diff is just "which subjects
have an observation from this run, and were they new after all". No separate change-log
table is needed.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, ForeignKey, Index, Integer
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import GUID, Base, JSONVariant, TimestampMixin, TZDateTime, UUIDPrimaryKeyMixin


class Monitor(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "monitors"
    __table_args__ = (Index("ix_monitors_due", "enabled", "next_run_at"),)

    case_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("cases.id", ondelete="CASCADE"), index=True
    )
    entity_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("entities.id", ondelete="CASCADE")
    )
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="SET NULL"), default=None
    )
    #: ``None`` means "every enabled connector for the entity's type", same convention as
    #: ``InvestigationRun``'s connector filter.
    connectors: Mapped[list[str] | None] = mapped_column(JSONVariant, default=None)
    depth: Mapped[int] = mapped_column(Integer, default=1)
    interval_seconds: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(TZDateTime, default=None)
    next_run_at: Mapped[datetime] = mapped_column(TZDateTime, index=True)


class MonitorRun(UUIDPrimaryKeyMixin, Base):
    """One scheduled firing of a ``Monitor``, linking it to the run it triggered."""

    __tablename__ = "monitor_runs"
    __table_args__ = (Index("ix_monitor_runs_monitor", "monitor_id", "created_at"),)

    monitor_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("monitors.id", ondelete="CASCADE"), index=True
    )
    run_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("investigation_runs.id", ondelete="CASCADE")
    )
    created_at: Mapped[datetime] = mapped_column(TZDateTime, index=True)
    #: Set once the underlying run reaches a terminal status and the diff is computed —
    #: ``None`` is the scheduler's own signal that this row still needs a pass.
    diff_computed_at: Mapped[datetime | None] = mapped_column(TZDateTime, default=None)
    #: ``{"new_entities": [{id, type, value}, ...], "new_relationships": [{id, type,
    #: source, target}, ...]}`` — entities/relationships genuinely new since the previous
    #: check, not merely re-observed. See module docstring for how "new" is decided.
    diff: Mapped[dict[str, Any]] = mapped_column(JSONVariant, default=dict)
