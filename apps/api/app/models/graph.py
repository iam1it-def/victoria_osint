"""Cases and the entity / relationship / observation core.

The invariant that defines this product: **an entity or relationship may only exist if at
least one ``Observation`` explains where it came from.** The graph is a projection of the
observation log, never an independent source of truth (ARCHITECTURE §2).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import (
    GUID,
    Base,
    JSONVariant,
    TimestampMixin,
    TZDateTime,
    UUIDPrimaryKeyMixin,
    utcnow,
)
from app.models.enums import (
    CaseStatus,
    EntityType,
    LegalClass,
    Method,
    RelationshipType,
    SourceCategory,
    SubjectType,
    Verdict,
)


class Case(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "cases"
    __table_args__ = (Index("ix_cases_workspace_status", "workspace_id", "status"),)

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[CaseStatus] = mapped_column(String(16), default=CaseStatus.OPEN)
    priority: Mapped[int] = mapped_column(Integer, default=3)  # 1 highest .. 5 lowest
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="SET NULL"), default=None
    )
    #: ``None`` means "inherit the workspace default set".
    enabled_connectors: Mapped[list[str] | None] = mapped_column(JSONVariant, default=None)
    #: Monotonic counter bumped on every graph mutation so clients can detect staleness
    #: and fetch a delta instead of the whole graph.
    graph_version: Mapped[int] = mapped_column(BigInteger, default=0)


class Source(Base):
    """Registry row for a connector. Seeded from code on startup; editable per install
    (reliability weights are an operator judgement call)."""

    __tablename__ = "sources"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # slug, e.g. "crtsh"
    name: Mapped[str] = mapped_column(String(120))
    category: Mapped[SourceCategory] = mapped_column(String(24))
    #: Sources sharing an upstream family must NOT corroborate one another — two resellers
    #: of the same leak dump are one piece of evidence, not two (ARCHITECTURE §6).
    upstream_family: Mapped[str] = mapped_column(String(64))
    reliability: Mapped[float] = mapped_column(Float, default=0.6)
    requires_key: Mapped[bool] = mapped_column(Boolean, default=False)
    legal_class: Mapped[LegalClass] = mapped_column(String(16), default=LegalClass.PASSIVE)
    enabled_by_default: Mapped[bool] = mapped_column(Boolean, default=True)
    docs_url: Mapped[str | None] = mapped_column(String(500), default=None)


class Entity(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "entities"
    __table_args__ = (
        # Deduplication is a database guarantee, not application logic ([D-4]).
        UniqueConstraint("case_id", "type", "value_normalized", name="uq_entity_identity"),
        Index("ix_entities_case_type", "case_id", "type"),
    )

    case_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("cases.id", ondelete="CASCADE"), index=True
    )
    type: Mapped[EntityType] = mapped_column(String(24))
    #: As first observed, for display.
    value: Mapped[str] = mapped_column(String(1024))
    #: Canonical form used for identity — see ``services.normalize``.
    value_normalized: Mapped[str] = mapped_column(String(1024), index=True)
    label: Mapped[str | None] = mapped_column(String(200), default=None)
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    is_seed: Mapped[bool] = mapped_column(Boolean, default=False)
    #: BFS depth at which the correlation engine first reached this entity.
    discovered_at_depth: Mapped[int] = mapped_column(Integer, default=0)
    first_seen_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow, onupdate=utcnow)


class Relationship(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "relationships"
    __table_args__ = (
        UniqueConstraint(
            "case_id", "source_entity_id", "target_entity_id", "type", name="uq_edge_identity"
        ),
        Index("ix_rel_case_source", "case_id", "source_entity_id"),
        Index("ix_rel_case_target", "case_id", "target_entity_id"),
    )

    case_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("cases.id", ondelete="CASCADE"), index=True
    )
    source_entity_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("entities.id", ondelete="CASCADE")
    )
    target_entity_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("entities.id", ondelete="CASCADE")
    )
    type: Mapped[RelationshipType] = mapped_column(String(32))
    directed: Mapped[bool] = mapped_column(Boolean, default=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    method: Mapped[Method] = mapped_column(String(24), default=Method.HEURISTIC)
    verdict: Mapped[Verdict] = mapped_column(String(16), default=Verdict.UNSET)
    #: ``[{source_id, weight, reason}, ...]`` — powers the "why does this edge exist?" panel.
    rationale: Mapped[list[dict[str, Any]]] = mapped_column(JSONVariant, default=list)
    first_seen_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow, onupdate=utcnow)


class RawPayload(UUIDPrimaryKeyMixin, Base):
    """Hash-addressed copy of exactly what a source returned.

    Keeping the bytes is what makes a finding defensible months later, when the upstream
    page has changed or disappeared.
    """

    __tablename__ = "raw_payloads"
    __table_args__ = (UniqueConstraint("case_id", "sha256", name="uq_payload_hash"),)

    case_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("cases.id", ondelete="CASCADE"), index=True
    )
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    content_type: Mapped[str] = mapped_column(String(120), default="application/json")
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    #: ``file://`` in local mode, ``s3://`` in the server profile.
    storage_uri: Mapped[str] = mapped_column(String(1024))
    #: Request URL/method/egress identity, with secrets stripped before persisting.
    request_meta: Mapped[dict[str, Any]] = mapped_column(default=dict)
    created_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow)


class Observation(UUIDPrimaryKeyMixin, Base):
    """Binds a claim (entity or relationship) to the source and payload that produced it."""

    __tablename__ = "observations"
    __table_args__ = (Index("ix_obs_subject", "subject_type", "subject_id"),)

    case_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("cases.id", ondelete="CASCADE"), index=True
    )
    source_id: Mapped[str] = mapped_column(String(64), ForeignKey("sources.id"), index=True)
    subject_type: Mapped[SubjectType] = mapped_column(String(16))
    subject_id: Mapped[uuid.UUID] = mapped_column(GUID)
    raw_payload_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("raw_payloads.id", ondelete="SET NULL"), default=None
    )
    run_id: Mapped[uuid.UUID | None] = mapped_column(GUID, default=None, index=True)
    method: Mapped[Method] = mapped_column(String(24), default=Method.EXACT_MATCH)
    confidence: Mapped[float] = mapped_column(Float, default=0.6)
    #: Short human-readable quote/summary shown in the inspector without loading the blob.
    excerpt: Mapped[str] = mapped_column(Text, default="")
    #: When the fact was true upstream (e.g. certificate issuance date).
    observed_at: Mapped[datetime | None] = mapped_column(TZDateTime, default=None)
    #: When we retrieved it.
    fetched_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow)

    payload: Mapped[RawPayload | None] = relationship(lazy="selectin")
