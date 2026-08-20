"""Collaboration, evidence chain-of-custody, credentials and the audit log."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import ForeignKey, Index, LargeBinary, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import GUID, Base, TimestampMixin, TZDateTime, UUIDPrimaryKeyMixin, utcnow


class Note(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "notes"
    __table_args__ = (Index("ix_notes_case", "case_id"),)

    case_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("cases.id", ondelete="CASCADE"), index=True
    )
    author_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="SET NULL"), default=None
    )
    body: Mapped[str] = mapped_column(Text, default="")  # markdown
    #: A note may be anchored to a node, an edge, or the case as a whole.
    entity_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("entities.id", ondelete="CASCADE"), default=None
    )
    relationship_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("relationships.id", ondelete="CASCADE"), default=None
    )


class Tag(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "tags"
    __table_args__ = (UniqueConstraint("case_id", "name", name="uq_tag_name"),)

    case_id: Mapped[uuid.UUID] = mapped_column(GUID, ForeignKey("cases.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(64))
    color: Mapped[str] = mapped_column(String(16), default="#64748b")


class EntityTag(Base):
    __tablename__ = "entity_tags"

    entity_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("entities.id", ondelete="CASCADE"), primary_key=True
    )
    tag_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("tags.id", ondelete="CASCADE"), primary_key=True
    )


class Evidence(UUIDPrimaryKeyMixin, Base):
    """Chain-of-custody record.

    ``prev_hash`` links records into a per-case hash chain, so any retroactive edit or
    deletion of an earlier record breaks verification of every record after it.
    """

    __tablename__ = "evidence"
    __table_args__ = (Index("ix_evidence_case_added", "case_id", "added_at"),)

    case_id: Mapped[uuid.UUID] = mapped_column(GUID, ForeignKey("cases.id", ondelete="CASCADE"))
    title: Mapped[str] = mapped_column(String(200))
    raw_payload_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("raw_payloads.id", ondelete="SET NULL"), default=None
    )
    #: SHA-256 of the evidence content itself.
    sha256: Mapped[str] = mapped_column(String(64))
    #: SHA-256 over (prev_hash || sha256 || added_at || added_by) of the preceding record.
    prev_hash: Mapped[str | None] = mapped_column(String(64), default=None)
    chain_hash: Mapped[str] = mapped_column(String(64), default="")
    added_by_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="SET NULL"), default=None
    )
    added_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow)
    notes: Mapped[str] = mapped_column(Text, default="")


class Credential(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A user-supplied third-party API key, encrypted at rest.

    Plaintext is only ever materialised inside the connector runtime. No API response may
    include the ciphertext or the key — only ``{configured, last_used_at, last_status}``.
    """

    __tablename__ = "credentials"
    __table_args__ = (UniqueConstraint("workspace_id", "source_id", name="uq_credential_source"),)

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    source_id: Mapped[str] = mapped_column(String(64), ForeignKey("sources.id", ondelete="CASCADE"))
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    key_version: Mapped[int] = mapped_column(default=1)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="SET NULL"), default=None
    )
    last_used_at: Mapped[datetime | None] = mapped_column(TZDateTime, default=None)
    last_status: Mapped[str | None] = mapped_column(String(64), default=None)


class AuditLog(UUIDPrimaryKeyMixin, Base):
    """Append-only. In the server profile the app's DB role is granted INSERT/SELECT only."""

    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_ws_created", "workspace_id", "created_at"),)

    workspace_id: Mapped[uuid.UUID | None] = mapped_column(GUID, default=None)
    case_id: Mapped[uuid.UUID | None] = mapped_column(GUID, default=None)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(GUID, default=None)
    action: Mapped[str] = mapped_column(String(80))  # e.g. "case.create", "run.start"
    subject_type: Mapped[str | None] = mapped_column(String(40), default=None)
    subject_id: Mapped[str | None] = mapped_column(String(64), default=None)
    meta: Mapped[dict[str, Any]] = mapped_column(default=dict)
    ip_address: Mapped[str | None] = mapped_column(String(45), default=None)
    user_agent: Mapped[str | None] = mapped_column(String(255), default=None)
    created_at: Mapped[datetime] = mapped_column(TZDateTime, default=utcnow, index=True)
