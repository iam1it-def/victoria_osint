"""Pydantic API contracts.

These are deliberately separate from the ORM models: the wire format is a product decision
with security consequences (a credential must never be serialisable), while the ORM is a
storage concern. They evolve at different rates and are allowed to diverge.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.enums import CaseStatus, EntityType, RelationshipType, Role, Verdict


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---- Auth ------------------------------------------------------------------------------


class RegisterRequest(BaseModel):
    email: EmailStr
    # Length over composition rules: NIST-style guidance, and a passphrase beats "P@ssw0rd".
    password: str = Field(min_length=12, max_length=256)
    display_name: str = Field(min_length=1, max_length=120)

    @field_validator("email")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    #: Required only once MFA is enabled on the account; omitted otherwise.
    mfa_code: str | None = None

    @field_validator("email")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()


class RefreshRequest(BaseModel):
    refresh_token: str


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_at: datetime


class UserOut(ORMModel):
    id: uuid.UUID
    email: str
    display_name: str
    is_active: bool
    mfa_enabled: bool
    created_at: datetime


# ---- MFA ---------------------------------------------------------------------------------


class MfaEnrollOut(BaseModel):
    #: Shown once, for manual entry as a fallback to scanning the QR code built from
    #: `provisioning_uri` — never returned again after enrollment.
    secret: str
    provisioning_uri: str


class MfaCodeRequest(BaseModel):
    code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$")


# ---- Workspaces & cases ----------------------------------------------------------------


class WorkspaceOut(ORMModel):
    id: uuid.UUID
    name: str
    slug: str
    created_at: datetime


class WorkspaceMemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    display_name: str
    role: Role


class CaseCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = ""
    priority: int = Field(default=3, ge=1, le=5)
    workspace_id: uuid.UUID | None = None
    enabled_connectors: list[str] | None = None


class CaseUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = None
    status: CaseStatus | None = None
    priority: int | None = Field(default=None, ge=1, le=5)
    enabled_connectors: list[str] | None = None


class CaseOut(ORMModel):
    id: uuid.UUID
    workspace_id: uuid.UUID
    title: str
    description: str
    status: CaseStatus
    priority: int
    graph_version: int
    created_at: datetime
    updated_at: datetime


class CaseStats(BaseModel):
    entity_count: int
    relationship_count: int
    run_count: int
    entities_by_type: dict[str, int]


# ---- Graph -----------------------------------------------------------------------------


class NodeOut(ORMModel):
    id: uuid.UUID
    type: EntityType
    value: str
    label: str
    confidence: float
    is_seed: bool
    depth: int
    degree: int
    attributes: dict[str, Any] = {}


class EdgeOut(ORMModel):
    id: uuid.UUID
    source: uuid.UUID
    target: uuid.UUID
    type: str
    confidence: float
    method: str
    verdict: str
    directed: bool


class GraphOut(BaseModel):
    nodes: list[NodeOut]
    edges: list[EdgeOut]
    version: int
    #: True when the filter limit clipped the result — the UI must say so rather than
    #: silently showing a partial graph, which would be a false analytical picture.
    truncated: bool = False


class ObservationOut(BaseModel):
    id: uuid.UUID
    source_id: str
    method: str
    confidence: float
    excerpt: str
    observed_at: datetime | None
    fetched_at: datetime
    raw_payload_id: uuid.UUID | None


class EntityDetailOut(BaseModel):
    entity: NodeOut
    observations: list[ObservationOut]
    #: Human-readable scoring breakdown for this node.
    rationale: list[dict[str, Any]] = []


# ---- Entities & runs -------------------------------------------------------------------


class EntityCreate(BaseModel):
    """Manual entity creation, also used to seed an investigation."""

    value: str = Field(min_length=1, max_length=1024)
    #: Omit to let the server infer the type from the value's shape.
    type: EntityType | None = None
    label: str | None = None
    attributes: dict[str, Any] = {}


class RelationshipCreate(BaseModel):
    """Analyst-drawn edge — manual linking between two existing entities on the canvas."""

    source_entity_id: uuid.UUID
    target_entity_id: uuid.UUID
    type: RelationshipType = RelationshipType.RELATED_TO
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    directed: bool = True


class InvestigateRequest(BaseModel):
    selector: str = Field(min_length=1, max_length=1024)
    type: EntityType | None = None
    #: Default is the platform's own ceiling (`Settings.max_run_depth`, currently 3): "dig
    #: what you find, then dig what that finds" is the point of the correlation engine, not
    #: an opt-in — a shallower run is still available by passing a smaller value explicitly.
    depth: int = Field(default=3, ge=1, le=3)
    connectors: list[str] | None = None


class RunOut(ORMModel):
    id: uuid.UUID
    case_id: uuid.UUID
    seed_entity_id: uuid.UUID | None
    status: str
    depth: int
    budget: dict[str, Any]
    stats: dict[str, Any]
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None


class RunTaskOut(ORMModel):
    id: uuid.UUID
    run_id: uuid.UUID
    connector_id: str
    entity_id: uuid.UUID
    depth: int
    status: str
    attempt: int
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    result_summary: dict[str, Any]


# ---- Monitors ----------------------------------------------------------------------------


class MonitorCreate(BaseModel):
    entity_id: uuid.UUID
    #: Floor matches the scheduler's own poll cadence — anything shorter would never
    #: actually fire more often than the loop checks, which would be a misleading promise.
    interval_seconds: int = Field(default=3600, ge=300, le=30 * 24 * 3600)
    depth: int = Field(default=1, ge=1, le=3)
    connectors: list[str] | None = None


class MonitorUpdate(BaseModel):
    enabled: bool | None = None
    interval_seconds: int | None = Field(default=None, ge=300, le=30 * 24 * 3600)


class MonitorOut(ORMModel):
    id: uuid.UUID
    case_id: uuid.UUID
    entity_id: uuid.UUID
    connectors: list[str] | None
    depth: int
    interval_seconds: int
    enabled: bool
    last_run_at: datetime | None
    next_run_at: datetime
    created_at: datetime


class MonitorRunOut(ORMModel):
    id: uuid.UUID
    monitor_id: uuid.UUID
    run_id: uuid.UUID
    created_at: datetime
    diff_computed_at: datetime | None
    diff: dict[str, Any]


# ---- Connectors ------------------------------------------------------------------------


class ConnectorOut(BaseModel):
    id: str
    name: str
    category: str
    accepts: list[EntityType]
    reliability: float
    requires_key: bool
    legal_class: str
    enabled_by_default: bool
    description: str
    docs_url: str | None
    #: Whether this workspace has supplied a key. The key itself is never returned.
    key_configured: bool = False


# ---- Annotations: notes, tags, verdicts -------------------------------------------------


class NoteCreate(BaseModel):
    body: str = Field(min_length=1, max_length=20000)
    entity_id: uuid.UUID | None = None
    relationship_id: uuid.UUID | None = None


class NoteUpdate(BaseModel):
    body: str = Field(min_length=1, max_length=20000)


class NoteOut(ORMModel):
    id: uuid.UUID
    case_id: uuid.UUID
    author_id: uuid.UUID | None
    body: str
    entity_id: uuid.UUID | None
    relationship_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class TagCreate(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    color: str = Field(default="#64748b", pattern=r"^#[0-9a-fA-F]{6}$")


class TagOut(ORMModel):
    id: uuid.UUID
    case_id: uuid.UUID
    name: str
    color: str


class VerdictRequest(BaseModel):
    verdict: Verdict


# ---- Credentials -------------------------------------------------------------------------


class CredentialCreate(BaseModel):
    source_id: str = Field(min_length=1, max_length=64)
    api_key: str = Field(min_length=1, max_length=4096)


class CredentialOut(BaseModel):
    """Never carries the key itself — only whether one is configured and its health."""

    source_id: str
    configured: bool
    created_at: datetime
    last_used_at: datetime | None
    last_status: str | None


# ---- System (auth kill switch) ------------------------------------------------------------


class AuthPolicyOut(BaseModel):
    auth_enabled: bool


class AuthPolicyIn(BaseModel):
    enabled: bool
