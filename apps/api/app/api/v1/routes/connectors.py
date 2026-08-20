"""Connector catalogue.

Read-only. ``key_configured`` is resolved against the caller's default workspace's
credential vault (see ``routes/credentials.py``) — the same "user's first workspace"
lookup ``cases.create_case`` uses when a case is created without an explicit
``workspace_id``, since this endpoint takes no workspace parameter either.
"""

from __future__ import annotations

from fastapi import APIRouter, Query
from sqlalchemy import select

from app.api.deps import CurrentUser, SessionDep
from app.connectors.registry import registry
from app.models.collab import Credential
from app.models.enums import EntityType
from app.models.user import WorkspaceMember
from app.schemas import ConnectorOut

router = APIRouter(prefix="/connectors", tags=["connectors"])


@router.get("", response_model=list[ConnectorOut])
async def list_connectors(
    user: CurrentUser,
    session: SessionDep,
    accepts: EntityType | None = Query(
        default=None, description="Only connectors that can pivot from this entity type"
    ),
) -> list[ConnectorOut]:
    descriptors = [
        c.descriptor for c in registry.all() if accepts is None or accepts in c.descriptor.accepts
    ]

    configured_ids: set[str] = set()
    membership = await session.scalar(
        select(WorkspaceMember).where(WorkspaceMember.user_id == user.id).limit(1)
    )
    if membership is not None:
        configured_ids = set(
            (
                await session.scalars(
                    select(Credential.source_id).where(
                        Credential.workspace_id == membership.workspace_id
                    )
                )
            ).all()
        )

    return [
        ConnectorOut(
            id=d.id,
            name=d.name,
            category=str(d.category),
            accepts=sorted(d.accepts, key=str),
            reliability=d.reliability,
            requires_key=d.requires_key,
            legal_class=str(d.legal_class),
            enabled_by_default=d.enabled_by_default,
            description=d.description,
            docs_url=d.docs_url,
            key_configured=d.id in configured_ids,
        )
        for d in sorted(descriptors, key=lambda d: (-d.reliability, d.id))
    ]
