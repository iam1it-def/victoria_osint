"""Credential vault: POST a third-party API key, never GET it back.

Configuring a key is a workspace-administrative action (it grants every case in the
workspace the ability to spend a shared, potentially rate-limited/paid third-party quota),
so writes require ``Role.ADMIN`` or higher; reads only require membership, since a viewer
should be able to see *which* connectors are switched on without being able to change them.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select

from app.api.deps import CurrentUser, SessionDep, SettingsDep, get_membership
from app.connectors.registry import registry
from app.models.collab import Credential
from app.models.enums import Role
from app.models.user import WorkspaceMember
from app.schemas import CredentialCreate, CredentialOut
from app.services.credentials import encrypt_api_key

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["credentials"])


def _require_workspace_role(required: Role):
    """Local dependency factory, mirroring ``deps.require_case_role`` but workspace-scoped.

    Kept in this module rather than in ``deps.py`` — other concurrent work touches that
    file, and this route is the only consumer of a workspace-level (as opposed to
    case-level) role check.
    """

    async def dependency(
        workspace_id: uuid.UUID, session: SessionDep, user: CurrentUser
    ) -> WorkspaceMember:
        membership = await get_membership(session, user, workspace_id)
        if membership is None:
            if user.is_superuser:
                # A superuser with no membership row still gets access; there is no row to
                # return, so synthesise an unpersisted one rather than fabricating a DB write.
                return WorkspaceMember(workspace_id=workspace_id, user_id=user.id, role=Role.OWNER)
            raise HTTPException(status.HTTP_404_NOT_FOUND, "workspace not found")
        if not user.is_superuser and not Role(membership.role).can(required):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                f"requires {required.value} role or higher in this workspace",
            )
        return membership

    return dependency


WorkspaceViewer = Annotated[WorkspaceMember, Depends(_require_workspace_role(Role.VIEWER))]
WorkspaceAdmin = Annotated[WorkspaceMember, Depends(_require_workspace_role(Role.ADMIN))]


@router.post("/credentials", response_model=CredentialOut, status_code=status.HTTP_201_CREATED)
async def create_credential(
    workspace_id: uuid.UUID,
    payload: CredentialCreate,
    session: SessionDep,
    settings: SettingsDep,
    user: CurrentUser,
    _membership: WorkspaceAdmin,
) -> CredentialOut:
    connector = registry.get(payload.source_id)
    if connector is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown connector source_id")
    if not connector.descriptor.requires_key:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"{payload.source_id!r} does not accept an API key",
        )

    ciphertext, nonce = encrypt_api_key(payload.api_key, settings)

    existing = await session.scalar(
        select(Credential).where(
            Credential.workspace_id == workspace_id,
            Credential.source_id == payload.source_id,
        )
    )
    if existing is not None:
        # Re-keying replaces in place rather than erroring — the unique constraint on
        # (workspace_id, source_id) means there can only ever be one row per source anyway.
        existing.ciphertext = ciphertext
        existing.nonce = nonce
        existing.created_by_id = user.id
        existing.last_used_at = None
        existing.last_status = None
        credential = existing
    else:
        credential = Credential(
            workspace_id=workspace_id,
            source_id=payload.source_id,
            ciphertext=ciphertext,
            nonce=nonce,
            created_by_id=user.id,
        )
        session.add(credential)

    await session.commit()
    await session.refresh(credential)
    return _to_out(credential)


@router.get("/credentials", response_model=list[CredentialOut])
async def list_credentials(
    workspace_id: uuid.UUID,
    session: SessionDep,
    _membership: WorkspaceViewer,
) -> list[CredentialOut]:
    rows = (
        await session.scalars(select(Credential).where(Credential.workspace_id == workspace_id))
    ).all()
    return [_to_out(c) for c in rows]


@router.delete("/credentials/{source_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_credential(
    workspace_id: uuid.UUID,
    source_id: str,
    session: SessionDep,
    _membership: WorkspaceAdmin,
) -> None:
    existing = await session.scalar(
        select(Credential).where(
            Credential.workspace_id == workspace_id,
            Credential.source_id == source_id,
        )
    )
    if existing is not None:
        await session.delete(existing)
        await session.commit()
    # Idempotent: deleting an already-absent credential is still success — this is a
    # resource-state operation ("no key configured"), not a lookup that should 404.


def _to_out(credential: Credential) -> CredentialOut:
    return CredentialOut(
        source_id=credential.source_id,
        configured=True,
        created_at=credential.created_at,
        last_used_at=credential.last_used_at,
        last_status=credential.last_status,
    )
