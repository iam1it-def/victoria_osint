"""Shared FastAPI dependencies: authentication, authorisation, common services.

Authorisation lives here rather than in handlers so that "who may do this?" has exactly one
implementation. A route that forgets to depend on ``require_case_role`` is a visible
omission in its signature, not an invisible missing check buried in a function body.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.security import decode_access_token
from app.db.session import get_session
from app.models.enums import Role
from app.models.graph import Case
from app.models.user import User, WorkspaceMember
from app.services.graph import GraphStore, default_graph_store

# auto_error=False so the local profile can fall back to its implicit user instead of 401.
_bearer = HTTPBearer(auto_error=False)

SessionDep = Annotated[AsyncSession, Depends(get_session)]
SettingsDep = Annotated[Settings, Depends(get_settings)]


async def get_current_user(
    request: Request,
    session: SessionDep,
    settings: SettingsDep,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)] = None,
) -> User:
    """Resolve the caller.

    In the local profile the API is a loopback sidecar for a single desktop user, so an
    unauthenticated request is attributed to the implicit local account rather than
    rejected. In the server profile a valid bearer token is always required — unless the
    auth kill switch (``services.system_settings``) has been flipped off, in which case
    every caller is attributed to a fixed superuser test account regardless of profile or
    whatever token, if any, was presented. That switch exists purely so the app itself can
    be exercised end-to-end without standing up a login flow first; see
    ``routes.system`` for how it's gated.
    """
    from app.services.system_settings import is_auth_enabled

    if not await is_auth_enabled(session):
        return await _get_or_create_test_user(session, settings)

    if credentials is None or not credentials.credentials:
        if settings.is_local:
            return await _get_or_create_local_user(session, settings)
        raise _unauthorized("missing bearer token")

    try:
        payload = decode_access_token(credentials.credentials, settings)
    except jwt.PyJWTError as exc:
        raise _unauthorized("invalid or expired token") from exc

    try:
        user_id = uuid.UUID(payload["sub"])
    except (KeyError, ValueError) as exc:
        raise _unauthorized("malformed token subject") from exc

    user = await session.get(User, user_id)
    if user is None or not user.is_active:
        raise _unauthorized("account unavailable")
    request.state.user_id = str(user.id)
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


async def get_membership(
    session: AsyncSession, user: User, workspace_id: uuid.UUID
) -> WorkspaceMember | None:
    return await session.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == user.id,
        )
    )


async def get_case_for_user(session: AsyncSession, user: User, case_id: uuid.UUID) -> Case:
    """Load a case the user may see.

    A non-member gets 404, not 403: a 403 would confirm the case exists, which leaks the
    existence of an investigation to someone with no business knowing about it.
    """
    case = await session.get(Case, case_id)
    if case is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "case not found")
    membership = await get_membership(session, user, case.workspace_id)
    if membership is None and not user.is_superuser:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "case not found")
    return case


def require_case_role(required: Role) -> Callable[..., object]:
    """Dependency factory enforcing a minimum role on the case's workspace."""

    async def dependency(case_id: uuid.UUID, session: SessionDep, user: CurrentUser) -> Case:
        case = await get_case_for_user(session, user, case_id)
        if user.is_superuser:
            return case
        membership = await get_membership(session, user, case.workspace_id)
        assert membership is not None  # get_case_for_user already rejected non-members
        if not Role(membership.role).can(required):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                f"requires {required.value} role or higher in this workspace",
            )
        return case

    return dependency


#: Read access to a case.
CaseReader = Annotated[Case, Depends(require_case_role(Role.VIEWER))]
#: Mutating access (add entities, start runs, edit notes).
CaseEditor = Annotated[Case, Depends(require_case_role(Role.ANALYST))]
#: Administrative access (membership, deletion, connector policy).
CaseAdmin = Annotated[Case, Depends(require_case_role(Role.ADMIN))]


async def require_system_admin(user: CurrentUser, settings: SettingsDep) -> User:
    """Gate for flipping the auth kill switch itself.

    The local profile is a single-user desktop install with no concept of "other people's
    security posture" to protect, so its implicit user may always flip it. The server
    profile is multi-tenant, so only an existing superuser may — otherwise the switch
    would let literally anyone turn off auth for the whole deployment by calling one
    endpoint, which defeats the point of it being gated at all.
    """
    if settings.is_local or user.is_superuser:
        return user
    raise HTTPException(status.HTTP_403_FORBIDDEN, "requires superuser")


SystemAdmin = Annotated[User, Depends(require_system_admin)]


def get_graph_store() -> GraphStore:
    return default_graph_store


GraphStoreDep = Annotated[GraphStore, Depends(get_graph_store)]


async def _get_or_create_local_user(session: AsyncSession, settings: Settings) -> User:
    """The implicit single user of the desktop/offline profile."""
    from app.services.auth import register_user

    user = await session.scalar(select(User).where(User.email == settings.local_user_email))
    if user is not None:
        return user
    import secrets

    return await register_user(
        session,
        settings,
        email=settings.local_user_email,
        # Unused: local mode never presents a login form. Random so that flipping an
        # installation to the server profile cannot leave a known-password account behind.
        password=secrets.token_urlsafe(32),
        display_name="Local Analyst",
    )


async def _get_or_create_test_user(session: AsyncSession, settings: Settings) -> User:
    """The fixed identity every request is attributed to while the auth kill switch is off.

    Superuser, deliberately — the point is unblocked testing, and a tester constantly
    tripping over RBAC 404s while auth itself is disabled is not a meaningful security
    boundary, just friction. Distinct email from ``_get_or_create_local_user`` so the two
    bypasses (local-profile convenience vs. the explicit test toggle) never collide or get
    confused for one another in an audit log.
    """
    from app.services.auth import register_user

    email = "test@victoria.invalid"
    user = await session.scalar(select(User).where(User.email == email))
    if user is not None:
        return user
    import secrets

    user = await register_user(
        session,
        settings,
        email=email,
        password=secrets.token_urlsafe(32),
        display_name="Test Analyst",
    )
    user.is_superuser = True
    await session.commit()
    await session.refresh(user)
    return user


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"}
    )
