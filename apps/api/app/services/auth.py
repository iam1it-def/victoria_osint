"""Authentication use-cases: registration, login, refresh rotation, logout."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.security import (
    create_access_token,
    generate_refresh_token,
    hash_password,
    hash_token,
    needs_rehash,
    verify_password,
)
from app.models.enums import Role
from app.models.user import RefreshToken, User, Workspace, WorkspaceMember
from app.schemas import TokenPair
from app.services import mfa as mfa_service


class AuthError(Exception):
    """Authentication failure. Callers map this to 401 with a deliberately vague message."""


class MfaRequiredError(AuthError):
    """Password was correct; a TOTP code is also required (missing or wrong).

    A distinct type from ``AuthError`` deliberately: the password-vs-account-existence
    ambiguity that ``AuthError`` exists to preserve no longer applies once the password
    has already been verified, so this can carry a more specific message without
    reopening the user-enumeration question ``authenticate`` otherwise guards against.
    """


async def register_user(
    session: AsyncSession,
    settings: Settings,
    *,
    email: str,
    password: str,
    display_name: str,
) -> User:
    """Create a user plus their personal workspace.

    Every user gets a workspace on signup: a case must belong to one, and forcing a
    "create workspace" step before the first investigation is friction with no payoff.
    """
    existing = await session.scalar(select(User).where(User.email == email.lower()))
    if existing is not None:
        # Enumeration-resistant at the route layer, where this is reported as a generic
        # 409 with the same latency profile as a successful registration.
        raise AuthError("email already registered")

    user = User(
        email=email.lower(),
        password_hash=hash_password(password, settings),
        display_name=display_name,
    )
    session.add(user)
    await session.flush()

    workspace = Workspace(
        name=f"{display_name}'s workspace",
        slug=f"ws-{user.id.hex[:12]}",
        created_by_id=user.id,
    )
    session.add(workspace)
    await session.flush()
    session.add(WorkspaceMember(workspace_id=workspace.id, user_id=user.id, role=Role.OWNER))
    await session.commit()
    await session.refresh(user)
    return user


async def authenticate(
    session: AsyncSession,
    settings: Settings,
    *,
    email: str,
    password: str,
    mfa_code: str | None = None,
) -> User:
    user = await session.scalar(select(User).where(User.email == email.lower()))
    if user is None:
        # Hash anyway so a missing account and a wrong password take the same time —
        # otherwise response latency is a free user-enumeration oracle.
        hash_password(password, settings)
        raise AuthError("invalid credentials")
    if not verify_password(password, user.password_hash, settings):
        raise AuthError("invalid credentials")
    if not user.is_active:
        raise AuthError("account disabled")

    if user.mfa_enabled:
        if not mfa_code:
            raise MfaRequiredError("MFA code required")
        assert user.mfa_secret is not None  # invariant: mfa_enabled implies a stored secret
        try:
            secret = mfa_service.decrypt_secret(user.mfa_secret, settings)
            step = mfa_service.verify_code(secret, mfa_code, last_used_step=user.mfa_last_used_step)
        except mfa_service.MfaError as exc:
            raise MfaRequiredError("invalid MFA code") from exc
        user.mfa_last_used_step = step

    # Opportunistic upgrade when the Argon2 cost parameters have since been raised.
    if needs_rehash(user.password_hash, settings):
        user.password_hash = hash_password(password, settings)
    user.last_login_at = datetime.now(UTC)
    await session.commit()
    return user


async def enroll_mfa(session: AsyncSession, settings: Settings, user: User) -> tuple[str, str]:
    """Start MFA enrollment: generate a secret, store it encrypted, but leave
    ``mfa_enabled`` false until ``confirm_mfa`` proves the user actually captured it.

    Re-enrolling (calling this again before confirming, or even after MFA is already
    enabled) overwrites the pending secret — the old one stops being valid the moment a
    new QR code is issued, which is the safe default: an abandoned enrollment attempt
    must not leave two live secrets for the same account.
    """
    secret = mfa_service.generate_secret()
    user.mfa_secret = mfa_service.encrypt_secret(secret, settings)
    user.mfa_enabled = False
    user.mfa_last_used_step = None
    await session.commit()
    return secret, mfa_service.provisioning_uri(secret, email=user.email)


async def confirm_mfa(session: AsyncSession, settings: Settings, user: User, code: str) -> None:
    if user.mfa_secret is None:
        raise AuthError("no MFA enrollment in progress")
    secret = mfa_service.decrypt_secret(user.mfa_secret, settings)
    try:
        step = mfa_service.verify_code(secret, code, last_used_step=None)
    except mfa_service.MfaError as exc:
        raise AuthError("invalid MFA code") from exc
    user.mfa_enabled = True
    user.mfa_last_used_step = step
    await session.commit()


async def disable_mfa(session: AsyncSession, settings: Settings, user: User, code: str) -> None:
    """Disabling requires a valid current code — knowing the password alone (e.g. after
    it leaked) must not be enough to strip the second factor off someone else's account."""
    if not user.mfa_enabled or user.mfa_secret is None:
        raise AuthError("MFA is not enabled")
    secret = mfa_service.decrypt_secret(user.mfa_secret, settings)
    try:
        mfa_service.verify_code(secret, code, last_used_step=user.mfa_last_used_step)
    except mfa_service.MfaError as exc:
        raise AuthError("invalid MFA code") from exc
    user.mfa_enabled = False
    user.mfa_secret = None
    user.mfa_last_used_step = None
    await session.commit()


async def issue_token_pair(
    session: AsyncSession,
    settings: Settings,
    user: User,
    *,
    family_id: uuid.UUID | None = None,
    user_agent: str | None = None,
    ip_address: str | None = None,
) -> TokenPair:
    access_token, expires_at = create_access_token(user.id, settings)
    raw_refresh, refresh_hash = generate_refresh_token()
    now = datetime.now(UTC)

    record = RefreshToken(
        user_id=user.id,
        token_hash=refresh_hash,
        family_id=family_id or uuid.uuid4(),
        issued_at=now,
        expires_at=now + timedelta(seconds=settings.refresh_token_ttl_seconds),
        user_agent=(user_agent or "")[:255] or None,
        ip_address=(ip_address or "")[:45] or None,
    )
    session.add(record)
    await session.commit()
    return TokenPair(access_token=access_token, refresh_token=raw_refresh, expires_at=expires_at)


async def rotate_refresh_token(
    session: AsyncSession,
    settings: Settings,
    raw_token: str,
    *,
    user_agent: str | None = None,
    ip_address: str | None = None,
) -> TokenPair:
    """Exchange a refresh token for a new pair, with theft detection.

    Presenting a token that has already been rotated means two parties hold it: the
    legitimate client and an attacker. We cannot tell which is calling, so the entire
    family is revoked and both are forced to re-authenticate.
    """
    token_hash = hash_token(raw_token)
    record = await session.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    if record is None:
        raise AuthError("invalid refresh token")

    if record.replaced_by_id is not None or record.revoked_at is not None:
        await _revoke_family(session, record.family_id, reason="reuse detected")
        raise AuthError("refresh token reuse detected; session revoked")

    if record.expires_at.replace(tzinfo=record.expires_at.tzinfo or UTC) <= datetime.now(UTC):
        raise AuthError("refresh token expired")

    user = await session.get(User, record.user_id)
    if user is None or not user.is_active:
        raise AuthError("account unavailable")

    pair = await issue_token_pair(
        session,
        settings,
        user,
        family_id=record.family_id,
        user_agent=user_agent,
        ip_address=ip_address,
    )
    successor = await session.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(pair.refresh_token))
    )
    record.replaced_by_id = successor.id if successor else None
    await session.commit()
    return pair


async def revoke_refresh_token(session: AsyncSession, raw_token: str) -> None:
    """Logout. Revokes the whole family so every device in that chain is signed out."""
    record = await session.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw_token))
    )
    if record is not None:
        await _revoke_family(session, record.family_id, reason="logout")


async def _revoke_family(session: AsyncSession, family_id: uuid.UUID, *, reason: str) -> None:
    await session.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=func.now())
    )
    await session.commit()
