"""Authentication endpoints."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, Response, status

from app.api.deps import CurrentUser, SessionDep, SettingsDep
from app.schemas import (
    LoginRequest,
    MfaCodeRequest,
    MfaEnrollOut,
    RefreshRequest,
    RegisterRequest,
    TokenPair,
    UserOut,
)
from app.services import auth as auth_service

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def register(payload: RegisterRequest, session: SessionDep, settings: SettingsDep) -> UserOut:
    try:
        user = await auth_service.register_user(
            session,
            settings,
            email=payload.email,
            password=payload.password,
            display_name=payload.display_name,
        )
    except auth_service.AuthError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    return UserOut.model_validate(user)


@router.post("/login", response_model=TokenPair)
async def login(
    payload: LoginRequest, request: Request, session: SessionDep, settings: SettingsDep
) -> TokenPair:
    try:
        user = await auth_service.authenticate(
            session,
            settings,
            email=payload.email,
            password=payload.password,
            mfa_code=payload.mfa_code,
        )
    except auth_service.MfaRequiredError as exc:
        # The password was already correct at this point, so a specific message here
        # doesn't reopen the account-enumeration question the generic branch guards.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc)) from exc
    except auth_service.AuthError as exc:
        # Always the same message: distinguishing "no such user" from "wrong password"
        # hands an attacker a free account-enumeration oracle.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials") from exc

    return await auth_service.issue_token_pair(
        session,
        settings,
        user,
        user_agent=request.headers.get("user-agent"),
        ip_address=request.client.host if request.client else None,
    )


@router.post("/refresh", response_model=TokenPair)
async def refresh(
    payload: RefreshRequest, request: Request, session: SessionDep, settings: SettingsDep
) -> TokenPair:
    try:
        return await auth_service.rotate_refresh_token(
            session,
            settings,
            payload.refresh_token,
            user_agent=request.headers.get("user-agent"),
            ip_address=request.client.host if request.client else None,
        )
    except auth_service.AuthError as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc)) from exc


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(payload: RefreshRequest, session: SessionDep) -> Response:
    await auth_service.revoke_refresh_token(session, payload.refresh_token)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=UserOut)
async def me(user: CurrentUser) -> UserOut:
    return UserOut.model_validate(user)


@router.post("/mfa/enroll", response_model=MfaEnrollOut)
async def mfa_enroll(user: CurrentUser, session: SessionDep, settings: SettingsDep) -> MfaEnrollOut:
    """Start enrollment. Returns the secret once — the client shows it (as a QR code
    built from ``provisioning_uri`` and/or as text for manual entry) and must call
    ``/mfa/confirm`` with a real code before MFA actually gates login."""
    secret, uri = await auth_service.enroll_mfa(session, settings, user)
    return MfaEnrollOut(secret=secret, provisioning_uri=uri)


@router.post("/mfa/confirm", response_model=UserOut)
async def mfa_confirm(
    payload: MfaCodeRequest, user: CurrentUser, session: SessionDep, settings: SettingsDep
) -> UserOut:
    try:
        await auth_service.confirm_mfa(session, settings, user, payload.code)
    except auth_service.AuthError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    await session.refresh(user)
    return UserOut.model_validate(user)


@router.post("/mfa/disable", response_model=UserOut)
async def mfa_disable(
    payload: MfaCodeRequest, user: CurrentUser, session: SessionDep, settings: SettingsDep
) -> UserOut:
    try:
        await auth_service.disable_mfa(session, settings, user, payload.code)
    except auth_service.AuthError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    await session.refresh(user)
    return UserOut.model_validate(user)
