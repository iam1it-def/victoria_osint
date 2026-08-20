"""The auth kill switch (see ``app.services.system_settings`` and ``deps.get_current_user``
for the mechanics; this module is just the HTTP surface).

Reading the flag needs no special privilege beyond being a resolved caller at all — the
frontend shell needs to render its "AUTH DISABLED" banner for every logged-in user, not
just admins. Flipping it is gated by ``deps.require_system_admin``.
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import CurrentUser, SessionDep, SystemAdmin
from app.schemas import AuthPolicyIn, AuthPolicyOut
from app.services.system_settings import is_auth_enabled, set_auth_enabled

router = APIRouter(prefix="/system", tags=["system"])


@router.get("/auth", response_model=AuthPolicyOut)
async def get_auth_policy(session: SessionDep, _user: CurrentUser) -> AuthPolicyOut:
    return AuthPolicyOut(auth_enabled=await is_auth_enabled(session))


@router.put("/auth", response_model=AuthPolicyOut)
async def set_auth_policy(
    payload: AuthPolicyIn, session: SessionDep, _admin: SystemAdmin
) -> AuthPolicyOut:
    await set_auth_enabled(session, payload.enabled)
    return AuthPolicyOut(auth_enabled=payload.enabled)
