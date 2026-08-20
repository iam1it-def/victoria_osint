"""Live progress socket: ``GET /v1/ws/cases/{case_id}`` streams run/graph events.

A WebSocket route does not get FastAPI's usual ``Depends(HTTPBearer)`` auth for free (there
is no ``Request`` to hang it on), so this resolves the caller by hand: a bearer token as
``?token=`` decoded the same way ``deps.get_current_user`` decodes one, or — in the local
profile only — the implicit local user, matching ``deps.get_current_user``'s own fallback.
This is deliberately no more elaborate than that: the local/offline profile is single-user
software today, and hardening this for real multi-tenant use is a server-profile concern.
"""

from __future__ import annotations

import uuid

import jwt
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import _get_or_create_local_user, get_case_for_user
from app.core.config import Settings, get_settings
from app.core.security import decode_access_token
from app.db.session import get_sessionmaker
from app.models.user import User
from app.services import ws_hub

router = APIRouter(tags=["ws"])


@router.websocket("/ws/cases/{case_id}")
async def case_events(websocket: WebSocket, case_id: uuid.UUID) -> None:
    settings = get_settings()
    sessionmaker = get_sessionmaker(settings)

    async with sessionmaker() as session:
        user = await _resolve_ws_user(websocket, session, settings)
        if user is None:
            await websocket.close(code=4401)
            return
        try:
            await get_case_for_user(session, user, case_id)
        except Exception:  # noqa: BLE001 - any lookup/authorisation failure closes, never 500s
            await websocket.close(code=4404)
            return

    await websocket.accept()
    ws_hub.connect(case_id, websocket)
    try:
        while True:
            # The client sends nothing meaningful; this just blocks until it disconnects.
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        ws_hub.disconnect(case_id, websocket)


async def _resolve_ws_user(
    websocket: WebSocket, session: AsyncSession, settings: Settings
) -> User | None:
    token = websocket.query_params.get("token")
    if token:
        try:
            payload = decode_access_token(token, settings)
            user_id = uuid.UUID(payload["sub"])
        except (jwt.PyJWTError, KeyError, ValueError):
            return None
        user = await session.get(User, user_id)
        if user is None or not user.is_active:
            return None
        return user
    if settings.is_local:
        return await _get_or_create_local_user(session, settings)
    return None
