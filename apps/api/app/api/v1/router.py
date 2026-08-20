"""v1 API router aggregation."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.routes import (
    annotations,
    auth,
    cases,
    connectors,
    credentials,
    exports,
    monitors,
    runs,
    system,
    ws,
)

api_router = APIRouter()
api_router.include_router(auth.router)
api_router.include_router(cases.router)
api_router.include_router(connectors.router)
api_router.include_router(runs.router)
api_router.include_router(annotations.router)
api_router.include_router(exports.router)
api_router.include_router(credentials.router)
api_router.include_router(monitors.router)
api_router.include_router(system.router)
api_router.include_router(ws.router)
