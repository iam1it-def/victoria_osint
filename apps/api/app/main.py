"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.router import api_router
from app.core.config import Settings, get_settings
from app.db.bootstrap import bootstrap_database

logger = logging.getLogger("victoria")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = get_settings()
    logging.basicConfig(level=logging.DEBUG if settings.debug else logging.INFO)
    logger.info("starting %s in %s profile", settings.app_name, settings.profile)
    # In the local profile this creates the SQLite schema in place; in the server profile
    # it only seeds the connector registry — schema changes go through Alembic there,
    # because create_all cannot express a migration.
    await bootstrap_database(settings)
    from app.services.correlation.orchestrator import resume_interrupted_runs

    resumed = await resume_interrupted_runs(settings)
    if resumed:
        logger.info("resumed %d run(s) left RUNNING by a prior process", resumed)

    from app.services.monitoring import run_scheduler_forever

    scheduler_task = asyncio.create_task(run_scheduler_forever(settings))
    yield
    scheduler_task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await scheduler_task

    from app.db.session import dispose_engine

    await dispose_engine()


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description="Correlation, provenance and case management for OSINT investigations.",
        lifespan=lifespan,
        docs_url="/docs" if settings.debug or settings.is_local else None,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        # The API serves JSON only; these make a stray HTML response non-executable and
        # keep referrers off third-party hosts.
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception) -> JSONResponse:
        # Never leak a stack trace or internal path to the client; the details go to logs.
        logger.exception("unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(status_code=500, content={"detail": "internal server error"})

    @app.get("/health", tags=["meta"])
    async def health() -> dict[str, str]:
        return {"status": "ok", "profile": str(settings.profile)}

    app.include_router(api_router, prefix=settings.api_v1_prefix)
    return app


app = create_app()
