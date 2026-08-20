"""The auth kill switch (app/services/system_settings.py, deps.get_current_user).

Exercised against the *server* profile specifically, backed by the same throwaway SQLite
database the rest of the suite uses — the point of the flag is bypassing real auth in a
deployment that would otherwise require it, so testing it only under the local profile
(which already has its own, separate implicit-user bypass) would miss the behaviour this
flag actually exists for.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator

import pytest
from httpx import ASGITransport, AsyncClient


@pytest.fixture
async def server_client(tmp_path) -> AsyncIterator[AsyncClient]:
    from app.core.config import get_settings

    data_dir = tmp_path / "server-data"
    env_keys = ("VICTORIA_PROFILE", "VICTORIA_DATABASE_URL", "VICTORIA_DATA_DIR")
    prior = {k: os.environ.get(k) for k in env_keys}
    os.environ["VICTORIA_PROFILE"] = "server"
    os.environ["VICTORIA_DATA_DIR"] = str(data_dir)
    # A real server deployment points at Postgres; SQLite here is only standing in as the
    # storage engine so this test needs no external service — the profile-driven auth
    # behaviour under test is orthogonal to which database backs it.
    os.environ["VICTORIA_DATABASE_URL"] = f"sqlite+aiosqlite:///{data_dir}/victoria.db"
    get_settings.cache_clear()
    try:
        import app.connectors.builtin  # noqa: F401
        import app.models  # noqa: F401
        from app.db.base import Base
        from app.db.session import get_engine
        from app.main import create_app

        fastapi_app = create_app()
        settings = get_settings()
        engine = get_engine(settings)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        from app.db.bootstrap import seed_sources

        await seed_sources()

        transport = ASGITransport(app=fastapi_app)
        async with AsyncClient(transport=transport, base_url="http://test") as ac:
            yield ac

        from app.db.session import dispose_engine

        await dispose_engine()
    finally:
        for k, v in prior.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        get_settings.cache_clear()


async def test_server_profile_requires_token_by_default(server_client: AsyncClient) -> None:
    resp = await server_client.get("/v1/system/auth")
    assert resp.status_code == 401


async def test_server_profile_toggle_requires_admin(server_client: AsyncClient) -> None:
    # A freshly registered, non-superuser user cannot flip the switch...
    email, password = "a@example.com", "correct-horse-battery-staple"
    resp = await server_client.post(
        "/v1/auth/register",
        json={"email": email, "password": password, "display_name": "A"},
    )
    assert resp.status_code == 201, resp.text
    login = await server_client.post("/v1/auth/login", json={"email": email, "password": password})
    token = login.json()["access_token"]
    server_client.headers["Authorization"] = f"Bearer {token}"

    resp = await server_client.get("/v1/system/auth")
    assert resp.status_code == 200
    assert resp.json() == {"auth_enabled": True}

    resp = await server_client.put("/v1/system/auth", json={"enabled": False})
    assert resp.status_code == 403
    del server_client.headers["Authorization"]


async def test_disabling_auth_bypasses_bearer_requirement(server_client: AsyncClient) -> None:
    # Bootstrap: register+login as a superuser via direct DB manipulation is unavailable
    # from the HTTP surface, so flip the switch through the DB layer the way an operator's
    # own tooling would, then confirm the *API* now treats every caller as authenticated.
    from app.core.config import get_settings
    from app.db.session import get_sessionmaker
    from app.services.system_settings import set_auth_enabled

    async with get_sessionmaker()() as session:
        await set_auth_enabled(session, False)

    resp = await server_client.get("/v1/system/auth")
    assert resp.status_code == 200
    assert resp.json() == {"auth_enabled": False}

    # No Authorization header at all, yet the request succeeds and is attributed to the
    # fixed test identity.
    resp = await server_client.get("/v1/cases")
    assert resp.status_code == 200

    get_settings.cache_clear()


async def test_reenabling_auth_restores_enforcement(server_client: AsyncClient) -> None:
    from app.db.session import get_sessionmaker
    from app.services.system_settings import set_auth_enabled

    async with get_sessionmaker()() as session:
        await set_auth_enabled(session, False)
    resp = await server_client.get("/v1/system/auth")
    assert resp.json() == {"auth_enabled": False}

    # Flipping it back on, as the now-superuser test identity created while it was off.
    resp = await server_client.put("/v1/system/auth", json={"enabled": True})
    assert resp.status_code == 200
    assert resp.json() == {"auth_enabled": True}

    # Same client, no bearer token ever set on it — now rejected again.
    assert "Authorization" not in server_client.headers
    resp = await server_client.get("/v1/system/auth")
    assert resp.status_code == 401
