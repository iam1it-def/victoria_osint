"""Test fixtures.

Every test runs against a throwaway SQLite database in a temp directory, exercising the
same code path as the local/offline profile — so the offline mode is continuously tested
rather than being an untested branch.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator

import pytest
from httpx import ASGITransport, AsyncClient


@pytest.fixture(scope="session", autouse=True)
def _configure_env(tmp_path_factory: pytest.TempPathFactory) -> None:
    data_dir = tmp_path_factory.mktemp("victoria-data")
    os.environ["VICTORIA_PROFILE"] = "local"
    os.environ["VICTORIA_DATA_DIR"] = str(data_dir)
    os.environ["VICTORIA_SECRET_KEY"] = "test-secret-key-not-for-production"
    # Argon2 at production cost makes the auth tests take seconds each; correctness of the
    # hashing policy is asserted separately in test_security.py.
    os.environ["VICTORIA_ARGON2_MEMORY_COST_KIB"] = "8192"
    os.environ["VICTORIA_ARGON2_TIME_COST"] = "1"

    from app.core.config import get_settings

    get_settings.cache_clear()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from app.main import create_app

    app = create_app()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        # Trigger lifespan so the schema is created and connectors are seeded.
        async with app.router.lifespan_context(app):
            yield ac


@pytest.fixture
async def auth_client(client: AsyncClient) -> AsyncIterator[AsyncClient]:
    """A client authenticated as a freshly registered user."""
    import uuid

    email = f"analyst-{uuid.uuid4().hex[:8]}@example.com"
    resp = await client.post(
        "/v1/auth/register",
        json={"email": email, "password": "correct-horse-battery-staple", "display_name": "Ana"},
    )
    assert resp.status_code == 201, resp.text
    resp = await client.post(
        "/v1/auth/login",
        json={"email": email, "password": "correct-horse-battery-staple"},
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    client.headers["Authorization"] = f"Bearer {token}"
    yield client
