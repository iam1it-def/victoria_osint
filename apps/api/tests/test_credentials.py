"""Credential vault tests: encryption round-trip, CRUD, role gating, catalogue accuracy.

Role-gating tests need a second workspace member with a role below ADMIN; there is no API
for inviting members yet, so those tests reach into the DB directly via the same
session-maker the app itself uses, rather than fabricating an endpoint that doesn't exist.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient

from app.core.config import get_settings
from app.db.session import get_sessionmaker
from app.models.enums import Role
from app.models.user import User, WorkspaceMember
from app.services.credentials import DecryptionError, decrypt_api_key, encrypt_api_key


def test_encrypt_decrypt_round_trip() -> None:
    settings = get_settings()
    ciphertext, nonce = encrypt_api_key("sk-super-secret-value", settings)
    assert nonce == b""
    assert b"sk-super-secret-value" not in ciphertext
    assert decrypt_api_key(ciphertext, nonce, settings) == "sk-super-secret-value"


def test_decrypt_rejects_tampered_ciphertext() -> None:
    settings = get_settings()
    ciphertext, nonce = encrypt_api_key("another-secret", settings)
    tampered = ciphertext[:-1] + bytes([ciphertext[-1] ^ 0x01])
    with pytest.raises(DecryptionError):
        decrypt_api_key(tampered, nonce, settings)


async def _own_workspace_id(client: AsyncClient) -> str:
    resp = await client.get("/v1/connectors")
    assert resp.status_code == 200
    # The registering user is OWNER of exactly one workspace (their own); fetch it via a
    # case create with no explicit workspace_id, which resolves to that same workspace.
    resp = await client.post("/v1/cases", json={"title": "wsid probe"})
    assert resp.status_code == 201, resp.text
    case = resp.json()
    return case["workspace_id"]


async def test_create_list_delete_credential(auth_client: AsyncClient) -> None:
    workspace_id = await _own_workspace_id(auth_client)

    resp = await auth_client.post(
        f"/v1/workspaces/{workspace_id}/credentials",
        json={"source_id": "shodan", "api_key": "test-key-123"},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["source_id"] == "shodan"
    assert body["configured"] is True
    assert "api_key" not in body
    assert "ciphertext" not in body

    resp = await auth_client.get(f"/v1/workspaces/{workspace_id}/credentials")
    assert resp.status_code == 200
    ids = {c["source_id"] for c in resp.json()}
    assert ids == {"shodan"}

    resp = await auth_client.delete(f"/v1/workspaces/{workspace_id}/credentials/shodan")
    assert resp.status_code == 204

    resp = await auth_client.get(f"/v1/workspaces/{workspace_id}/credentials")
    assert resp.json() == []


async def test_delete_nonexistent_credential_is_idempotent(auth_client: AsyncClient) -> None:
    workspace_id = await _own_workspace_id(auth_client)
    resp = await auth_client.delete(f"/v1/workspaces/{workspace_id}/credentials/hibp")
    assert resp.status_code == 204


async def test_create_credential_rejects_unknown_source(auth_client: AsyncClient) -> None:
    workspace_id = await _own_workspace_id(auth_client)
    resp = await auth_client.post(
        f"/v1/workspaces/{workspace_id}/credentials",
        json={"source_id": "not-a-real-connector", "api_key": "x"},
    )
    assert resp.status_code == 404


async def test_create_credential_rejects_keyless_connector(auth_client: AsyncClient) -> None:
    workspace_id = await _own_workspace_id(auth_client)
    resp = await auth_client.post(
        f"/v1/workspaces/{workspace_id}/credentials",
        json={"source_id": "dns", "api_key": "x"},
    )
    assert resp.status_code == 400


async def test_rekeying_replaces_in_place(auth_client: AsyncClient) -> None:
    workspace_id = await _own_workspace_id(auth_client)
    resp1 = await auth_client.post(
        f"/v1/workspaces/{workspace_id}/credentials",
        json={"source_id": "hunter", "api_key": "first-key"},
    )
    assert resp1.status_code == 201
    resp2 = await auth_client.post(
        f"/v1/workspaces/{workspace_id}/credentials",
        json={"source_id": "hunter", "api_key": "second-key"},
    )
    assert resp2.status_code == 201

    resp = await auth_client.get(f"/v1/workspaces/{workspace_id}/credentials")
    rows = [c for c in resp.json() if c["source_id"] == "hunter"]
    assert len(rows) == 1, "re-keying must not create a second row"


async def test_connector_catalogue_reflects_configured_keys(auth_client: AsyncClient) -> None:
    workspace_id = await _own_workspace_id(auth_client)

    resp = await auth_client.get("/v1/connectors")
    by_id = {c["id"]: c for c in resp.json()}
    assert by_id["virustotal"]["key_configured"] is False

    resp = await auth_client.post(
        f"/v1/workspaces/{workspace_id}/credentials",
        json={"source_id": "virustotal", "api_key": "vt-key"},
    )
    assert resp.status_code == 201

    resp = await auth_client.get("/v1/connectors")
    by_id = {c["id"]: c for c in resp.json()}
    assert by_id["virustotal"]["key_configured"] is True
    assert by_id["hibp"]["key_configured"] is False


async def test_viewer_can_read_but_not_write_credentials(auth_client: AsyncClient) -> None:
    """A workspace member with VIEWER role can list credentials but not create/delete them."""
    workspace_id = await _own_workspace_id(auth_client)

    settings = get_settings()
    sessionmaker = get_sessionmaker(settings)
    async with sessionmaker() as session:
        viewer_email = f"viewer-{uuid.uuid4().hex[:8]}@example.com"
        viewer = User(
            email=viewer_email,
            password_hash="unused-in-this-test",
            display_name="Viewer",
        )
        session.add(viewer)
        await session.flush()
        session.add(
            WorkspaceMember(
                workspace_id=uuid.UUID(workspace_id),
                user_id=viewer.id,
                role=Role.VIEWER,
            )
        )
        await session.commit()

    from httpx import ASGITransport

    from app.core.security import create_access_token
    from app.main import create_app

    token, _ = create_access_token(viewer.id, settings)
    app = create_app()
    async with app.router.lifespan_context(app):
        viewer_client = AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
            headers={"Authorization": f"Bearer {token}"},
        )
        async with viewer_client:
            resp = await viewer_client.get(f"/v1/workspaces/{workspace_id}/credentials")
            assert resp.status_code == 200

            resp = await viewer_client.post(
                f"/v1/workspaces/{workspace_id}/credentials",
                json={"source_id": "shodan", "api_key": "nope"},
            )
            assert resp.status_code == 403

            resp = await viewer_client.delete(f"/v1/workspaces/{workspace_id}/credentials/shodan")
            assert resp.status_code == 403


async def test_credential_routes_require_membership(auth_client: AsyncClient) -> None:
    foreign_workspace_id = uuid.uuid4()
    resp = await auth_client.get(f"/v1/workspaces/{foreign_workspace_id}/credentials")
    assert resp.status_code == 404
    resp = await auth_client.post(
        f"/v1/workspaces/{foreign_workspace_id}/credentials",
        json={"source_id": "shodan", "api_key": "x"},
    )
    assert resp.status_code == 404
