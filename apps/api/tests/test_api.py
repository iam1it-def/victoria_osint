"""End-to-end API tests over the local profile."""

from __future__ import annotations

import pytest
from httpx import AsyncClient


async def test_health(client: AsyncClient) -> None:
    resp = await client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


async def test_register_login_and_me(client: AsyncClient) -> None:
    creds = {
        "email": "flow@example.com",
        "password": "correct-horse-battery-staple",
        "display_name": "Flow",
    }
    assert (await client.post("/v1/auth/register", json=creds)).status_code == 201
    # Duplicate registration is a conflict, not a 500.
    assert (await client.post("/v1/auth/register", json=creds)).status_code == 409

    login = await client.post(
        "/v1/auth/login", json={"email": creds["email"], "password": creds["password"]}
    )
    assert login.status_code == 200
    tokens = login.json()

    me = await client.get(
        "/v1/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    )
    assert me.status_code == 200
    assert me.json()["email"] == creds["email"]


async def test_login_failure_is_indistinguishable(client: AsyncClient) -> None:
    """Wrong password and unknown account must return the identical response."""
    await client.post(
        "/v1/auth/register",
        json={"email": "enum@example.com", "password": "a" * 16, "display_name": "E"},
    )
    wrong = await client.post(
        "/v1/auth/login", json={"email": "enum@example.com", "password": "b" * 16}
    )
    missing = await client.post(
        "/v1/auth/login", json={"email": "nobody@example.com", "password": "b" * 16}
    )
    assert wrong.status_code == missing.status_code == 401
    assert wrong.json() == missing.json()


async def test_refresh_rotation_detects_reuse(client: AsyncClient) -> None:
    creds = {"email": "rot@example.com", "password": "a" * 16, "display_name": "R"}
    await client.post("/v1/auth/register", json=creds)
    tokens = (
        await client.post(
            "/v1/auth/login", json={"email": creds["email"], "password": creds["password"]}
        )
    ).json()

    first = await client.post("/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert first.status_code == 200
    assert first.json()["refresh_token"] != tokens["refresh_token"]

    # Replaying the now-rotated token means it leaked: the family must be revoked.
    replay = await client.post("/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert replay.status_code == 401

    successor = await client.post(
        "/v1/auth/refresh", json={"refresh_token": first.json()["refresh_token"]}
    )
    assert successor.status_code == 401, "the whole family must be revoked after reuse"


async def test_case_lifecycle_and_entity_dedup(auth_client: AsyncClient) -> None:
    created = await auth_client.post("/v1/cases", json={"title": "Operation Test"})
    assert created.status_code == 201
    case_id = created.json()["id"]

    listed = await auth_client.get("/v1/cases")
    assert case_id in [c["id"] for c in listed.json()]

    # The same mailbox in three spellings must produce exactly one node.
    ids = set()
    for variant in ["John.Doe@gmail.com", "johndoe+news@gmail.com", "JOHNDOE@googlemail.com"]:
        resp = await auth_client.post(f"/v1/cases/{case_id}/entities", json={"value": variant})
        assert resp.status_code == 201, resp.text
        ids.add(resp.json()["id"])
    assert len(ids) == 1, "normalised variants must deduplicate to one entity"

    await auth_client.post(f"/v1/cases/{case_id}/entities", json={"value": "example.com"})

    stats = (await auth_client.get(f"/v1/cases/{case_id}/stats")).json()
    assert stats["entity_count"] == 2
    assert stats["entities_by_type"] == {"email": 1, "domain": 1}

    graph = (await auth_client.get(f"/v1/cases/{case_id}/graph")).json()
    assert len(graph["nodes"]) == 2
    assert graph["edges"] == []
    assert all(n["is_seed"] for n in graph["nodes"])


async def test_invalid_selector_is_rejected(auth_client: AsyncClient) -> None:
    case_id = (await auth_client.post("/v1/cases", json={"title": "Bad input"})).json()["id"]
    resp = await auth_client.post(f"/v1/cases/{case_id}/entities", json={"value": "!!!"})
    assert resp.status_code == 422


async def test_other_users_case_is_not_found(client: AsyncClient) -> None:
    """Non-members get 404, not 403 — a 403 would confirm the investigation exists."""
    users = []
    for i in (1, 2):
        email = f"iso{i}@example.com"
        await client.post(
            "/v1/auth/register",
            json={"email": email, "password": "a" * 16, "display_name": f"U{i}"},
        )
        token = (
            await client.post("/v1/auth/login", json={"email": email, "password": "a" * 16})
        ).json()["access_token"]
        users.append(token)

    case_id = (
        await client.post(
            "/v1/cases", json={"title": "Private"}, headers={"Authorization": f"Bearer {users[0]}"}
        )
    ).json()["id"]

    resp = await client.get(f"/v1/cases/{case_id}", headers={"Authorization": f"Bearer {users[1]}"})
    assert resp.status_code == 404


@pytest.mark.parametrize("path", ["/v1/cases", "/v1/auth/me"])
async def test_bad_token_is_rejected(client: AsyncClient, path: str) -> None:
    resp = await client.get(path, headers={"Authorization": "Bearer not-a-jwt"})
    assert resp.status_code == 401


async def test_connector_catalogue_never_leaks_keys(auth_client: AsyncClient) -> None:
    resp = await auth_client.get("/v1/connectors")
    assert resp.status_code == 200
    body = resp.json()
    assert {c["id"] for c in body} >= {"crtsh", "email_derive"}
    assert all("key" not in c or c.get("key_configured") in (True, False) for c in body)
    assert all("api_key" not in c for c in body)

    filtered = await auth_client.get("/v1/connectors", params={"accepts": "domain"})
    assert {c["id"] for c in filtered.json()} >= {"crtsh"}
    assert all("domain" in c["accepts"] for c in filtered.json())
