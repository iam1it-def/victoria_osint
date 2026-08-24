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


async def test_case_hard_delete_removes_everything(auth_client: AsyncClient) -> None:
    case_id = (await auth_client.post("/v1/cases", json={"title": "Disposable"})).json()["id"]
    await auth_client.post(f"/v1/cases/{case_id}/entities", json={"value": "throwaway@example.com"})

    # A plain DELETE archives, and the case is still visible in the list.
    archived = await auth_client.delete(f"/v1/cases/{case_id}")
    assert archived.status_code == 204
    assert case_id in [c["id"] for c in (await auth_client.get("/v1/cases")).json()]

    hard = await auth_client.delete(f"/v1/cases/{case_id}", params={"hard": "true"})
    assert hard.status_code == 204
    assert (await auth_client.get(f"/v1/cases/{case_id}")).status_code == 404
    assert case_id not in [c["id"] for c in (await auth_client.get("/v1/cases")).json()]


async def test_manual_relationship_create_and_delete(auth_client: AsyncClient) -> None:
    case_id = (await auth_client.post("/v1/cases", json={"title": "Manual link"})).json()["id"]
    a = (
        await auth_client.post(
            f"/v1/cases/{case_id}/entities", json={"value": "linkme@example.com"}
        )
    ).json()["id"]
    b = (await auth_client.post(f"/v1/cases/{case_id}/entities", json={"value": "9.9.9.9"})).json()[
        "id"
    ]

    created = await auth_client.post(
        f"/v1/cases/{case_id}/relationships",
        json={"source_entity_id": a, "target_entity_id": b, "type": "related_to"},
    )
    assert created.status_code == 201, created.text
    edge = created.json()
    assert edge["method"] == "analyst_assertion"
    assert edge["verdict"] == "confirmed"

    graph = (await auth_client.get(f"/v1/cases/{case_id}/graph")).json()
    assert len(graph["edges"]) == 1

    # Re-creating the identical edge is idempotent, mirroring entity re-add.
    again = await auth_client.post(
        f"/v1/cases/{case_id}/relationships",
        json={"source_entity_id": a, "target_entity_id": b, "type": "related_to"},
    )
    assert again.status_code == 201
    assert again.json()["id"] == edge["id"]

    removed = await auth_client.delete(f"/v1/relationships/{edge['id']}")
    assert removed.status_code == 204
    graph_after = (await auth_client.get(f"/v1/cases/{case_id}/graph")).json()
    assert graph_after["edges"] == []
    assert len(graph_after["nodes"]) == 2, "deleting the edge must not touch either entity"


async def test_delete_entity_node_only_keeps_neighbours(auth_client: AsyncClient) -> None:
    case_id = (await auth_client.post("/v1/cases", json={"title": "Node-only delete"})).json()["id"]
    a = (
        await auth_client.post(
            f"/v1/cases/{case_id}/entities", json={"value": "keepme@example.com"}
        )
    ).json()["id"]
    b = (await auth_client.post(f"/v1/cases/{case_id}/entities", json={"value": "8.8.8.8"})).json()[
        "id"
    ]
    await auth_client.post(
        f"/v1/cases/{case_id}/relationships",
        json={"source_entity_id": a, "target_entity_id": b, "type": "related_to"},
    )

    resp = await auth_client.delete(
        f"/v1/cases/{case_id}/entities/{a}", params={"cascade": "false"}
    )
    assert resp.status_code == 204

    graph = (await auth_client.get(f"/v1/cases/{case_id}/graph")).json()
    assert [n["id"] for n in graph["nodes"]] == [b]
    assert graph["edges"] == []


async def test_delete_entity_cascade_removes_orphaned_branch(auth_client: AsyncClient) -> None:
    case_id = (await auth_client.post("/v1/cases", json={"title": "Cascade delete"})).json()["id"]
    seed = (
        await auth_client.post(f"/v1/cases/{case_id}/entities", json={"value": "root@example.com"})
    ).json()["id"]
    child = (
        await auth_client.post(f"/v1/cases/{case_id}/entities", json={"value": "child.example.com"})
    ).json()["id"]
    shared = (
        await auth_client.post(f"/v1/cases/{case_id}/entities", json={"value": "7.7.7.7"})
    ).json()["id"]
    await auth_client.post(
        f"/v1/cases/{case_id}/relationships",
        json={"source_entity_id": seed, "target_entity_id": child, "type": "derived_from"},
    )
    # `shared` is reachable both from the seed's branch and independently — it must survive.
    await auth_client.post(
        f"/v1/cases/{case_id}/relationships",
        json={"source_entity_id": child, "target_entity_id": shared, "type": "related_to"},
    )
    other_seed = (
        await auth_client.post(f"/v1/cases/{case_id}/entities", json={"value": "9.example.com"})
    ).json()["id"]
    await auth_client.post(
        f"/v1/cases/{case_id}/relationships",
        json={"source_entity_id": other_seed, "target_entity_id": shared, "type": "related_to"},
    )

    resp = await auth_client.delete(
        f"/v1/cases/{case_id}/entities/{seed}", params={"cascade": "true"}
    )
    assert resp.status_code == 204

    remaining = {
        n["id"] for n in (await auth_client.get(f"/v1/cases/{case_id}/graph")).json()["nodes"]
    }
    assert remaining == {shared, other_seed}, "child had no other path in and must go with the seed"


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
