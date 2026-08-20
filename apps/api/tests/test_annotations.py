"""Notes, tags, and edge verdicts (Phase 2 annotation slice).

Relationships are seeded via ``email_derive`` investigation — the same no-network path
``test_orchestrator.py`` uses — since a real edge with a real observation trail is the
only way to exercise ``rescore_relationship`` honestly.
"""

from __future__ import annotations

import asyncio

import pytest
from httpx import AsyncClient


async def _create_case(client: AsyncClient, title: str) -> str:
    resp = await client.post("/v1/cases", json={"title": title})
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


async def _wait_for_run(client: AsyncClient, run_id: str, *, timeout_s: float = 5.0) -> dict:
    loop = asyncio.get_event_loop()
    deadline = loop.time() + timeout_s
    while loop.time() < deadline:
        resp = await client.get(f"/v1/runs/{run_id}")
        run = resp.json()
        if run["status"] in ("completed", "failed", "cancelled"):
            return run
        await asyncio.sleep(0.05)
    raise AssertionError(f"run {run_id} did not finish within {timeout_s}s")


async def _seed_relationship(client: AsyncClient, case_id: str) -> tuple[str, str, str]:
    """Returns (relationship_id, source_entity_id, target_entity_id)."""
    resp = await client.post(
        f"/v1/cases/{case_id}/investigate",
        json={"selector": "dana@example.com", "depth": 1, "connectors": ["email_derive"]},
    )
    assert resp.status_code == 201, resp.text
    run = await _wait_for_run(client, resp.json()["id"])
    assert run["status"] == "completed", run

    graph = (await client.get(f"/v1/cases/{case_id}/graph")).json()
    assert graph["edges"], graph
    edge = graph["edges"][0]
    return edge["id"], edge["source"], edge["target"]


async def _second_user_token(client: AsyncClient, tag: str) -> str:
    email = f"outsider-{tag}@example.com"
    await client.post(
        "/v1/auth/register",
        json={"email": email, "password": "b" * 16, "display_name": "Outsider"},
    )
    resp = await client.post("/v1/auth/login", json={"email": email, "password": "b" * 16})
    return resp.json()["access_token"]


# ---- Notes ----------------------------------------------------------------------------------


async def test_note_crud(auth_client: AsyncClient) -> None:
    case_id = await _create_case(auth_client, "Notes case")
    entity = await auth_client.post(
        f"/v1/cases/{case_id}/entities", json={"value": "carol@example.com"}
    )
    entity_id = entity.json()["id"]

    case_note = await auth_client.post(
        f"/v1/cases/{case_id}/notes", json={"body": "case-level observation"}
    )
    assert case_note.status_code == 201, case_note.text
    assert case_note.json()["entity_id"] is None

    entity_note = await auth_client.post(
        f"/v1/cases/{case_id}/notes",
        json={"body": "about this entity", "entity_id": entity_id},
    )
    assert entity_note.status_code == 201, entity_note.text
    note_id = entity_note.json()["id"]

    listed = await auth_client.get(f"/v1/cases/{case_id}/notes", params={"entity_id": entity_id})
    assert listed.status_code == 200
    bodies = [n["body"] for n in listed.json()]
    assert bodies == ["about this entity"]

    all_notes = await auth_client.get(f"/v1/cases/{case_id}/notes")
    assert len(all_notes.json()) == 2
    # newest first
    assert all_notes.json()[0]["id"] == note_id

    patched = await auth_client.patch(f"/v1/notes/{note_id}", json={"body": "revised"})
    assert patched.status_code == 200
    assert patched.json()["body"] == "revised"

    deleted = await auth_client.delete(f"/v1/notes/{note_id}")
    assert deleted.status_code == 204

    remaining = await auth_client.get(f"/v1/cases/{case_id}/notes")
    assert len(remaining.json()) == 1


async def test_note_rejects_both_anchors(auth_client: AsyncClient) -> None:
    case_id = await _create_case(auth_client, "Both anchors")
    rel_id, _, _ = await _seed_relationship(auth_client, case_id)
    entity = await auth_client.post(
        f"/v1/cases/{case_id}/entities", json={"value": "erin@example.com"}
    )
    entity_id = entity.json()["id"]

    resp = await auth_client.post(
        f"/v1/cases/{case_id}/notes",
        json={"body": "conflicting anchors", "entity_id": entity_id, "relationship_id": rel_id},
    )
    assert resp.status_code == 422


# ---- Tags -----------------------------------------------------------------------------------


async def test_tag_create_is_idempotent(auth_client: AsyncClient) -> None:
    case_id = await _create_case(auth_client, "Tags case")
    first = await auth_client.post(
        f"/v1/cases/{case_id}/tags", json={"name": "suspicious", "color": "#ff0000"}
    )
    assert first.status_code == 201
    second = await auth_client.post(
        f"/v1/cases/{case_id}/tags", json={"name": "suspicious", "color": "#00ff00"}
    )
    assert second.status_code == 201
    assert second.json()["id"] == first.json()["id"]
    assert second.json()["color"] == "#ff0000"  # original wins, not overwritten

    listed = await auth_client.get(f"/v1/cases/{case_id}/tags")
    assert len(listed.json()) == 1


async def test_tag_attach_detach_idempotent_and_cascade_delete(auth_client: AsyncClient) -> None:
    case_id = await _create_case(auth_client, "Tag attach case")
    entity = await auth_client.post(
        f"/v1/cases/{case_id}/entities", json={"value": "frank@example.com"}
    )
    entity_id = entity.json()["id"]
    tag = await auth_client.post(f"/v1/cases/{case_id}/tags", json={"name": "leads"})
    tag_id = tag.json()["id"]

    attach1 = await auth_client.post(f"/v1/entities/{entity_id}/tags/{tag_id}")
    assert attach1.status_code == 204
    attach2 = await auth_client.post(f"/v1/entities/{entity_id}/tags/{tag_id}")  # idempotent
    assert attach2.status_code == 204

    detach1 = await auth_client.delete(f"/v1/entities/{entity_id}/tags/{tag_id}")
    assert detach1.status_code == 204
    detach2 = await auth_client.delete(f"/v1/entities/{entity_id}/tags/{tag_id}")  # idempotent
    assert detach2.status_code == 204

    # re-attach, then delete the tag outright - cascade should remove the entity_tags row
    await auth_client.post(f"/v1/entities/{entity_id}/tags/{tag_id}")
    deleted = await auth_client.delete(f"/v1/tags/{tag_id}")
    assert deleted.status_code == 204

    from sqlalchemy import select

    from app.core.config import get_settings
    from app.db.session import get_sessionmaker
    from app.models.collab import EntityTag

    settings = get_settings()
    async with get_sessionmaker(settings)() as session:
        rows = (await session.scalars(select(EntityTag))).all()
        assert rows == []


# ---- Verdicts -------------------------------------------------------------------------------


async def test_verdict_confirm_reject_unset(auth_client: AsyncClient) -> None:
    case_id = await _create_case(auth_client, "Verdict case")
    rel_id, _, _ = await _seed_relationship(auth_client, case_id)

    baseline = (await auth_client.get(f"/v1/cases/{case_id}/graph")).json()
    baseline_edge = next(e for e in baseline["edges"] if e["id"] == rel_id)
    baseline_confidence = baseline_edge["confidence"]
    assert 0.0 < baseline_confidence < 1.0

    confirmed = await auth_client.post(
        f"/v1/relationships/{rel_id}/verdict", json={"verdict": "confirmed"}
    )
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json()["confidence"] == 1.0
    assert confirmed.json()["verdict"] == "confirmed"

    rejected = await auth_client.post(
        f"/v1/relationships/{rel_id}/verdict", json={"verdict": "rejected"}
    )
    assert rejected.status_code == 200
    assert rejected.json()["confidence"] == 0.0

    unset = await auth_client.post(f"/v1/relationships/{rel_id}/verdict", json={"verdict": "unset"})
    assert unset.status_code == 200
    assert unset.json()["confidence"] == pytest.approx(baseline_confidence)


# ---- Cross-case isolation ---------------------------------------------------------------------


async def test_non_member_gets_404_on_every_annotation_endpoint(auth_client: AsyncClient) -> None:
    case_id = await _create_case(auth_client, "Isolated case")
    entity = await auth_client.post(
        f"/v1/cases/{case_id}/entities", json={"value": "gina@example.com"}
    )
    entity_id = entity.json()["id"]
    rel_id, _, _ = await _seed_relationship(auth_client, case_id)
    note = await auth_client.post(f"/v1/cases/{case_id}/notes", json={"body": "secret"})
    note_id = note.json()["id"]
    tag = await auth_client.post(f"/v1/cases/{case_id}/tags", json={"name": "classified"})
    tag_id = tag.json()["id"]

    outsider_token = await _second_user_token(auth_client, "annot")
    headers = {"Authorization": f"Bearer {outsider_token}"}

    checks = [
        ("POST", f"/v1/cases/{case_id}/notes", {"json": {"body": "x"}}),
        ("GET", f"/v1/cases/{case_id}/notes", {}),
        ("PATCH", f"/v1/notes/{note_id}", {"json": {"body": "x"}}),
        ("DELETE", f"/v1/notes/{note_id}", {}),
        ("POST", f"/v1/cases/{case_id}/tags", {"json": {"name": "x"}}),
        ("GET", f"/v1/cases/{case_id}/tags", {}),
        ("DELETE", f"/v1/tags/{tag_id}", {}),
        ("POST", f"/v1/entities/{entity_id}/tags/{tag_id}", {}),
        ("DELETE", f"/v1/entities/{entity_id}/tags/{tag_id}", {}),
        ("POST", f"/v1/relationships/{rel_id}/verdict", {"json": {"verdict": "confirmed"}}),
    ]
    for method, path, kwargs in checks:
        resp = await auth_client.request(method, path, headers=headers, **kwargs)
        assert resp.status_code == 404, f"{method} {path} -> {resp.status_code}: {resp.text}"
