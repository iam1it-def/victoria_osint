"""Monitor scheduling and diffing, driven directly through ``scheduler_tick`` rather than
waiting on the real 30s poll loop — same connector-restricted, network-free pattern
``test_orchestrator.py`` uses (``email_derive`` only) so this stays fast and deterministic.
"""

from __future__ import annotations

import asyncio

from httpx import AsyncClient

from app.core.config import get_settings
from app.services.monitoring import scheduler_tick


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


async def test_monitor_fires_and_computes_a_diff(auth_client: AsyncClient) -> None:
    case_id = await _create_case(auth_client, "Monitor smoke test")
    entity = await auth_client.post(
        f"/v1/cases/{case_id}/entities", json={"value": "monitor-target@example.com"}
    )
    entity_id = entity.json()["id"]

    create = await auth_client.post(
        f"/v1/cases/{case_id}/monitors",
        json={"entity_id": entity_id, "interval_seconds": 300, "connectors": ["email_derive"]},
    )
    assert create.status_code == 201, create.text
    monitor = create.json()
    assert monitor["enabled"] is True

    # The scheduler tick is what a background loop iteration does — call it directly so
    # this test doesn't depend on real wall-clock time passing.
    settings = get_settings()
    await scheduler_tick(settings)

    runs = await auth_client.get(f"/v1/monitors/{monitor['id']}/runs")
    assert runs.status_code == 200
    monitor_runs = runs.json()
    assert len(monitor_runs) == 1
    await _wait_for_run(auth_client, monitor_runs[0]["run_id"])

    # Diffing happens on the *next* tick, once the run it started has reached a terminal
    # status — mirrors the two-pass design (fire due monitors, then diff finished runs).
    await scheduler_tick(settings)

    runs_after = (await auth_client.get(f"/v1/monitors/{monitor['id']}/runs")).json()
    diffed = runs_after[0]
    assert diffed["diff_computed_at"] is not None
    assert diffed["diff"]["new_entities"], diffed["diff"]
    # email_derive always yields the mail domain as a fresh entity on a first check.
    assert any(e["value"] == "example.com" for e in diffed["diff"]["new_entities"])


async def test_monitor_does_not_refire_before_its_interval(auth_client: AsyncClient) -> None:
    case_id = await _create_case(auth_client, "Monitor interval test")
    entity = await auth_client.post(
        f"/v1/cases/{case_id}/entities", json={"value": "steady@example.com"}
    )
    create = await auth_client.post(
        f"/v1/cases/{case_id}/monitors",
        json={
            "entity_id": entity.json()["id"],
            "interval_seconds": 3600,
            "connectors": ["email_derive"],
        },
    )
    monitor_id = create.json()["id"]

    settings = get_settings()
    await scheduler_tick(settings)
    first_runs = (await auth_client.get(f"/v1/monitors/{monitor_id}/runs")).json()
    assert len(first_runs) == 1

    # A second tick immediately after must not fire again — `next_run_at` is an hour out.
    await scheduler_tick(settings)
    second_runs = (await auth_client.get(f"/v1/monitors/{monitor_id}/runs")).json()
    assert len(second_runs) == 1


async def test_disabling_a_monitor_stops_it_firing(auth_client: AsyncClient) -> None:
    case_id = await _create_case(auth_client, "Monitor disable test")
    entity = await auth_client.post(
        f"/v1/cases/{case_id}/entities", json={"value": "pauseme@example.com"}
    )
    create = await auth_client.post(
        f"/v1/cases/{case_id}/monitors",
        json={
            "entity_id": entity.json()["id"],
            "interval_seconds": 300,
            "connectors": ["email_derive"],
        },
    )
    monitor_id = create.json()["id"]

    disable = await auth_client.patch(f"/v1/monitors/{monitor_id}", json={"enabled": False})
    assert disable.status_code == 200
    assert disable.json()["enabled"] is False

    await scheduler_tick(get_settings())
    runs = (await auth_client.get(f"/v1/monitors/{monitor_id}/runs")).json()
    assert runs == []


async def test_delete_monitor_and_non_member_404(
    auth_client: AsyncClient, client: AsyncClient
) -> None:
    case_id = await _create_case(auth_client, "Monitor delete test")
    entity = await auth_client.post(
        f"/v1/cases/{case_id}/entities", json={"value": "gone@example.com"}
    )
    monitor_id = (
        await auth_client.post(
            f"/v1/cases/{case_id}/monitors",
            json={"entity_id": entity.json()["id"], "interval_seconds": 300},
        )
    ).json()["id"]

    assert (await auth_client.delete(f"/v1/monitors/{monitor_id}")).status_code == 204
    assert (await auth_client.get(f"/v1/cases/{case_id}/monitors")).json() == []

    # A different, unauthenticated-then-registered user must not see or touch this case's
    # monitors — same 404-not-403 invariant every other resource in this app enforces.
    other = await client.post(
        "/v1/auth/register",
        json={
            "email": "outsider-monitor@example.com",
            "password": "correct-horse-battery-staple",
            "display_name": "Outsider",
        },
    )
    assert other.status_code == 201
    login = await client.post(
        "/v1/auth/login",
        json={"email": "outsider-monitor@example.com", "password": "correct-horse-battery-staple"},
    )
    client.headers["Authorization"] = f"Bearer {login.json()['access_token']}"
    resp = await client.get(f"/v1/cases/{case_id}/monitors")
    assert resp.status_code == 404
