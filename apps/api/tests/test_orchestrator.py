"""End-to-end correlation engine test: investigate -> orchestrator -> ingest -> graph.

Restricted to ``email_derive`` deliberately — it is the one connector that makes no
network call, so this test exercises the whole run pipeline (task fan-out, ingest
transaction, confidence scoring, graph projection) without depending on network access or
mocking an external API.
"""

from __future__ import annotations

import asyncio
import uuid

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
        assert resp.status_code == 200
        run = resp.json()
        if run["status"] in ("completed", "failed", "cancelled"):
            return run
        await asyncio.sleep(0.05)
    raise AssertionError(f"run {run_id} did not finish within {timeout_s}s")


async def test_investigate_runs_email_derive_and_builds_graph(auth_client: AsyncClient) -> None:
    case_id = await _create_case(auth_client, "Orchestrator smoke test")

    resp = await auth_client.post(
        f"/v1/cases/{case_id}/investigate",
        json={"selector": "alice@example.com", "depth": 1, "connectors": ["email_derive"]},
    )
    assert resp.status_code == 201, resp.text
    run = resp.json()
    assert run["status"] in ("queued", "running")

    run = await _wait_for_run(auth_client, run["id"])
    assert run["status"] == "completed", run
    assert run["stats"]["tasks_succeeded"] >= 1
    assert run["stats"]["entities_created"] >= 1

    tasks = await auth_client.get(f"/v1/runs/{run['id']}/tasks")
    assert tasks.status_code == 200
    task_list = tasks.json()
    assert len(task_list) == 1
    assert task_list[0]["connector_id"] == "email_derive"
    assert task_list[0]["status"] == "succeeded"

    graph = await auth_client.get(f"/v1/cases/{case_id}/graph")
    assert graph.status_code == 200
    view = graph.json()
    types = {node["type"] for node in view["nodes"]}
    assert "email" in types
    assert "domain" in types  # email_derive always yields the mail domain
    assert any(edge["type"] == "derived_from" for edge in view["edges"])

    # The seed's own observation history is empty (it was analyst-asserted), but the
    # derived domain has a real, scored observation trail.
    domain_node = next(n for n in view["nodes"] if n["type"] == "domain")
    detail = await auth_client.get(f"/v1/cases/{case_id}/entities/{domain_node['id']}")
    assert detail.status_code == 200
    body = detail.json()
    assert len(body["observations"]) == 1
    assert body["observations"][0]["source_id"] == "email_derive"
    assert body["rationale"]


async def test_investigate_rejects_bad_selector(auth_client: AsyncClient) -> None:
    case_id = await _create_case(auth_client, "Bad selector")
    resp = await auth_client.post(
        f"/v1/cases/{case_id}/investigate",
        json={"selector": "   ", "depth": 1},
    )
    assert resp.status_code == 422


async def test_resume_interrupted_run_does_not_duplicate_entities(auth_client: AsyncClient) -> None:
    """Simulates MVP acceptance criterion 3: a run left ``RUNNING`` by a dead process is
    picked back up by ``resume_interrupted_runs`` (the same hook ``main.py`` calls at boot)
    and finishes without creating duplicate entities or relationships."""
    from app.core.config import get_settings
    from app.db.session import get_sessionmaker
    from app.models.enums import RunStatus
    from app.models.run import InvestigationRun
    from app.services.correlation.orchestrator import resume_interrupted_runs

    case_id = await _create_case(auth_client, "Crash-resume test")
    resp = await auth_client.post(
        f"/v1/cases/{case_id}/investigate",
        json={"selector": "carol@example.com", "depth": 1, "connectors": ["email_derive"]},
    )
    run_id = resp.json()["id"]
    completed = await _wait_for_run(auth_client, run_id)
    assert completed["status"] == "completed"

    graph_before = (await auth_client.get(f"/v1/cases/{case_id}/graph")).json()
    entities_before = {(n["type"], n["value"]) for n in graph_before["nodes"]}
    edges_before = len(graph_before["edges"])

    # Simulate a crash: the process died after the run's status write but the row itself
    # is exactly what a prior process would have left behind — RUNNING, with its tasks
    # already persisted as SUCCEEDED.
    settings = get_settings()
    async with get_sessionmaker(settings)() as session:
        run = await session.get(InvestigationRun, uuid.UUID(run_id))
        assert run is not None
        run.status = RunStatus.RUNNING
        run.finished_at = None
        await session.commit()

    resumed_count = await resume_interrupted_runs(settings)
    assert resumed_count >= 1

    resumed_run = await _wait_for_run(auth_client, run_id)
    assert resumed_run["status"] == "completed"

    graph_after = (await auth_client.get(f"/v1/cases/{case_id}/graph")).json()
    entities_after = {(n["type"], n["value"]) for n in graph_after["nodes"]}
    assert entities_after == entities_before  # no duplicates, nothing lost
    assert len(graph_after["edges"]) == edges_before

    tasks = (await auth_client.get(f"/v1/runs/{run_id}/tasks")).json()
    assert len(tasks) == 1  # the (email_derive, seed) task was reused, not duplicated
    assert tasks[0]["status"] == "succeeded"


async def test_cancel_run(auth_client: AsyncClient) -> None:
    case_id = await _create_case(auth_client, "Cancel test")
    resp = await auth_client.post(
        f"/v1/cases/{case_id}/investigate",
        json={"selector": "bob@example.com", "depth": 1, "connectors": ["email_derive"]},
    )
    run_id = resp.json()["id"]
    cancel_resp = await auth_client.post(f"/v1/runs/{run_id}/cancel")
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["status"] in ("cancelled", "completed")
