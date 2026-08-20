"""Exports slice: GraphML, JSON, CSV, Maltego CSV, and the sourced report.

Uses ``email_derive`` only, mirroring ``test_orchestrator.py``, so the graph under export
is real (created via the actual run pipeline) without any network access.
"""

from __future__ import annotations

import csv
import io
import json
import xml.etree.ElementTree as ET
import zipfile

import pytest
from httpx import AsyncClient

from app.api.v1.routes.exports import _WEASYPRINT_MISSING_DETAIL


async def _create_case_with_graph(client: AsyncClient, title: str) -> str:
    case_id = (await client.post("/v1/cases", json={"title": title})).json()["id"]
    resp = await client.post(
        f"/v1/cases/{case_id}/investigate",
        json={"selector": "exports-test@example.com", "depth": 1, "connectors": ["email_derive"]},
    )
    assert resp.status_code == 201, resp.text
    run_id = resp.json()["id"]

    import asyncio

    loop = asyncio.get_event_loop()
    deadline = loop.time() + 5.0
    while loop.time() < deadline:
        run = (await client.get(f"/v1/runs/{run_id}")).json()
        if run["status"] in ("completed", "failed", "cancelled"):
            assert run["status"] == "completed", run
            break
        await asyncio.sleep(0.05)
    else:
        raise AssertionError("run did not finish in time")

    return case_id


@pytest.fixture
async def case_id(auth_client: AsyncClient) -> str:
    return await _create_case_with_graph(auth_client, "Exports test case")


async def test_export_json(auth_client: AsyncClient, case_id: str) -> None:
    resp = await auth_client.get(f"/v1/cases/{case_id}/export/json")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/json")
    assert "attachment" in resp.headers["content-disposition"]

    body = json.loads(resp.content)
    assert body["case"]["id"] == case_id
    assert len(body["entities"]) >= 2
    types = {e["type"] for e in body["entities"]}
    assert "email" in types
    assert "domain" in types
    domain_entity = next(e for e in body["entities"] if e["type"] == "domain")
    assert domain_entity["observations"]
    assert domain_entity["observations"][0]["source_id"] == "email_derive"
    assert len(body["relationships"]) >= 1


async def test_export_graphml(auth_client: AsyncClient, case_id: str) -> None:
    resp = await auth_client.get(f"/v1/cases/{case_id}/export/graphml")
    assert resp.status_code == 200
    assert "xml" in resp.headers["content-type"]
    assert "attachment" in resp.headers["content-disposition"]
    assert len(resp.content) > 100

    ns = {"g": "http://graphml.graphdrawing.org/xmlns"}
    root = ET.fromstring(resp.content)  # noqa: S314 -- our own generated output, not untrusted
    assert root.tag == f"{{{ns['g']}}}graphml"
    nodes = root.findall(".//g:graph/g:node", ns)
    edges = root.findall(".//g:graph/g:edge", ns)
    assert len(nodes) >= 2
    assert len(edges) >= 1
    # Every node has the expected data keys.
    first_node_keys = {d.get("key") for d in nodes[0].findall("g:data", ns)}
    assert {"n_type", "n_value", "n_label", "n_confidence", "n_is_seed"} <= first_node_keys
    first_edge_keys = {d.get("key") for d in edges[0].findall("g:data", ns)}
    assert {"e_type", "e_confidence", "e_method", "e_verdict"} <= first_edge_keys


async def test_export_csv_zip(auth_client: AsyncClient, case_id: str) -> None:
    resp = await auth_client.get(f"/v1/cases/{case_id}/export/csv")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/zip"
    assert "attachment" in resp.headers["content-disposition"]

    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        names = set(zf.namelist())
        assert names == {"entities.csv", "relationships.csv"}

        entities_rows = list(csv.reader(io.StringIO(zf.read("entities.csv").decode())))
        assert entities_rows[0] == [
            "id",
            "type",
            "value",
            "label",
            "confidence",
            "is_seed",
            "depth",
            "attributes",
        ]
        assert len(entities_rows) - 1 >= 2

        rel_rows = list(csv.reader(io.StringIO(zf.read("relationships.csv").decode())))
        assert rel_rows[0] == [
            "id",
            "source_id",
            "source_value",
            "target_id",
            "target_value",
            "type",
            "confidence",
            "method",
            "verdict",
        ]
        assert len(rel_rows) - 1 >= 1
        # source_value/target_value columns are populated, not blank ids-only.
        assert rel_rows[1][2] and rel_rows[1][4]


async def test_export_maltego(auth_client: AsyncClient, case_id: str) -> None:
    resp = await auth_client.get(f"/v1/cases/{case_id}/export/maltego")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in resp.headers["content-disposition"]

    rows = list(csv.reader(io.StringIO(resp.content.decode())))
    assert rows[0] == [
        "Source_Type",
        "Source_Value",
        "Target_Type",
        "Target_Value",
        "Link_Type",
        "Link_Confidence",
        "Link_Method",
        "Link_Verdict",
    ]
    assert len(rows) - 1 >= 1


async def test_export_report_html(auth_client: AsyncClient, case_id: str) -> None:
    resp = await auth_client.get(f"/v1/cases/{case_id}/export/report")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/html")
    assert "attachment" in resp.headers["content-disposition"]

    text = resp.text
    assert "Exports test case" in text
    assert "Source Appendix" in text
    assert "[1]" in text  # at least one inline citation


async def test_export_report_pdf_or_clean_503(auth_client: AsyncClient, case_id: str) -> None:
    resp = await auth_client.get(f"/v1/cases/{case_id}/export/report?format=pdf")
    if resp.status_code == 200:
        assert resp.headers["content-type"] == "application/pdf"
        assert len(resp.content) > 100
        assert resp.content.startswith(b"%PDF")
    else:
        assert resp.status_code == 503
        assert resp.json()["detail"] == _WEASYPRINT_MISSING_DETAIL


async def test_exports_404_for_non_member(client: AsyncClient) -> None:
    """Mirrors ``test_other_users_case_is_not_found``: a non-member gets 404 on every
    export endpoint, never a 403 that would confirm the case exists."""
    users = []
    for i in range(2):
        email = f"exports-user-{i}@example.com"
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
            "/v1/cases",
            json={"title": "Private export case"},
            headers={"Authorization": f"Bearer {users[0]}"},
        )
    ).json()["id"]

    other_headers = {"Authorization": f"Bearer {users[1]}"}
    for path in (
        "export/json",
        "export/graphml",
        "export/csv",
        "export/maltego",
        "export/report",
        "export/report?format=pdf",
    ):
        resp = await client.get(f"/v1/cases/{case_id}/{path}", headers=other_headers)
        assert resp.status_code == 404, path
