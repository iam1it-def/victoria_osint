"""Case exports: GraphML, JSON, CSV, Maltego CSV, and the sourced PDF/HTML report.

All endpoints are read-only (``CaseReader``) — an investigator sharing a case for review
should be able to export it without edit rights. Every export reuses
``default_graph_store.get_case_graph`` for the graph-shaped formats rather than issuing
new queries, with a limit far above the UI's default page size so an export is never
silently truncated ([D-3], and see ``services/graph.py``).
"""

from __future__ import annotations

import csv
import io
import json
import re
import uuid
import xml.etree.ElementTree as ET
import zipfile

from fastapi import APIRouter, HTTPException, Query, status
from fastapi.responses import Response
from sqlalchemy import select

from app.api.deps import CaseReader, SessionDep
from app.models.enums import SubjectType
from app.models.graph import Observation
from app.services.graph import GraphFilters, GraphView, default_graph_store
from app.services.report import build_report_html

router = APIRouter(tags=["exports"])

#: Well above the UI's default 2000-node page size — an export must be the whole case.
_EXPORT_LIMIT = 50_000

_WEASYPRINT_MISSING_DETAIL = (
    "PDF rendering is unavailable: WeasyPrint's native dependencies (Pango, GObject, "
    "and friends) are not installed on this host. Use ?format=html instead, or install "
    "the native libraries per "
    "https://doc.courtbouillon.org/weasyprint/stable/first_steps.html#installation."
)


def _slug(title: str) -> str:
    """Filesystem-safe filename stem for a case title."""
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return slug or "case"


def _attachment_headers(filename: str) -> dict[str, str]:
    return {"Content-Disposition": f'attachment; filename="{filename}"'}


async def _observations_for(
    session: SessionDep, case_id: uuid.UUID, subject_type: SubjectType, subject_id: uuid.UUID
) -> list[Observation]:
    return list(
        (
            await session.scalars(
                select(Observation)
                .where(
                    Observation.case_id == case_id,
                    Observation.subject_type == subject_type,
                    Observation.subject_id == subject_id,
                )
                .order_by(Observation.fetched_at.asc())
            )
        ).all()
    )


async def _get_case_graph(session: SessionDep, case_id: uuid.UUID) -> GraphView:
    return await default_graph_store.get_case_graph(
        session, case_id, GraphFilters(limit=_EXPORT_LIMIT)
    )


# ---- JSON --------------------------------------------------------------------------------


@router.get("/cases/{case_id}/export/json")
async def export_json(case: CaseReader, session: SessionDep) -> Response:
    """The full graph, self-contained: every entity carries its supporting observations
    so the file is a complete, portable record of the case — not just a bare graph."""
    view = await _get_case_graph(session, case.id)

    entities = []
    for node in view.nodes:
        obs = await _observations_for(session, case.id, SubjectType.ENTITY, node.id)
        entities.append(
            {
                "id": str(node.id),
                "type": node.type,
                "value": node.value,
                "label": node.label,
                "confidence": node.confidence,
                "is_seed": node.is_seed,
                "depth": node.depth,
                "degree": node.degree,
                "attributes": node.attributes,
                "observations": [
                    {
                        "source_id": o.source_id,
                        "method": o.method,
                        "confidence": o.confidence,
                        "excerpt": o.excerpt,
                        "observed_at": o.observed_at.isoformat() if o.observed_at else None,
                    }
                    for o in obs
                ],
            }
        )

    relationships = [
        {
            "id": str(edge.id),
            "source_id": str(edge.source),
            "target_id": str(edge.target),
            "type": edge.type,
            "confidence": edge.confidence,
            "method": edge.method,
            "verdict": edge.verdict,
            "directed": edge.directed,
        }
        for edge in view.edges
    ]

    payload = {
        "case": {
            "id": str(case.id),
            "title": case.title,
            "description": case.description,
            "status": case.status,
            "priority": case.priority,
        },
        "entities": entities,
        "relationships": relationships,
    }

    body = json.dumps(payload, indent=2)
    return Response(
        content=body,
        media_type="application/json",
        headers=_attachment_headers(f"{_slug(case.title)}.json"),
    )


# ---- GraphML -------------------------------------------------------------------------------

#: (key id, attr.name, attr.type) — attr.type is GraphML's own vocabulary: boolean/int/
#: long/float/double/string.
_NODE_KEYS = [
    ("n_type", "type", "string"),
    ("n_value", "value", "string"),
    ("n_label", "label", "string"),
    ("n_confidence", "confidence", "double"),
    ("n_is_seed", "is_seed", "boolean"),
]
_EDGE_KEYS = [
    ("e_type", "type", "string"),
    ("e_confidence", "confidence", "double"),
    ("e_method", "method", "string"),
    ("e_verdict", "verdict", "string"),
]


@router.get("/cases/{case_id}/export/graphml")
async def export_graphml(case: CaseReader, session: SessionDep) -> Response:
    """Valid GraphML (http://graphml.graphdrawing.org/primer/graphml-primer.html), built
    with the stdlib rather than a graph library — this is formatting, not analytics."""
    view = await _get_case_graph(session, case.id)

    graphml = ET.Element(
        "graphml",
        {
            "xmlns": "http://graphml.graphdrawing.org/xmlns",
            "xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
            "xsi:schemaLocation": (
                "http://graphml.graphdrawing.org/xmlns "
                "http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd"
            ),
        },
    )
    for key_id, attr_name, attr_type in _NODE_KEYS:
        ET.SubElement(
            graphml,
            "key",
            {"id": key_id, "for": "node", "attr.name": attr_name, "attr.type": attr_type},
        )
    for key_id, attr_name, attr_type in _EDGE_KEYS:
        ET.SubElement(
            graphml,
            "key",
            {"id": key_id, "for": "edge", "attr.name": attr_name, "attr.type": attr_type},
        )

    graph_el = ET.SubElement(graphml, "graph", {"id": str(case.id), "edgedefault": "directed"})

    for node in view.nodes:
        node_el = ET.SubElement(graph_el, "node", {"id": str(node.id)})
        values = {
            "n_type": node.type,
            "n_value": node.value,
            "n_label": node.label,
            "n_confidence": f"{node.confidence}",
            "n_is_seed": "true" if node.is_seed else "false",
        }
        for key_id, value in values.items():
            data_el = ET.SubElement(node_el, "data", {"key": key_id})
            data_el.text = str(value)

    for edge in view.edges:
        edge_el = ET.SubElement(
            graph_el,
            "edge",
            {
                "id": str(edge.id),
                "source": str(edge.source),
                "target": str(edge.target),
                "directed": "true" if edge.directed else "false",
            },
        )
        values = {
            "e_type": edge.type,
            "e_confidence": f"{edge.confidence}",
            "e_method": edge.method,
            "e_verdict": edge.verdict,
        }
        for key_id, value in values.items():
            data_el = ET.SubElement(edge_el, "data", {"key": key_id})
            data_el.text = str(value)

    body = ET.tostring(graphml, encoding="unicode", xml_declaration=False)
    body = '<?xml version="1.0" encoding="UTF-8"?>\n' + body

    return Response(
        content=body,
        media_type="application/graphml+xml",
        headers=_attachment_headers(f"{_slug(case.title)}.graphml"),
    )


# ---- CSV (zip) -----------------------------------------------------------------------------


@router.get("/cases/{case_id}/export/csv")
async def export_csv(case: CaseReader, session: SessionDep) -> Response:
    """entities.csv + relationships.csv, zipped — legible in a spreadsheet without a join
    (relationships.csv carries human-readable ``*_value`` columns alongside the ids)."""
    view = await _get_case_graph(session, case.id)
    nodes_by_id = {n.id: n for n in view.nodes}

    entities_buf = io.StringIO()
    writer = csv.writer(entities_buf)
    writer.writerow(
        ["id", "type", "value", "label", "confidence", "is_seed", "depth", "attributes"]
    )
    for node in view.nodes:
        writer.writerow(
            [
                str(node.id),
                node.type,
                node.value,
                node.label,
                node.confidence,
                node.is_seed,
                node.depth,
                json.dumps(node.attributes, sort_keys=True),
            ]
        )

    rels_buf = io.StringIO()
    writer = csv.writer(rels_buf)
    writer.writerow(
        [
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
    )
    for edge in view.edges:
        src = nodes_by_id.get(edge.source)
        tgt = nodes_by_id.get(edge.target)
        writer.writerow(
            [
                str(edge.id),
                str(edge.source),
                src.value if src else "",
                str(edge.target),
                tgt.value if tgt else "",
                edge.type,
                edge.confidence,
                edge.method,
                edge.verdict,
            ]
        )

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("entities.csv", entities_buf.getvalue())
        zf.writestr("relationships.csv", rels_buf.getvalue())

    return Response(
        content=zip_buf.getvalue(),
        media_type="application/zip",
        headers=_attachment_headers(f"{_slug(case.title)}.zip"),
    )


# ---- Maltego -------------------------------------------------------------------------------


@router.get("/cases/{case_id}/export/maltego")
async def export_maltego(case: CaseReader, session: SessionDep) -> Response:
    """Best-effort CSV for Maltego's generic "Import Graph (Table)" CSV importer.

    There is no single canonical machine-checkable spec for this — Maltego's table
    importer lets the user remap columns interactively in its wizard, so we optimise for
    a human being able to sanity-check and remap rather than exact-format perfection.
    One row per relationship (an edge list, which is how Maltego's table import
    conventionally expresses links: a Source entity, a Target entity, and link
    properties), plus one row per entity with no relationship at all so isolated nodes
    aren't dropped from the export.
    """
    view = await _get_case_graph(session, case.id)
    nodes_by_id = {n.id: n for n in view.nodes}
    linked_ids: set[uuid.UUID] = set()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Source_Type",
            "Source_Value",
            "Target_Type",
            "Target_Value",
            "Link_Type",
            "Link_Confidence",
            "Link_Method",
            "Link_Verdict",
        ]
    )
    for edge in view.edges:
        src = nodes_by_id.get(edge.source)
        tgt = nodes_by_id.get(edge.target)
        linked_ids.add(edge.source)
        linked_ids.add(edge.target)
        writer.writerow(
            [
                src.type if src else "",
                src.value if src else "",
                tgt.type if tgt else "",
                tgt.value if tgt else "",
                edge.type,
                edge.confidence,
                edge.method,
                edge.verdict,
            ]
        )
    for node in view.nodes:
        if node.id not in linked_ids:
            writer.writerow([node.type, node.value, "", "", "", "", "", ""])

    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers=_attachment_headers(f"{_slug(case.title)}-maltego.csv"),
    )


# ---- Report (HTML / PDF) --------------------------------------------------------------------


@router.get("/cases/{case_id}/export/report")
async def export_report(
    case: CaseReader,
    session: SessionDep,
    format: str = Query("html", pattern="^(html|pdf)$"),
) -> Response:
    """The sourced case report — every entity/relationship's confidence carries an inline
    ``[n]`` citation resolved in a numbered source appendix (MVP acceptance criterion 5)."""
    html_body = await build_report_html(session, case)
    stem = _slug(case.title)

    if format == "html":
        return Response(
            content=html_body,
            media_type="text/html",
            headers=_attachment_headers(f"{stem}.html"),
        )

    # format == "pdf": WeasyPrint needs native Pango/GObject libraries at runtime. On a
    # host missing them, even ``import weasyprint`` raises OSError (via cffi's dlopen) —
    # so the import itself, not just ``write_pdf``, must be guarded.
    try:
        from weasyprint import HTML
    except OSError as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, _WEASYPRINT_MISSING_DETAIL
        ) from exc

    try:
        pdf_bytes = HTML(string=html_body).write_pdf()
    except OSError as exc:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, _WEASYPRINT_MISSING_DETAIL
        ) from exc

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers=_attachment_headers(f"{stem}.pdf"),
    )
