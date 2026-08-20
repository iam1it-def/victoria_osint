"""The sourced case report: HTML (and, via WeasyPrint, PDF) with a numbered source appendix.

MVP acceptance criterion 5 requires that "exported PDF cites every claim" — concretely,
every entity and relationship in the body carries an inline ``[n]`` citation next to its
confidence, resolved in a numbered appendix built from the observation log. No templating
engine is added for this: the report is small and structured enough that an f-string
builder is clearer than a Jinja dependency would be.
"""

from __future__ import annotations

import html
import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enums import SubjectType
from app.models.graph import Case, Observation, Source
from app.services.graph import GraphFilters, GraphView, default_graph_store

#: Never truncate a report silently — this mirrors the "never silently clip an export"
#: rule applied to the other export formats in this slice.
_REPORT_GRAPH_LIMIT = 50_000


@dataclass(slots=True, frozen=True)
class _Citation:
    """One distinct piece of supporting evidence, numbered for inline reference."""

    number: int
    source_id: str
    source_name: str
    excerpt: str
    observed_at: str
    fetched_at: str


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


async def _load_observations(
    session: AsyncSession, case_id: uuid.UUID, subject_type: SubjectType, subject_id: uuid.UUID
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


class _CitationRegistry:
    """Assigns a stable, ascending citation number to each distinct evidence tuple.

    Two observations sharing ``(source_id, excerpt, observed_at, fetched_at)`` are the
    same piece of evidence cited from two places in the report — they get one citation
    number, not two duplicate appendix entries.
    """

    def __init__(self, sources: dict[str, Source]) -> None:
        self._sources = sources
        self._index: dict[tuple[str, str, str, str], int] = {}
        self.citations: list[_Citation] = []

    def cite_all(self, observations: list[Observation]) -> list[int]:
        return [self._cite_one(o) for o in observations]

    def _cite_one(self, o: Observation) -> int:
        key = (
            o.source_id,
            o.excerpt,
            o.observed_at.isoformat() if o.observed_at else "",
            o.fetched_at.isoformat(),
        )
        if key in self._index:
            return self._index[key]
        number = len(self.citations) + 1
        source = self._sources.get(o.source_id)
        citation = _Citation(
            number=number,
            source_id=o.source_id,
            source_name=source.name if source else o.source_id,
            excerpt=o.excerpt,
            observed_at=o.observed_at.isoformat() if o.observed_at else "—",
            fetched_at=o.fetched_at.isoformat(),
        )
        self._index[key] = number
        self.citations.append(citation)
        return number


def _cite_markup(numbers: list[int]) -> str:
    if not numbers:
        return '<span class="uncited">[uncited]</span>'
    return "".join(f'<sup><a href="#src-{n}">[{n}]</a></sup>' for n in numbers)


async def build_report_html(session: AsyncSession, case: Case) -> str:
    """Render the case as a self-contained HTML report string.

    Reuses ``default_graph_store`` for the entity/relationship set (same data the graph
    exports use) and walks the observation log per entity/relationship — the same pattern
    ``cases.get_entity_detail`` uses for the node inspector — to build the source appendix.
    """
    view: GraphView = await default_graph_store.get_case_graph(
        session, case.id, GraphFilters(limit=_REPORT_GRAPH_LIMIT)
    )

    source_ids = {o.source_id for o in await _all_observations(session, case.id)}
    sources = {
        s.id: s
        for s in (
            await session.scalars(select(Source).where(Source.id.in_(list(source_ids) or [""])))
        ).all()
    }
    registry = _CitationRegistry(sources)

    nodes_by_id = {n.id: n for n in view.nodes}

    entity_rows: list[str] = []
    for node in sorted(view.nodes, key=lambda n: (str(n.type), n.value)):
        obs = await _load_observations(session, case.id, SubjectType.ENTITY, node.id)
        cite = _cite_markup(registry.cite_all(obs))
        seed = " (seed)" if node.is_seed else ""
        entity_rows.append(
            "<tr>"
            f"<td>{_esc(node.type)}</td>"
            f"<td>{_esc(node.value)}{_esc(seed)}</td>"
            f"<td>{_esc(node.label)}</td>"
            f"<td>{node.confidence:.2f} {cite}</td>"
            "</tr>"
        )

    rel_rows: list[str] = []
    for edge in sorted(view.edges, key=lambda e: str(e.type)):
        obs = await _load_observations(session, case.id, SubjectType.RELATIONSHIP, edge.id)
        cite = _cite_markup(registry.cite_all(obs))
        src = nodes_by_id.get(edge.source)
        tgt = nodes_by_id.get(edge.target)
        rel_rows.append(
            "<tr>"
            f"<td>{_esc(src.value if src else edge.source)}</td>"
            f"<td>{_esc(edge.type)}</td>"
            f"<td>{_esc(tgt.value if tgt else edge.target)}</td>"
            f"<td>{edge.confidence:.2f} {cite}</td>"
            f"<td>{_esc(edge.verdict)}</td>"
            "</tr>"
        )

    appendix_rows = "".join(
        '<tr id="src-{n}">'
        f"<td>[{c.number}]</td>"
        f"<td>{_esc(c.source_name)} ({_esc(c.source_id)})</td>"
        f"<td>{_esc(c.excerpt) or '—'}</td>"
        f"<td>{_esc(c.observed_at)}</td>"
        f"<td>{_esc(c.fetched_at)}</td>"
        "</tr>".format(n=c.number)
        for c in registry.citations
    )

    return f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>{_esc(case.title)} — Case Report</title>
<style>
  body {{ font-family: -apple-system, Helvetica, Arial, sans-serif; margin: 2rem; color: #1a1a1a; }}
  h1 {{ margin-bottom: 0.2rem; }}
  .meta {{ color: #555; margin-bottom: 1.5rem; }}
  table {{ border-collapse: collapse; width: 100%; margin-bottom: 2rem; }}
  th, td {{ border: 1px solid #ccc; padding: 0.35rem 0.6rem; text-align: left; font-size: 0.9rem; }}
  th {{ background: #f2f2f2; }}
  sup a {{ text-decoration: none; }}
  .uncited {{ color: #b00; font-size: 0.8rem; }}
  h2 {{ border-bottom: 2px solid #333; padding-bottom: 0.2rem; }}
</style>
</head>
<body>
<h1>{_esc(case.title)}</h1>
<p class="meta">
  Status: {_esc(case.status)} &middot; Priority: {case.priority} &middot;
  Case ID: {_esc(case.id)}
</p>
<p>{_esc(case.description) or "<em>No description.</em>"}</p>

<h2>Entities ({len(view.nodes)})</h2>
<table>
<thead><tr><th>Type</th><th>Value</th><th>Label</th><th>Confidence</th></tr></thead>
<tbody>{"".join(entity_rows) or '<tr><td colspan="4">None</td></tr>'}</tbody>
</table>

<h2>Relationships ({len(view.edges)})</h2>
<table>
<thead><tr><th>Source</th><th>Type</th><th>Target</th><th>Confidence</th><th>Verdict</th></tr></thead>
<tbody>{"".join(rel_rows) or '<tr><td colspan="5">None</td></tr>'}</tbody>
</table>

<h2>Source Appendix ({len(registry.citations)})</h2>
<table>
<thead><tr><th>#</th><th>Source</th><th>Excerpt</th><th>Observed</th><th>Fetched</th></tr></thead>
<tbody>{appendix_rows or '<tr><td colspan="5">None</td></tr>'}</tbody>
</table>
</body>
</html>
"""


async def _all_observations(session: AsyncSession, case_id: uuid.UUID) -> list[Observation]:
    return list(
        (await session.scalars(select(Observation).where(Observation.case_id == case_id))).all()
    )
