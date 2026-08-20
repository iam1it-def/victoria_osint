"""Paste-dump search via psbdmp.ws — an independent source from HIBP's own paste half.

Same evidentiary shape as ``hibp.py``'s paste lookup: a hit describes the seed email
already on the graph (it was mentioned in some indexed paste), it does not invent a new
entity. Kept as a separate connector rather than folded into ``hibp.py`` because it is an
independently operated index with its own ``upstream_family`` — a hit here corroborates a
HIBP paste hit rather than merely repeating it (ARCHITECTURE §6 on independent sources).

Free, keyless, GET. psbdmp.ws returns HTTP 200 with an ``{"count": 0}``-shaped body for "no
results" (confirmed against its documented response shape) rather than a 404, so — unlike
crt.sh/HIBP/Shodan — there is no special-cased status code here, only a payload check.
"""

from __future__ import annotations

from typing import Any

from app.connectors.base import (
    Connector,
    ConnectorContext,
    ConnectorDescriptor,
    ConnectorError,
    ConnectorResult,
)
from app.models.enums import EntityType, LegalClass, SourceCategory

PSBDMP_URL = "https://psbdmp.ws/api/v3/search/{query}"
#: Cap how many individual dump references we retain per lookup; a popular address can
#: appear in hundreds, and only the count plus a sample matter to an analyst here.
MAX_DUMPS = 50


class PastebinDumpConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="pastebin_dump",
        name="Paste dump search (psbdmp.ws)",
        category=SourceCategory.BREACH,
        upstream_family="psbdmp",
        accepts=frozenset({EntityType.EMAIL}),
        reliability=0.5,
        requires_key=False,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,
        docs_url="https://psbdmp.ws/api",
        description="Independent paste-dump index search for an email address.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        url = PSBDMP_URL.format(query=entity_value)
        try:
            payload, raw = await ctx.http.get_json(url)
        except ConnectorError as exc:
            if "404" in str(exc):
                return ConnectorResult(empty_reason=f"no paste dumps indexed for {entity_value}")
            raise
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"psbdmp.ws lookup for {entity_value} failed: {exc}") from exc

        if not isinstance(payload, dict):
            raise ConnectorError("psbdmp.ws lookup returned an unexpected payload shape")

        result = ConnectorResult(raw=[raw])
        raw_dumps = payload.get("data") or payload.get("dumps") or []
        if not isinstance(raw_dumps, list):
            raw_dumps = []

        dumps: list[dict[str, Any]] = []
        for item in raw_dumps[:MAX_DUMPS]:
            if not isinstance(item, dict):
                continue
            dumps.append(
                {
                    "id": item.get("id"),
                    "date": item.get("time") or item.get("date"),
                }
            )

        result.stats = {"dump_count": len(dumps), "dumps": dumps}
        if not dumps:
            result.empty_reason = f"no paste dumps indexed for {entity_value}"
        return result
