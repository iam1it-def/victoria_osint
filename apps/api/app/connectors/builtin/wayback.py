"""Historical URL discovery via the Internet Archive's Wayback Machine CDX API.

The CDX API is a keyless, GET-only, well-documented index of every capture archive.org has
ever made for a URL/domain — a real, stable, free public service (no API key, no
undocumented rate-limit header required for the volumes a single-domain lookup produces).
Distinct historical paths under a domain are a legitimate OSINT pivot: a decommissioned
``/admin`` or ``/staging`` endpoint that no longer resolves live can still be discovered
here, and first/last-capture dates bound how long a host has existed on the public web —
useful corroboration `rdap_domain.py`'s registration date does not give directly.

Reliability sits below crt.sh (0.7 vs 0.95): a URL being *archived* is unambiguous evidence
it once existed, but archive.org's crawl coverage is incomplete and capture timing is not
under our control, so absence of a capture proves nothing about a host's real history.
"""

from __future__ import annotations

from datetime import UTC, datetime

from app.connectors.base import (
    Connector,
    ConnectorContext,
    ConnectorDescriptor,
    ConnectorError,
    ConnectorResult,
    EntityFinding,
    RelationshipFinding,
)
from app.models.enums import EntityType, LegalClass, Method, RelationshipType, SourceCategory
from app.services.normalize import NormalizationError, normalize

CDX_URL = (
    "http://web.archive.org/cdx/search/cdx"
    "?url={domain}&matchType=domain&output=json&collapse=urlkey&fl=timestamp,original,statuscode"
    "&limit={limit}"
)
#: One row per distinct URL after collapsing on urlkey; cap so one long-lived domain with
#: thousands of archived paths cannot consume a run's request/ingest budget.
MAX_ROWS = 500


class WaybackConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="wayback",
        name="Wayback Machine (historical captures)",
        category=SourceCategory.RECORDS,
        upstream_family="wayback",
        accepts=frozenset({EntityType.DOMAIN, EntityType.SUBDOMAIN}),
        reliability=0.7,
        requires_key=False,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=0.5,  # community service; be a good citizen, same as crt.sh
        docs_url="https://archive.org/help/wayback_api.php",
        description="Historically archived URLs and capture dates for a domain.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        url = CDX_URL.format(domain=entity_value, limit=MAX_ROWS)
        try:
            payload, raw = await ctx.http.get_json(url)
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"Wayback CDX lookup for {entity_value} failed: {exc}") from exc

        if not isinstance(payload, list):
            raise ConnectorError("Wayback CDX lookup returned an unexpected payload shape")

        result = ConnectorResult(raw=[raw])
        if not payload:
            result.empty_reason = f"no archived captures for {entity_value}"
            return result

        # First row is the CDX field header, not data.
        header = ["timestamp", "original", "statuscode"]
        rows = payload[1:] if payload and payload[0] == header else payload

        seen_urls: set[str] = set()
        timestamps: list[str] = []
        for row in rows:
            if not isinstance(row, list) or len(row) < 2:
                continue
            timestamp, original = row[0], row[1]
            if not isinstance(timestamp, str) or not isinstance(original, str):
                continue
            timestamps.append(timestamp)
            try:
                url_norm = normalize(original, EntityType.URL)
            except NormalizationError:
                continue
            if url_norm in seen_urls:
                continue
            seen_urls.add(url_norm)

        result.entities.extend(
            EntityFinding(
                type=EntityType.URL,
                value=u,
                method=Method.EXACT_MATCH,
                confidence=0.7,
                rationale=f"URL under {entity_value} archived by the Wayback Machine",
            )
            for u in seen_urls
        )
        result.relationships.extend(
            RelationshipFinding(
                source=(EntityType.DOMAIN, entity_value),
                target=(EntityType.URL, u),
                type=RelationshipType.RELATED_TO,
                method=Method.EXACT_MATCH,
                confidence=0.7,
                rationale="Archived capture of a URL under this domain",
            )
            for u in seen_urls
        )

        timestamps.sort()
        result.stats = {
            "capture_count": len(rows),
            "distinct_urls": len(seen_urls),
            "first_seen": _parse_cdx_ts(timestamps[0]) if timestamps else None,
            "last_seen": _parse_cdx_ts(timestamps[-1]) if timestamps else None,
        }
        return result


def _parse_cdx_ts(value: str) -> str | None:
    """CDX timestamps are ``YYYYMMDDhhmmss`` UTC; render as ISO-8601 for the UI."""
    try:
        return datetime.strptime(value, "%Y%m%d%H%M%S").replace(tzinfo=UTC).isoformat()
    except ValueError:
        return None
