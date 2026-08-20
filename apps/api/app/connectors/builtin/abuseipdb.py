"""IP abuse/reputation reports via AbuseIPDB.

Key-gated (free tier requires a signup key, unlike ip-api.com), following the exact
``ctx.api_key`` + header-auth pattern ``hibp.py`` uses. AbuseIPDB's confidence score is a
community-reported abuse signal, not a registry fact — real and useful triage input, but
opinion aggregated from third-party reports, so reliability sits alongside Shodan's (0.75)
rather than up with RDAP/CT-log-grade sources.

Like ``shodan.py``, an abuse report is corroboration about the IP entity already on the
graph, not a new node — it lands in ``result.stats``.
"""

from __future__ import annotations

from app.connectors.base import (
    Connector,
    ConnectorContext,
    ConnectorDescriptor,
    ConnectorError,
    ConnectorResult,
    ConnectorSkipped,
)
from app.models.enums import EntityType, LegalClass, SourceCategory

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"


class AbuseIpDbConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="abuseipdb",
        name="AbuseIPDB (IP reputation)",
        category=SourceCategory.INFRASTRUCTURE,
        upstream_family="abuseipdb",
        accepts=frozenset({EntityType.IP}),
        reliability=0.75,
        requires_key=True,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,
        docs_url="https://docs.abuseipdb.com/",
        description="Community-reported abuse confidence score and report history for an IP.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        if ctx.api_key is None:
            raise ConnectorSkipped("abuseipdb requires a workspace API key")

        url = ABUSEIPDB_URL.format(ip=entity_value)
        try:
            payload, raw = await ctx.http.get_json(
                url, headers={"Key": ctx.api_key, "Accept": "application/json"}
            )
        except ConnectorError as exc:
            if "404" in str(exc):
                return ConnectorResult(empty_reason=f"AbuseIPDB has no record for {entity_value}")
            raise
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"AbuseIPDB lookup for {entity_value} failed: {exc}") from exc

        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            raise ConnectorError("AbuseIPDB lookup returned an unexpected payload shape")

        data = payload["data"]
        result = ConnectorResult(raw=[raw])
        result.stats = {
            "abuse_confidence_score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "is_whitelisted": data.get("isWhitelisted"),
            "country_code": data.get("countryCode"),
            "usage_type": data.get("usageType"),
            "isp": data.get("isp"),
            "last_reported_at": data.get("lastReportedAt"),
        }

        if not data.get("totalReports"):
            result.empty_reason = f"no abuse reports for {entity_value}"
        return result
