"""IP geolocation and network ownership via ip-api.com's free endpoint.

Free, keyless, GET, no signup — a real and widely used first-pass geolocation source. The
free tier is plain HTTP, not HTTPS (HTTPS is a paid-tier feature on ip-api.com), so the
query itself — the IP being looked up — is visible to anyone on-path; this is a documented
property of the upstream service, not a bug here, and is called out below rather than
silently shipped. It rides through the same SSRF-guarded, rate-limited egress client as
every other connector regardless of scheme.

Geolocation from an IP-to-geo database is approximate by construction (ISP allocation
blocks, not GPS truth), hence the modest 0.6 reliability — well below RDAP's registry-of-
record data and far below anything cryptographically verifiable like a CT log entry.
"""

from __future__ import annotations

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

#: NOTE: plain HTTP — see module docstring. `fields=` trims the response to what we use.
IP_API_URL = (
    "http://ip-api.com/json/{ip}"
    "?fields=status,message,country,regionName,city,lat,lon,isp,org,as,query"
)


class IpGeolocationConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="ip_geolocation",
        name="IP geolocation (ip-api.com)",
        category=SourceCategory.INFRASTRUCTURE,
        upstream_family="ip_geolocation",
        accepts=frozenset({EntityType.IP}),
        reliability=0.6,
        requires_key=False,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,
        docs_url="https://ip-api.com/docs",
        description="Approximate geographic location, ISP and org for an IP address.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        url = IP_API_URL.format(ip=entity_value)
        try:
            payload, raw = await ctx.http.get_json(url)
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"ip-api.com lookup for {entity_value} failed: {exc}") from exc

        if not isinstance(payload, dict):
            raise ConnectorError("ip-api.com lookup returned an unexpected payload shape")

        result = ConnectorResult(raw=[raw])
        if payload.get("status") != "success":
            result.empty_reason = (
                f"ip-api.com had no geolocation for {entity_value}: "
                f"{payload.get('message', 'unknown reason')}"
            )
            return result

        city = payload.get("city")
        region = payload.get("regionName")
        country = payload.get("country")
        location_parts = [p for p in (city, region, country) if p]
        location_value = ", ".join(location_parts)

        result.stats = {
            "country": country,
            "region": region,
            "city": city,
            "isp": payload.get("isp"),
            "org": payload.get("org"),
            "as": payload.get("as"),
            "lat": payload.get("lat"),
            "lon": payload.get("lon"),
        }

        if location_value:
            result.entities.append(
                EntityFinding(
                    type=EntityType.LOCATION,
                    value=location_value,
                    attributes={
                        "lat": payload.get("lat"),
                        "lon": payload.get("lon"),
                        "country": country,
                        "region": region,
                        "city": city,
                    },
                    method=Method.HEURISTIC,
                    confidence=0.6,
                    rationale=(
                        "Approximate location of the IP-to-geo allocation block "
                        "ip-api.com maps this address to"
                    ),
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.IP, entity_value),
                    target=(EntityType.LOCATION, location_value),
                    type=RelationshipType.RELATED_TO,
                    method=Method.HEURISTIC,
                    confidence=0.6,
                    rationale="Geolocation database association, not a confirmed physical location",
                )
            )

        org_name = payload.get("org") or payload.get("isp")
        if org_name:
            result.entities.append(
                EntityFinding(
                    type=EntityType.ORGANIZATION,
                    value=str(org_name),
                    method=Method.HEURISTIC,
                    confidence=0.6,
                    rationale=f"ISP/organisation ip-api.com associates with {entity_value}",
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.IP, entity_value),
                    target=(EntityType.ORGANIZATION, str(org_name)),
                    type=RelationshipType.RELATED_TO,
                    method=Method.HEURISTIC,
                    confidence=0.6,
                    rationale="ISP/organisation of record in ip-api.com's geo database",
                )
            )

        if not result.entities:
            result.empty_reason = f"ip-api.com had no usable location or org for {entity_value}"
        return result
