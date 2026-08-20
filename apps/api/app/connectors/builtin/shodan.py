"""Host exposure data via Shodan.

Shodan runs its own continuous internet-wide scan and serves back what it has already
observed for a host — querying it never sends a probe of our own at the target, which is
why this is ``LegalClass.PASSIVE`` even though the underlying data (open ports, banners) is
exactly what an active port scan would also produce. That distinction is Shodan's whole
value proposition for this tool: attribution without touching the target.

An open port is operationally interesting (it is evidence the analyst will want to see) but
it is not itself a graph entity — there is no ``EntityType`` for "a port", and turning each
one into a fabricated node would just be noise on the graph. It goes into ``result.stats``
instead, matching how ``dns.py`` treats TXT records: real data, kept as observability rather
than force-fit into the entity model.
"""

from __future__ import annotations

from typing import Any

from app.connectors.base import (
    Connector,
    ConnectorContext,
    ConnectorDescriptor,
    ConnectorError,
    ConnectorResult,
    ConnectorSkipped,
    EntityFinding,
    RelationshipFinding,
)
from app.models.enums import EntityType, LegalClass, Method, RelationshipType, SourceCategory
from app.services.normalize import NormalizationError, normalize

SHODAN_HOST_URL = "https://api.shodan.io/shodan/host/{ip}?key={api_key}"


class ShodanConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="shodan",
        name="Shodan (host exposure)",
        category=SourceCategory.INFRASTRUCTURE,
        upstream_family="shodan",
        accepts=frozenset({EntityType.IP}),
        reliability=0.8,
        requires_key=True,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,
        docs_url="https://developer.shodan.io/api",
        description="Open ports, banners and org/hostnames Shodan has already observed for an IP.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        if ctx.api_key is None:
            raise ConnectorSkipped("shodan requires a workspace API key")

        url = SHODAN_HOST_URL.format(ip=entity_value, api_key=ctx.api_key)
        try:
            payload, raw = await ctx.http.get_json(url)
        except ConnectorError as exc:
            if "404" in str(exc):
                return ConnectorResult(empty_reason=f"Shodan has no data for {entity_value}")
            raise
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"Shodan host lookup for {entity_value} failed: {exc}") from exc

        if not isinstance(payload, dict):
            raise ConnectorError("Shodan host lookup returned an unexpected payload shape")

        result = ConnectorResult(raw=[raw])

        services: list[dict[str, Any]] = []
        ports: set[int] = set()
        for item in payload.get("data") or []:
            if not isinstance(item, dict):
                continue
            port = item.get("port")
            if isinstance(port, int):
                ports.add(port)
            services.append(
                {
                    "port": port,
                    "product": item.get("product"),
                    "version": item.get("version"),
                    "transport": item.get("transport"),
                }
            )

        org = payload.get("org")
        isp = payload.get("isp")
        org_name = org or isp
        if org_name:
            result.entities.append(
                EntityFinding(
                    type=EntityType.ORGANIZATION,
                    value=str(org_name),
                    method=Method.EXACT_MATCH,
                    confidence=0.8,
                    rationale=f"Organisation/ISP Shodan associates with {entity_value}",
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.IP, entity_value),
                    target=(EntityType.ORGANIZATION, str(org_name)),
                    type=RelationshipType.RELATED_TO,
                    method=Method.EXACT_MATCH,
                    confidence=0.8,
                    rationale="Organisation/ISP of record in Shodan's host data",
                )
            )

        hostnames = payload.get("hostnames") or []
        seen_hosts: set[str] = set()
        for host in hostnames:
            try:
                host_norm = normalize(str(host), EntityType.DOMAIN)
            except NormalizationError:
                continue
            if host_norm in seen_hosts:
                continue
            seen_hosts.add(host_norm)
            result.entities.append(
                EntityFinding(
                    type=EntityType.DOMAIN,
                    value=host_norm,
                    method=Method.EXACT_MATCH,
                    confidence=0.8,
                    rationale=f"Hostname Shodan has observed resolving to {entity_value}",
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.IP, entity_value),
                    target=(EntityType.DOMAIN, host_norm),
                    type=RelationshipType.RELATED_TO,
                    method=Method.EXACT_MATCH,
                    confidence=0.8,
                    rationale="Hostname observed by Shodan resolving to this address",
                )
            )

        result.stats = {
            "open_ports": sorted(ports),
            "services": services,
        }

        if not result.entities:
            result.empty_reason = (
                f"Shodan had a record for {entity_value} but no usable org or hostnames"
            )
        return result
