"""Host exposure and domain data via Netlas.io.

Same category as ``shodan.py`` and ``censys.py``: Netlas serves back what it has already
observed from its own continuous internet-wide scan, so a lookup never sends a probe of our
own at the target — ``LegalClass.PASSIVE`` for the same reason those two are.

Auth is simpler than Censys: a single API key travels as the ``X-Api-Key`` header, which
maps directly onto ``ConnectorContext.api_key`` with no encoding tricks needed.

Netlas's public API reference does not publish a single canonical example response body for
either endpoint used here, so the field paths below (``data[].port``/``.service.protocol``
for hosts, ``whois.asn``/``whois.org`` for org/ASN, ``a``/``whois`` for domains) are this
connector's best-effort reading of Netlas's documented response *shape* rather than a
response verified against the live API — see the task write-up's broader note that no
service in this batch has a real credential available in this environment. Everything here
is defensive: unknown/missing keys are treated as "not present" rather than raising.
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

NETLAS_HOST_URL = "https://app.netlas.io/api/host/{ip}/"
NETLAS_DOMAIN_URL = "https://app.netlas.io/api/domain/{domain}/"

#: Same GDPR-redaction placeholders rdap_domain.py filters — WHOIS-derived fields from any
#: provider are prone to the same "REDACTED FOR PRIVACY" boilerplate.
_REDACTED_MARKERS = {
    "redacted for privacy",
    "data redacted",
    "redacted",
    "not disclosed",
    "non-public data",
    "withheld for privacy",
}


def _is_redacted(value: str) -> bool:
    v = value.strip().lower()
    return not v or v in _REDACTED_MARKERS or "redacted" in v


class NetlasConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="netlas",
        name="Netlas (host & domain exposure)",
        category=SourceCategory.INFRASTRUCTURE,
        upstream_family="netlas",
        accepts=frozenset({EntityType.IP, EntityType.DOMAIN}),
        reliability=0.75,
        requires_key=True,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,
        docs_url="https://netlas.io/api",
        description="Open ports/services, org/ASN and resolved IPs Netlas has observed.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        if ctx.api_key is None:
            raise ConnectorSkipped("netlas requires a workspace API key")

        if _looks_like_ip(entity_value):
            return await self._collect_host(ctx, entity_value)
        return await self._collect_domain(ctx, entity_value)

    async def _collect_host(self, ctx: ConnectorContext, ip: str) -> ConnectorResult:
        url = NETLAS_HOST_URL.format(ip=ip)
        try:
            payload, raw = await ctx.http.get_json(url, headers={"X-Api-Key": ctx.api_key})
        except ConnectorError as exc:
            if "404" in str(exc):
                return ConnectorResult(empty_reason=f"Netlas has no data for {ip}")
            raise
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"Netlas host lookup for {ip} failed: {exc}") from exc

        if not isinstance(payload, dict):
            raise ConnectorError("Netlas host lookup returned an unexpected payload shape")

        result = ConnectorResult(raw=[raw])

        services: list[dict[str, Any]] = []
        ports: set[int] = set()
        for item in payload.get("data") or []:
            if not isinstance(item, dict):
                continue
            port = item.get("port")
            if isinstance(port, int):
                ports.add(port)
            service = item.get("service")
            protocol = service.get("protocol") if isinstance(service, dict) else None
            services.append({"port": port, "protocol": protocol})

        whois = payload.get("whois")
        org_name = None
        asn = None
        if isinstance(whois, dict):
            asn_info = whois.get("asn")
            if isinstance(asn_info, dict):
                asn = asn_info.get("num")
                org_name = asn_info.get("org")
            if not org_name:
                org_info = whois.get("org")
                if isinstance(org_info, dict):
                    org_name = org_info.get("name")
                elif isinstance(org_info, str):
                    org_name = org_info

        if org_name and not _is_redacted(str(org_name)):
            result.entities.append(
                EntityFinding(
                    type=EntityType.ORGANIZATION,
                    value=str(org_name),
                    method=Method.EXACT_MATCH,
                    confidence=0.75,
                    rationale=f"Organisation Netlas associates with {ip}",
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.IP, ip),
                    target=(EntityType.ORGANIZATION, str(org_name)),
                    type=RelationshipType.RELATED_TO,
                    method=Method.EXACT_MATCH,
                    confidence=0.75,
                    rationale="Organisation of record in Netlas's WHOIS-derived data",
                )
            )

        if asn is not None:
            asn_value = f"AS{asn}"
            result.entities.append(
                EntityFinding(
                    type=EntityType.ASN,
                    value=asn_value,
                    method=Method.EXACT_MATCH,
                    confidence=0.75,
                    rationale=f"Autonomous system Netlas associates with {ip}",
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.IP, ip),
                    target=(EntityType.ASN, asn_value),
                    type=RelationshipType.RELATED_TO,
                    method=Method.EXACT_MATCH,
                    confidence=0.75,
                    rationale="Announcing autonomous system in Netlas's WHOIS-derived data",
                )
            )

        result.stats = {"open_ports": sorted(ports), "services": services}

        if not result.entities:
            result.empty_reason = f"Netlas had a record for {ip} but no usable org or ASN"
        return result

    async def _collect_domain(self, ctx: ConnectorContext, domain: str) -> ConnectorResult:
        url = NETLAS_DOMAIN_URL.format(domain=domain)
        try:
            payload, raw = await ctx.http.get_json(url, headers={"X-Api-Key": ctx.api_key})
        except ConnectorError as exc:
            if "404" in str(exc):
                return ConnectorResult(empty_reason=f"Netlas has no data for {domain}")
            raise
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"Netlas domain lookup for {domain} failed: {exc}") from exc

        if not isinstance(payload, dict):
            raise ConnectorError("Netlas domain lookup returned an unexpected payload shape")

        data = payload.get("data")
        data = data if isinstance(data, dict) else payload

        result = ConnectorResult(raw=[raw])

        seen_ips: set[str] = set()
        for raw_ip in data.get("a") or []:
            try:
                ip_norm = normalize(str(raw_ip), EntityType.IP)
            except NormalizationError:
                continue
            if ip_norm in seen_ips:
                continue
            seen_ips.add(ip_norm)
            result.entities.append(
                EntityFinding(
                    type=EntityType.IP,
                    value=ip_norm,
                    method=Method.EXACT_MATCH,
                    confidence=0.75,
                    rationale=f"A record Netlas has observed for {domain}",
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.DOMAIN, domain),
                    target=(EntityType.IP, ip_norm),
                    type=RelationshipType.RESOLVES_TO,
                    method=Method.EXACT_MATCH,
                    confidence=0.75,
                    rationale="A record observed by Netlas",
                )
            )

        whois = data.get("whois")
        registrar = None
        org_name = None
        if isinstance(whois, dict):
            registrar = whois.get("registrar")
            if isinstance(registrar, dict):
                registrar = registrar.get("name")
            org_name = whois.get("org")

        if registrar and not _is_redacted(str(registrar)):
            result.entities.append(
                EntityFinding(
                    type=EntityType.ORGANIZATION,
                    value=str(registrar),
                    method=Method.EXACT_MATCH,
                    confidence=0.7,
                    rationale=f"Registrar of record Netlas has for {domain}",
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.DOMAIN, domain),
                    target=(EntityType.ORGANIZATION, str(registrar)),
                    type=RelationshipType.REGISTERED_BY,
                    method=Method.EXACT_MATCH,
                    confidence=0.7,
                    rationale="Registrar of record in Netlas's WHOIS-derived data",
                )
            )
        elif org_name and not _is_redacted(str(org_name)):
            result.entities.append(
                EntityFinding(
                    type=EntityType.ORGANIZATION,
                    value=str(org_name),
                    method=Method.EXACT_MATCH,
                    confidence=0.7,
                    rationale=f"Registrant organisation Netlas has for {domain}",
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.DOMAIN, domain),
                    target=(EntityType.ORGANIZATION, str(org_name)),
                    type=RelationshipType.REGISTERED_BY,
                    method=Method.EXACT_MATCH,
                    confidence=0.7,
                    rationale="Registrant organisation in Netlas's WHOIS-derived data",
                )
            )

        if not result.entities:
            result.empty_reason = (
                f"Netlas had a record for {domain} but no usable A records or WHOIS org"
            )
        return result


def _looks_like_ip(value: str) -> bool:
    try:
        normalize(value, EntityType.IP)
    except NormalizationError:
        return False
    return True
