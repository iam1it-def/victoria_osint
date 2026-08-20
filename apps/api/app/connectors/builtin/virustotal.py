"""Reputation and detection data via VirusTotal.

VirusTotal aggregates other engines' verdicts and metadata about a domain or IP that VT
itself already collected — querying it is a read against VT's own dataset, never a probe
against the target, hence ``LegalClass.PASSIVE``.

A reputation score and per-engine detection counts are summary statistics about the entity
being looked up, not new entities in their own right, so they are the primary payload in
``result.stats``. Only concrete related entities that the response actually names — a
resolved IP for a domain lookup, an owning org/ASN for an IP lookup — become findings,
following the same "don't overclaim" judgement ``rdap_ip.py`` applies to org vs. ASN: VT's
free-tier domain/IP endpoints do not reliably return either, so both branches are
best-effort and an empty response is not treated as a failure.
"""

from __future__ import annotations

import ipaddress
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

VT_DOMAIN_URL = "https://www.virustotal.com/api/v3/domains/{domain}"
VT_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"


class VirusTotalConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="virustotal",
        name="VirusTotal (reputation)",
        category=SourceCategory.INFRASTRUCTURE,
        upstream_family="virustotal",
        accepts=frozenset({EntityType.DOMAIN, EntityType.IP}),
        reliability=0.75,
        requires_key=True,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,
        docs_url="https://docs.virustotal.com/reference/overview",
        description="Reputation score, detection stats and related entities for a domain or IP.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        if ctx.api_key is None:
            raise ConnectorSkipped("virustotal requires a workspace API key")

        is_ip = _looks_like_ip(entity_value)
        url = (VT_IP_URL if is_ip else VT_DOMAIN_URL).format(ip=entity_value, domain=entity_value)
        try:
            payload, raw = await ctx.http.get_json(url, headers={"x-apikey": ctx.api_key})
        except ConnectorError as exc:
            if "404" in str(exc):
                return ConnectorResult(empty_reason=f"VirusTotal has no data for {entity_value}")
            raise
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"VirusTotal lookup for {entity_value} failed: {exc}") from exc

        if not isinstance(payload, dict):
            raise ConnectorError("VirusTotal lookup returned an unexpected payload shape")

        data = payload.get("data")
        attributes = data.get("attributes") if isinstance(data, dict) else None
        if not isinstance(attributes, dict):
            raise ConnectorError("VirusTotal lookup returned an unexpected payload shape")

        result = ConnectorResult(raw=[raw])
        result.stats = {
            "reputation": attributes.get("reputation"),
            "last_analysis_stats": attributes.get("last_analysis_stats") or {},
        }

        if is_ip:
            org = attributes.get("as_owner")
            asn = attributes.get("asn")
            if org:
                result.entities.append(
                    EntityFinding(
                        type=EntityType.ORGANIZATION,
                        value=str(org),
                        method=Method.EXACT_MATCH,
                        confidence=0.75,
                        rationale=f"Network owner VirusTotal reports for {entity_value}",
                    )
                )
                result.relationships.append(
                    RelationshipFinding(
                        source=(EntityType.IP, entity_value),
                        target=(EntityType.ORGANIZATION, str(org)),
                        type=RelationshipType.RELATED_TO,
                        method=Method.EXACT_MATCH,
                        confidence=0.75,
                        rationale="Network owner of record in VirusTotal",
                    )
                )
            if isinstance(asn, int):
                asn_value = f"AS{asn}"
                result.entities.append(
                    EntityFinding(
                        type=EntityType.ASN,
                        value=asn_value,
                        method=Method.EXACT_MATCH,
                        confidence=0.75,
                        rationale=f"Autonomous system VirusTotal reports for {entity_value}",
                    )
                )
                result.relationships.append(
                    RelationshipFinding(
                        source=(EntityType.IP, entity_value),
                        target=(EntityType.ASN, asn_value),
                        type=RelationshipType.RELATED_TO,
                        method=Method.EXACT_MATCH,
                        confidence=0.75,
                        rationale="Announcing autonomous system in VirusTotal",
                    )
                )
        else:
            for ip_value in _resolved_ips(attributes):
                try:
                    ip_norm = normalize(ip_value, EntityType.IP)
                except NormalizationError:
                    continue
                result.entities.append(
                    EntityFinding(
                        type=EntityType.IP,
                        value=ip_norm,
                        method=Method.EXACT_MATCH,
                        confidence=0.75,
                        rationale=f"Address VirusTotal has on record for {entity_value}",
                    )
                )
                result.relationships.append(
                    RelationshipFinding(
                        source=(EntityType.DOMAIN, entity_value),
                        target=(EntityType.IP, ip_norm),
                        type=RelationshipType.RESOLVES_TO,
                        method=Method.EXACT_MATCH,
                        confidence=0.75,
                        rationale="Resolution VirusTotal has on record for this domain",
                    )
                )

        if not result.entities:
            result.empty_reason = (
                f"VirusTotal had reputation data for {entity_value} but no related entities"
            )
        return result


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _resolved_ips(attributes: dict[str, Any]) -> list[str]:
    """VT's free-tier domain endpoint does not reliably include current resolutions; the
    ``last_dns_records`` array (when present) is the most direct source of an A/AAAA IP."""
    ips: list[str] = []
    for record in attributes.get("last_dns_records") or []:
        if not isinstance(record, dict):
            continue
        if record.get("type") in ("A", "AAAA"):
            value = record.get("value")
            if value:
                ips.append(str(value))
    return ips
