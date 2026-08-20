"""Domain registration data via RDAP.

WHOIS is a raw port-43 text protocol; it cannot be reached through ``ctx.http`` at all, which
rules it out for this architecture (ARCHITECTURE §7 requires every request to flow through
the HTTP egress layer). RDAP is its modern, IANA-endorsed replacement — same underlying
registry data, but served as authenticated-shape JSON over HTTP, which is exactly what a
connector here can consume. ``rdap.org`` is used as a bootstrap redirector to the
authoritative registry's RDAP server for the domain's TLD; following that redirect is the
HTTP client's job, not this connector's.
"""

from __future__ import annotations

from typing import Any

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

RDAP_URL = "https://rdap.org/domain/{domain}"

#: Registrars increasingly redact registrant/registrar-adjacent fields for GDPR compliance.
#: Emitting an entity from one of these placeholders would fabricate a finding out of a
#: privacy notice, so anything that looks like one is dropped rather than ingested.
_REDACTED_MARKERS = {
    "redacted for privacy",
    "data redacted",
    "redacted",
    "not disclosed",
    "non-public data",
    "withheld for privacy",
}

_EVENT_ACTIONS = {"registration", "expiration", "last changed"}


class RdapDomainConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="rdap_domain",
        name="RDAP (domain registration)",
        category=SourceCategory.RECORDS,
        upstream_family="rdap",
        accepts=frozenset({EntityType.DOMAIN}),
        reliability=0.85,
        requires_key=False,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,
        docs_url="https://rdap.org",
        description="Registrar, nameservers and registration events for a domain via RDAP.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        url = RDAP_URL.format(domain=entity_value)
        try:
            payload, raw = await ctx.http.get_json(url)
        except ConnectorError as exc:
            if "404" in str(exc):
                return ConnectorResult(
                    empty_reason=f"{entity_value} has no RDAP record (unregistered or "
                    "its registry does not offer RDAP)"
                )
            raise
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"RDAP domain lookup for {entity_value} failed: {exc}") from exc

        if not isinstance(payload, dict):
            raise ConnectorError("RDAP domain lookup returned an unexpected payload shape")

        result = ConnectorResult(raw=[raw])

        registrar = _vcard_fn_for_role(payload, "registrar")
        if registrar and not _is_redacted(registrar):
            result.entities.append(
                EntityFinding(
                    type=EntityType.ORGANIZATION,
                    value=registrar,
                    method=Method.EXACT_MATCH,
                    confidence=0.85,
                    rationale=f"Registrar of record in RDAP for {entity_value}",
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.DOMAIN, entity_value),
                    target=(EntityType.ORGANIZATION, registrar),
                    type=RelationshipType.REGISTERED_BY,
                    method=Method.EXACT_MATCH,
                    confidence=0.85,
                    rationale=f"Registrar of record in RDAP for {entity_value}",
                )
            )

        for ns in payload.get("nameservers") or []:
            if not isinstance(ns, dict):
                continue
            host = ns.get("ldhName")
            if not host:
                continue
            try:
                host = normalize(str(host), EntityType.DOMAIN)
            except NormalizationError:
                continue
            result.entities.append(
                EntityFinding(
                    type=EntityType.DOMAIN,
                    value=host,
                    method=Method.EXACT_MATCH,
                    confidence=0.85,
                    rationale=f"Nameserver of record in RDAP for {entity_value}",
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.DOMAIN, entity_value),
                    target=(EntityType.DOMAIN, host),
                    type=RelationshipType.RELATED_TO,
                    method=Method.EXACT_MATCH,
                    confidence=0.85,
                    rationale="Nameserver of record",
                )
            )

        # The seed domain is already the entity being pivoted from — these dates describe
        # it, not a new finding, so they land in stats for observability rather than being
        # re-emitted as an EntityFinding the connector has no way to attach to.
        events: dict[str, str] = {}
        for ev in payload.get("events") or []:
            if not isinstance(ev, dict):
                continue
            action = ev.get("eventAction")
            if action in _EVENT_ACTIONS and ev.get("eventDate"):
                events[action] = ev["eventDate"]
        result.stats = {
            "events": events,
            "status": payload.get("status") or [],
        }

        if not result.entities:
            result.empty_reason = (
                f"RDAP record for {entity_value} had no usable registrar or nameservers"
            )
        return result


def _vcard_fn(vcard_array: Any) -> str | None:
    if not isinstance(vcard_array, list) or len(vcard_array) < 2:
        return None
    fields = vcard_array[1]
    if not isinstance(fields, list):
        return None
    for field in fields:
        if isinstance(field, list) and len(field) >= 4 and field[0] == "fn":
            value = field[3]
            return str(value) if value else None
    return None


def _vcard_fn_for_role(payload: dict[str, Any], role: str) -> str | None:
    for ent in payload.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        if role in (ent.get("roles") or []):
            name = _vcard_fn(ent.get("vcardArray"))
            if name:
                return name
    return None


def _is_redacted(value: str) -> bool:
    v = value.strip().lower()
    return not v or v in _REDACTED_MARKERS or "redacted" in v
