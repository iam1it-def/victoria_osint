"""IP address block ownership via RDAP.

Same reasoning as ``rdap_domain.py``: RDAP is the HTTP/JSON-native replacement for WHOIS,
this time for the regional internet registries (ARIN, RIPE, APNIC, ...) rather than domain
registries. ``rdap.org`` bootstraps to whichever RIR is authoritative for the address.

Reliability is lower than ``rdap_domain`` (0.75 vs 0.85): RIR data reliably identifies who
holds an address block, which is useful provenance, but it is one organisational step removed
from identifying who is actually *using* an address at any given time. It shares the
``upstream_family="rdap"`` with the domain connector on purpose — both ultimately query the
same class of registry data, so the scoring service must not treat them as independent
corroboration of each other (see ``services/scoring.py``).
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

RDAP_IP_URL = "https://rdap.org/ip/{ip}"
RDAP_AUTNUM_URL = "https://rdap.org/autnum/{asn}"

#: Registries carry the org holder under different roles depending on how the block was
#: allocated; check registrant first, then fall back to administrative.
_ORG_ROLES = ("registrant", "administrative")

_REDACTED_MARKERS = {"redacted for privacy", "data redacted", "redacted", "not disclosed"}

#: Non-standard RIR extension attributes that sometimes carry the originating ASN directly
#: on the IP network object, sparing a second lookup. Not guaranteed to be present.
_ASN_HINT_KEYS = ("arin_originas0_originautnums", "arin_originas0_netblocks")


class RdapIpConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="rdap_ip",
        name="RDAP (IP/ASN ownership)",
        category=SourceCategory.RECORDS,
        upstream_family="rdap",
        accepts=frozenset({EntityType.IP}),
        reliability=0.75,
        requires_key=False,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,
        docs_url="https://rdap.org",
        description="Network block owner and (when available) originating ASN for an IP.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        url = RDAP_IP_URL.format(ip=entity_value)
        try:
            payload, raw = await ctx.http.get_json(url)
        except ConnectorError as exc:
            if "404" in str(exc):
                return ConnectorResult(empty_reason=f"{entity_value} has no RDAP record")
            raise
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"RDAP IP lookup for {entity_value} failed: {exc}") from exc

        if not isinstance(payload, dict):
            raise ConnectorError("RDAP IP lookup returned an unexpected payload shape")

        result = ConnectorResult(raw=[raw])
        result.stats = {
            "network_name": payload.get("name"),
            "handle": payload.get("handle"),
            "start_address": payload.get("startAddress"),
            "end_address": payload.get("endAddress"),
        }

        org_name = _vcard_fn_for_roles(payload, _ORG_ROLES)
        if org_name and not _is_redacted(org_name):
            result.entities.append(
                EntityFinding(
                    type=EntityType.ORGANIZATION,
                    value=org_name,
                    method=Method.EXACT_MATCH,
                    confidence=0.75,
                    rationale=(
                        "Organisation registered against the network block containing "
                        f"{entity_value}"
                    ),
                )
            )
            # MEMBER_OF would claim the address belongs to the org in an ownership sense
            # stronger than "this RIR block is registered to them" — RELATED_TO is the
            # honest strength of the claim RDAP actually supports.
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.IP, entity_value),
                    target=(EntityType.ORGANIZATION, org_name),
                    type=RelationshipType.RELATED_TO,
                    method=Method.EXACT_MATCH,
                    confidence=0.75,
                    rationale=(
                        "Organisation of record for the RIR network block containing this address"
                    ),
                )
            )

        asn = _find_asn_hint(payload)
        if asn is not None:
            try:
                _, asn_raw = await ctx.http.get_json(RDAP_AUTNUM_URL.format(asn=asn))
                result.raw.append(asn_raw)
            except ConnectorError:
                # Best-effort corroboration only; the ASN entity/edge below rests on the IP
                # object's own hint, not on this second call succeeding.
                pass
            asn_value = f"AS{asn}"
            result.entities.append(
                EntityFinding(
                    type=EntityType.ASN,
                    value=asn_value,
                    method=Method.EXACT_MATCH,
                    confidence=0.75,
                    rationale=(
                        f"Autonomous system associated with the RDAP record for {entity_value}"
                    ),
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.IP, entity_value),
                    target=(EntityType.ASN, asn_value),
                    type=RelationshipType.RELATED_TO,
                    method=Method.EXACT_MATCH,
                    confidence=0.75,
                    rationale="Announcing autonomous system",
                )
            )

        if not result.entities:
            result.empty_reason = (
                f"RDAP record for {entity_value} had no usable organisation or ASN"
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


def _vcard_fn_for_roles(payload: dict[str, Any], roles: tuple[str, ...]) -> str | None:
    entities = payload.get("entities") or []
    for role in roles:
        for ent in entities:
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


def _find_asn_hint(payload: dict[str, Any]) -> int | None:
    for key in _ASN_HINT_KEYS:
        value = payload.get(key)
        if isinstance(value, list) and value:
            try:
                return int(value[0])
            except (TypeError, ValueError):
                continue
    return None
