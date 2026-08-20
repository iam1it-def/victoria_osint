"""MAC address hardware-vendor lookup via api.macvendors.com.

The first three octets of a MAC address (the OUI) are IEEE-assigned to a specific
manufacturer — a public, static registry fact, not an inference. macvendors.com's free
endpoint is keyless, GET, and returns the vendor name as plain text (not JSON), hence
``get_text`` rather than ``get_json`` here — the only builtin connector that needs it.

Reliability is high (0.9, on par with RDAP) because this is exact registry data, but the
resulting *entity* is a vendor/organisation, not a person or device identity — a MAC only
identifies the hardware manufacturer, never the device owner, and locally-administered
("randomised") addresses common on modern phones/laptops carry no vendor OUI at all.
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

MACVENDORS_URL = "https://api.macvendors.com/{mac}"

#: Locally-administered addresses (the U/L bit set in the first octet) are assigned by
#: software, not IEEE — looking one up would just be a wasted, meaningless request.
_LOCALLY_ADMINISTERED_MASK = 0x02


class MacVendorConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="mac_vendor",
        name="MAC vendor lookup (macvendors.com)",
        category=SourceCategory.INFRASTRUCTURE,
        upstream_family="macvendors",
        accepts=frozenset({EntityType.MAC_ADDRESS}),
        reliability=0.9,
        requires_key=False,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,  # free tier: ~1 req/s, 1000/day
        docs_url="https://macvendors.com/api",
        description="Hardware manufacturer registered for a MAC address's OUI prefix.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        first_octet = _first_octet(entity_value)
        if first_octet is not None and first_octet & _LOCALLY_ADMINISTERED_MASK:
            return ConnectorResult(
                empty_reason=f"{entity_value} is locally-administered (randomised), no vendor OUI"
            )

        url = MACVENDORS_URL.format(mac=entity_value)
        try:
            text, raw = await ctx.http.get_text(url)
        except ConnectorError as exc:
            if "404" in str(exc):
                return ConnectorResult(empty_reason=f"no registered vendor for {entity_value}")
            raise
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"macvendors.com lookup for {entity_value} failed: {exc}") from exc

        vendor = text.strip()
        result = ConnectorResult(raw=[raw])
        if not vendor:
            result.empty_reason = f"no registered vendor for {entity_value}"
            return result

        result.entities.append(
            EntityFinding(
                type=EntityType.ORGANIZATION,
                value=vendor,
                method=Method.EXACT_MATCH,
                confidence=0.9,
                rationale=f"IEEE-registered OUI vendor for {entity_value}",
            )
        )
        result.relationships.append(
            RelationshipFinding(
                source=(EntityType.MAC_ADDRESS, entity_value),
                target=(EntityType.ORGANIZATION, vendor),
                type=RelationshipType.RELATED_TO,
                method=Method.EXACT_MATCH,
                confidence=0.9,
                rationale="Hardware manufacturer of record for this address's OUI prefix",
            )
        )
        return result


def _first_octet(mac: str) -> int | None:
    first = mac.split(":")[0] if ":" in mac else mac.split("-")[0]
    try:
        return int(first, 16)
    except ValueError:
        return None
