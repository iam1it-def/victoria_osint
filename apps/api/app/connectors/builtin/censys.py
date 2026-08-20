"""Host exposure data via Censys.

Same category and same legal reasoning as ``shodan.py``: Censys runs its own continuous
internet-wide scan and serves back what it already has on file for a host, so querying it
never sends a probe of our own at the target — ``LegalClass.PASSIVE`` even though the
underlying data (open ports, TLS certificates, banners) looks exactly like what an active
scan would produce.

**Credential format — read before wiring up the credentials UI.** The Censys Platform API
uses HTTP Basic Auth with two separate values, an API ID and an API secret. The credential
vault (``CredentialCreate.api_key``) stores exactly one opaque string per source, with no
second field for a companion secret. Rather than growing the vault schema for one connector,
the convention here is: the analyst pastes ``API_ID:API_SECRET`` (colon-joined) as the single
"key" when configuring Censys, and this connector splits it back apart on the first ``:``.
If the stored value has no ``:`` in it, that is a real misconfiguration (someone pasted just
the ID, or just the secret, or something else entirely) rather than "no key was configured
at all", so it is reported with its own specific message rather than the generic
"requires a workspace API key" one other connectors use.

Domain lookups are a deliberate first-cut gap: Censys has no single-host REST endpoint for
"which hosts serve a certificate for this domain" — that requires their ``POST
/api/v2/hosts/search`` endpoint, and ``ConnectorContext.http`` (``HttpClient``) only exposes
``get_json``/``get_text``, both GET-shaped. Adding a POST-capable method is an egress-runtime
change, out of scope for a connector, so ``EntityType.DOMAIN`` is not in ``accepts`` yet.
"""

from __future__ import annotations

import base64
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

CENSYS_HOST_URL = "https://search.censys.io/api/v2/hosts/{ip}"


class CensysConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="censys",
        name="Censys (host exposure)",
        category=SourceCategory.INFRASTRUCTURE,
        upstream_family="censys",
        accepts=frozenset({EntityType.IP}),
        reliability=0.8,
        requires_key=True,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,
        docs_url="https://search.censys.io/api",
        description=(
            "Open ports/services, autonomous system and location Censys has already "
            "observed for an IP. Configure with API_ID:API_SECRET (see module docstring)."
        ),
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        if ctx.api_key is None:
            raise ConnectorSkipped("censys requires a workspace API key")
        if ":" not in ctx.api_key:
            raise ConnectorSkipped(
                "censys credential is malformed: expected API_ID:API_SECRET "
                "(colon-joined) but the stored value has no ':'"
            )
        api_id, api_secret = ctx.api_key.split(":", 1)
        token = base64.b64encode(f"{api_id}:{api_secret}".encode()).decode()

        url = CENSYS_HOST_URL.format(ip=entity_value)
        try:
            payload, raw = await ctx.http.get_json(url, headers={"Authorization": f"Basic {token}"})
        except ConnectorError as exc:
            if "404" in str(exc):
                return ConnectorResult(empty_reason=f"Censys has no data for {entity_value}")
            raise
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"Censys host lookup for {entity_value} failed: {exc}") from exc

        if not isinstance(payload, dict):
            raise ConnectorError("Censys host lookup returned an unexpected payload shape")

        host = payload.get("result")
        if not isinstance(host, dict):
            raise ConnectorError("Censys host lookup returned an unexpected payload shape")

        result = ConnectorResult(raw=[raw])

        services: list[dict[str, Any]] = []
        ports: set[int] = set()
        for item in host.get("services") or []:
            if not isinstance(item, dict):
                continue
            port = item.get("port")
            if isinstance(port, int):
                ports.add(port)
            services.append(
                {
                    "port": port,
                    "service_name": item.get("service_name"),
                    "transport_protocol": item.get("transport_protocol"),
                }
            )

        autonomous_system = host.get("autonomous_system")
        if isinstance(autonomous_system, dict):
            as_name = autonomous_system.get("name")
            asn = autonomous_system.get("asn")
        else:
            as_name = None
            asn = None

        if as_name:
            result.entities.append(
                EntityFinding(
                    type=EntityType.ORGANIZATION,
                    value=str(as_name),
                    method=Method.EXACT_MATCH,
                    confidence=0.8,
                    rationale=(
                        f"Autonomous system organisation Censys associates with {entity_value}"
                    ),
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.IP, entity_value),
                    target=(EntityType.ORGANIZATION, str(as_name)),
                    type=RelationshipType.RELATED_TO,
                    method=Method.EXACT_MATCH,
                    confidence=0.8,
                    rationale="Autonomous system organisation of record in Censys's host data",
                )
            )

        if asn is not None:
            asn_value = f"AS{asn}"
            result.entities.append(
                EntityFinding(
                    type=EntityType.ASN,
                    value=asn_value,
                    method=Method.EXACT_MATCH,
                    confidence=0.8,
                    rationale=f"Autonomous system Censys associates with {entity_value}",
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.IP, entity_value),
                    target=(EntityType.ASN, asn_value),
                    type=RelationshipType.RELATED_TO,
                    method=Method.EXACT_MATCH,
                    confidence=0.8,
                    rationale="Announcing autonomous system in Censys's host data",
                )
            )

        location = host.get("location")
        result.stats = {
            "open_ports": sorted(ports),
            "services": services,
            "location": location if isinstance(location, dict) else None,
        }

        if not result.entities:
            result.empty_reason = (
                f"Censys had a record for {entity_value} but no usable AS org or ASN"
            )
        return result
