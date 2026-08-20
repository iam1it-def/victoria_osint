"""DNS resolution via DNS-over-HTTPS (Cloudflare's public resolver).

Ordinary DNS is a raw UDP/TCP protocol and cannot be reached through ``ctx.http`` — DoH is
the HTTP/JSON-native equivalent, which is why this connector queries Cloudflare's resolver
rather than opening a socket. It is passive: resolving a name through a public resolver
never touches the target's own name servers, unlike an authoritative lookup would.

Five separate, sequential DoH requests are made per entity (A, AAAA, MX, NS, TXT) — one
record type per request is how the DoH JSON API works. The runtime enforces the descriptor's
``rate_limit_per_second`` across all of them; this connector does not throttle itself.
"""

from __future__ import annotations

import re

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

DOH_URL = "https://cloudflare-dns.com/dns-query?name={domain}&type={rtype}"
DOH_HEADERS = {"accept": "application/dns-json"}

#: Numeric RR types as they actually appear in Cloudflare's JSON ``Answer[].type`` field —
#: matching on these (rather than trusting the request echoes back only what was asked for)
#: is what protects against stray CNAME/other rows riding along in the answer section.
RR_TYPE_NUM = {"A": 1, "NS": 2, "MX": 15, "TXT": 16, "AAAA": 28}

_SPF_RE = re.compile(r"^v=spf1\b", re.IGNORECASE)
_DMARC_RE = re.compile(r"^v=dmarc1\b", re.IGNORECASE)


class DnsConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="dns",
        name="DNS (DNS-over-HTTPS)",
        category=SourceCategory.INFRASTRUCTURE,
        upstream_family="dns",
        accepts=frozenset({EntityType.DOMAIN, EntityType.SUBDOMAIN}),
        reliability=0.85,
        requires_key=False,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=3.0,
        docs_url="https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/",
        description="A/AAAA/MX/NS/TXT records for a domain via Cloudflare's DoH resolver.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        result = ConnectorResult()
        found_any = False
        txt_records: list[str] = []

        for rtype, num in RR_TYPE_NUM.items():
            url = DOH_URL.format(domain=entity_value, rtype=rtype)
            try:
                payload, raw = await ctx.http.get_json(url, headers=DOH_HEADERS)
            except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
                raise ConnectorError(
                    f"DoH {rtype} lookup for {entity_value} failed: {exc}"
                ) from exc
            result.raw.append(raw)

            if not isinstance(payload, dict):
                raise ConnectorError(f"DoH {rtype} lookup returned an unexpected payload shape")

            answers = payload.get("Answer") or []
            if not isinstance(answers, list):
                continue

            if rtype in ("A", "AAAA"):
                for ans in answers:
                    if not isinstance(ans, dict) or ans.get("type") != num:
                        continue
                    try:
                        ip = normalize(str(ans.get("data", "")).strip(), EntityType.IP)
                    except NormalizationError:
                        continue
                    found_any = True
                    result.entities.append(
                        EntityFinding(
                            type=EntityType.IP,
                            value=ip,
                            method=Method.EXACT_MATCH,
                            confidence=0.85,
                            rationale=f"{rtype} record for {entity_value} via DNS-over-HTTPS",
                            attributes={"ttl": ans.get("TTL"), "record_type": rtype},
                        )
                    )
                    result.relationships.append(
                        RelationshipFinding(
                            source=(EntityType.DOMAIN, entity_value),
                            target=(EntityType.IP, ip),
                            type=RelationshipType.RESOLVES_TO,
                            method=Method.EXACT_MATCH,
                            confidence=0.85,
                            rationale=f"{rtype} record resolves {entity_value} to this address",
                        )
                    )
            elif rtype == "MX":
                for ans in answers:
                    if not isinstance(ans, dict) or ans.get("type") != num:
                        continue
                    host = _mx_host(str(ans.get("data", "")))
                    if host is None:
                        continue
                    try:
                        host = normalize(host, EntityType.DOMAIN)
                    except NormalizationError:
                        continue
                    found_any = True
                    result.entities.append(
                        EntityFinding(
                            type=EntityType.DOMAIN,
                            value=host,
                            method=Method.EXACT_MATCH,
                            confidence=0.8,
                            rationale=f"Mail exchanger for {entity_value}",
                            attributes={"ttl": ans.get("TTL")},
                        )
                    )
                    result.relationships.append(
                        RelationshipFinding(
                            source=(EntityType.DOMAIN, entity_value),
                            target=(EntityType.DOMAIN, host),
                            type=RelationshipType.RELATED_TO,
                            method=Method.EXACT_MATCH,
                            confidence=0.8,
                            rationale="Mail exchanger for the domain",
                        )
                    )
            elif rtype == "NS":
                for ans in answers:
                    if not isinstance(ans, dict) or ans.get("type") != num:
                        continue
                    try:
                        host = normalize(str(ans.get("data", "")).strip(), EntityType.DOMAIN)
                    except NormalizationError:
                        continue
                    found_any = True
                    result.entities.append(
                        EntityFinding(
                            type=EntityType.DOMAIN,
                            value=host,
                            method=Method.EXACT_MATCH,
                            confidence=0.85,
                            rationale=f"Authoritative name server for {entity_value}",
                            attributes={"ttl": ans.get("TTL")},
                        )
                    )
                    result.relationships.append(
                        RelationshipFinding(
                            source=(EntityType.DOMAIN, entity_value),
                            target=(EntityType.DOMAIN, host),
                            type=RelationshipType.RELATED_TO,
                            method=Method.EXACT_MATCH,
                            confidence=0.85,
                            rationale="Authoritative name server for the domain",
                        )
                    )
            elif rtype == "TXT":
                for ans in answers:
                    if not isinstance(ans, dict) or ans.get("type") != num:
                        continue
                    txt_records.append(str(ans.get("data", "")).strip('"'))

        # TXT content is noisy and self-reported (anyone can publish anything) — it is kept
        # as observability metadata rather than turned into entities/relationships.
        result.stats = {
            "txt_records": txt_records,
            "spf_present": any(_SPF_RE.match(t) for t in txt_records),
            "dmarc_present": any(_DMARC_RE.match(t) for t in txt_records),
        }

        if not found_any:
            result.empty_reason = f"no A/AAAA/MX/NS records found for {entity_value}"
        return result


def _mx_host(data: str) -> str | None:
    """MX answer data is ``"<priority> <host>."`` — strip both and keep the host."""
    cleaned = data.strip().rstrip(".")
    if not cleaned:
        return None
    parts = cleaned.split(None, 1)
    host = parts[1] if len(parts) == 2 else parts[0]
    host = host.rstrip(".")
    return host or None
