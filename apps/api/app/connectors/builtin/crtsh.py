"""Certificate Transparency subdomain discovery via crt.sh.

Highest-value no-key source in the MVP: CT logs are append-only and cryptographically
signed, so a hostname appearing in a issued certificate is *evidence*, not an inference —
hence the 0.95 reliability. It is also entirely passive: the target's infrastructure is
never touched, only a public log.
"""

from __future__ import annotations

from datetime import datetime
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

CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
#: crt.sh returns every historical certificate; a busy domain yields tens of thousands of
#: rows. Cap what we ingest per call so one popular domain cannot consume a run's budget.
MAX_ROWS = 2000


class CrtShConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="crtsh",
        name="crt.sh (Certificate Transparency)",
        category=SourceCategory.INFRASTRUCTURE,
        upstream_family="certificate_transparency",
        accepts=frozenset({EntityType.DOMAIN}),
        reliability=0.95,
        requires_key=False,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=0.5,  # crt.sh is a community service; be a good citizen
        docs_url="https://crt.sh",
        description="Subdomains and issuers from public Certificate Transparency logs.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        url = CRTSH_URL.format(domain=entity_value)
        try:
            payload, raw = await ctx.http.get_json(url)
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"crt.sh request failed: {exc}") from exc

        if not isinstance(payload, list):
            raise ConnectorError("crt.sh returned an unexpected payload shape")

        result = ConnectorResult(raw=[raw])
        seen: set[str] = set()
        seen_certs: set[str] = set()
        seen_cert_edges: set[tuple[str, str]] = set()

        for row in payload[:MAX_ROWS]:
            if not isinstance(row, dict):
                continue
            # crt.sh's own CT-log entry id identifies the *certificate* this row describes.
            # It is not a SHA-256 fingerprint, but it is a stable, unique handle for the same
            # kind of pivot: two different hostnames sharing one `crtsh:{id}` node means they
            # were covered by the same certificate, a strong common-ownership/infra signal.
            row_id = row.get("id")
            cert_value = f"crtsh:{row_id}" if row_id is not None else None
            cert_hosts: list[str] = []

            # `name_value` is newline-separated: the CN plus every SAN on the certificate.
            for name in str(row.get("name_value", "")).split("\n"):
                host = self._clean_host(name, entity_value)
                if host is None:
                    continue
                if cert_value is not None:
                    cert_hosts.append(host)
                if host in seen:
                    continue
                seen.add(host)

                issued = _parse_ts(row.get("not_before"))
                is_apex = host == entity_value
                result.entities.append(
                    EntityFinding(
                        type=EntityType.DOMAIN if is_apex else EntityType.SUBDOMAIN,
                        value=host,
                        method=Method.EXACT_MATCH,
                        confidence=0.95,
                        rationale=(
                            f"Present in a Certificate Transparency log entry issued by "
                            f"{row.get('issuer_name', 'an unknown CA')}"
                        ),
                        observed_at=issued,
                        attributes={
                            "ct_issuer": row.get("issuer_name"),
                            "ct_not_before": row.get("not_before"),
                            "ct_not_after": row.get("not_after"),
                            "ct_entry_id": row.get("id"),
                        },
                    )
                )
                if not is_apex:
                    result.relationships.append(
                        RelationshipFinding(
                            source=(EntityType.DOMAIN, entity_value),
                            target=(EntityType.SUBDOMAIN, host),
                            type=RelationshipType.ISSUED_FOR,
                            method=Method.EXACT_MATCH,
                            confidence=0.95,
                            rationale=(
                                "Certificate covering this hostname was issued for the domain"
                            ),
                        )
                    )

            if cert_value is None or not cert_hosts:
                continue

            if cert_value not in seen_certs:
                seen_certs.add(cert_value)
                result.entities.append(
                    EntityFinding(
                        type=EntityType.CERTIFICATE,
                        value=cert_value,
                        method=Method.EXACT_MATCH,
                        confidence=0.95,
                        rationale=(
                            f"Certificate Transparency log entry {row_id} issued by "
                            f"{row.get('issuer_name', 'an unknown CA')}, covering "
                            f"{len(cert_hosts)} hostname(s)"
                        ),
                        observed_at=_parse_ts(row.get("not_before")),
                        attributes={
                            "issuer": row.get("issuer_name"),
                            "not_before": row.get("not_before"),
                            "not_after": row.get("not_after"),
                            "crtsh_id": row_id,
                        },
                    )
                )

            # A certificate node is the pivot: every hostname it covers links to it, not just
            # the apex, so two unrelated-looking hostnames sharing one certificate become
            # visibly connected in the graph even when neither is the case's seed domain.
            for host in cert_hosts:
                edge_key = (host, cert_value)
                if edge_key in seen_cert_edges:
                    continue
                seen_cert_edges.add(edge_key)
                result.relationships.append(
                    RelationshipFinding(
                        source=(
                            EntityType.DOMAIN if host == entity_value else EntityType.SUBDOMAIN,
                            host,
                        ),
                        target=(EntityType.CERTIFICATE, cert_value),
                        type=RelationshipType.ISSUED_FOR,
                        method=Method.EXACT_MATCH,
                        confidence=0.95,
                        rationale="Certificate transparency log entry covers this hostname",
                    )
                )

        result.stats = {
            "ct_rows": len(payload),
            "hosts": len(seen),
            "certificates": len(seen_certs),
        }
        if not seen:
            result.empty_reason = "no certificates found in CT logs"
        return result

    @staticmethod
    def _clean_host(name: str, apex: str) -> str | None:
        """Canonicalise a SAN entry, dropping wildcards, emails and out-of-scope hosts."""
        candidate = name.strip().lower()
        if not candidate or "@" in candidate:  # SANs may carry email addresses
            return None
        try:
            host = normalize(candidate, EntityType.DOMAIN)  # strips "*." and punycodes
        except NormalizationError:
            return None
        # CT search is a wildcard match; reject anything not actually under the apex,
        # otherwise a shared certificate drags unrelated domains into the case.
        if host != apex and not host.endswith(f".{apex}"):
            return None
        return host


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
