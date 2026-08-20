"""Deterministic pivots from an email address — no network access at all.

Small, but it earns its place: it is the cheapest pivot in the system (an email always
yields a domain and a candidate username), it seeds the graph before any external request
has been made, and it is the reference implementation used in tests to exercise the whole
ingest path without touching the network.
"""

from __future__ import annotations

from app.connectors.base import (
    Connector,
    ConnectorContext,
    ConnectorDescriptor,
    ConnectorResult,
    EntityFinding,
    RelationshipFinding,
)
from app.models.enums import EntityType, LegalClass, Method, RelationshipType, SourceCategory

#: Deriving a username from a free-mail local part is meaningful ("jsmith" is a handle the
#: person chose); deriving one from a corporate address is usually just a naming policy and
#: says nothing about their online identity. Different confidence, and worth being explicit.
FREEMAIL_DOMAINS = {
    "gmail.com",
    "outlook.com",
    "hotmail.com",
    "yahoo.com",
    "proton.me",
    "protonmail.com",
    "icloud.com",
    "gmx.com",
    "mail.ru",
    "yandex.ru",
    "zoho.com",
}


class EmailDeriveConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="email_derive",
        name="Email decomposition",
        category=SourceCategory.DERIVED,
        upstream_family="derived",
        accepts=frozenset({EntityType.EMAIL}),
        reliability=1.0,  # the decomposition itself is a fact, not a guess
        requires_key=False,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1000.0,
        description="Splits an email into its domain and a candidate username. No network use.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        local, _, domain = entity_value.rpartition("@")
        if not local or not domain:
            return ConnectorResult(empty_reason="not a parseable email address")

        result = ConnectorResult()

        # 1. The mail domain is an unambiguous fact about the address.
        result.entities.append(
            EntityFinding(
                type=EntityType.DOMAIN,
                value=domain,
                method=Method.EXACT_MATCH,
                confidence=1.0,
                rationale=f"Mail domain of {entity_value}",
                attributes={"freemail": domain in FREEMAIL_DOMAINS},
            )
        )
        result.relationships.append(
            RelationshipFinding(
                source=(EntityType.EMAIL, entity_value),
                target=(EntityType.DOMAIN, domain),
                type=RelationshipType.DERIVED_FROM,
                method=Method.EXACT_MATCH,
                confidence=1.0,
                rationale="Domain part of the address",
            )
        )

        # 2. The local part as a candidate handle — a lead, explicitly weaker.
        is_freemail = domain in FREEMAIL_DOMAINS
        candidate = local.split("+", 1)[0]
        if len(candidate) >= 3 and not candidate.isdigit():
            confidence = 0.55 if is_freemail else 0.3
            reason = (
                "Local part of a free-mail address is usually a self-chosen handle"
                if is_freemail
                else "Local part of a corporate address; likely an org naming policy, not a handle"
            )
            result.entities.append(
                EntityFinding(
                    type=EntityType.USERNAME,
                    value=candidate,
                    method=Method.HEURISTIC,
                    confidence=confidence,
                    rationale=reason,
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.EMAIL, entity_value),
                    target=(EntityType.USERNAME, candidate),
                    type=RelationshipType.LINKED_ACCOUNT,
                    method=Method.HEURISTIC,
                    confidence=confidence,
                    rationale=reason,
                )
            )

        return result
