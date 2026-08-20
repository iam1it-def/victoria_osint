"""Domain email discovery via Hunter.io.

Hunter infers organisational email addresses from public sources (crawled pages, patterns
observed elsewhere) rather than reading them from an authoritative registry the way RDAP
does — reliability and per-finding confidence are set noticeably below the RDAP connectors
to reflect that this is a well-informed guess, not a certified record.

A popular domain can return dozens of discovered addresses in one call; per-run budget is a
shared resource across every connector in a task, so extraction is capped (mirroring
``crtsh.py``'s ``MAX_ROWS``) rather than turning every hit into a finding unconditionally.
"""

from __future__ import annotations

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

HUNTER_URL = "https://api.hunter.io/v2/domain-search?domain={domain}&api_key={api_key}"

#: Caps how many discovered addresses become findings per call, so one popular domain
#: cannot consume a disproportionate share of a run's entity/relationship budget.
MAX_EMAILS = 50


class HunterConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="hunter",
        name="Hunter.io (domain email discovery)",
        category=SourceCategory.IDENTITY,
        upstream_family="hunter",
        accepts=frozenset({EntityType.DOMAIN}),
        reliability=0.7,
        requires_key=True,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,
        docs_url="https://hunter.io/api-documentation/v2",
        description="Email addresses and organisation name Hunter.io has discovered for a domain.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        if ctx.api_key is None:
            raise ConnectorSkipped("hunter requires a workspace API key")

        url = HUNTER_URL.format(domain=entity_value, api_key=ctx.api_key)
        try:
            payload, raw = await ctx.http.get_json(url)
        except ConnectorError as exc:
            if "404" in str(exc):
                return ConnectorResult(empty_reason=f"Hunter.io has no data for {entity_value}")
            raise
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(
                f"Hunter.io domain search for {entity_value} failed: {exc}"
            ) from exc

        if not isinstance(payload, dict):
            raise ConnectorError("Hunter.io domain search returned an unexpected payload shape")

        data = payload.get("data")
        if not isinstance(data, dict):
            raise ConnectorError("Hunter.io domain search returned an unexpected payload shape")

        result = ConnectorResult(raw=[raw])

        org_name = data.get("organization")
        if org_name:
            result.entities.append(
                EntityFinding(
                    type=EntityType.ORGANIZATION,
                    value=str(org_name),
                    method=Method.HEURISTIC,
                    confidence=0.7,
                    rationale=f"Organisation Hunter.io associates with {entity_value}",
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.DOMAIN, entity_value),
                    target=(EntityType.ORGANIZATION, str(org_name)),
                    type=RelationshipType.RELATED_TO,
                    method=Method.HEURISTIC,
                    confidence=0.7,
                    rationale="Organisation name Hunter.io reports for this domain",
                )
            )

        emails = data.get("emails")
        emitted = 0
        seen: set[str] = set()
        total = 0
        if isinstance(emails, list):
            total = len(emails)
            for item in emails[:MAX_EMAILS]:
                if not isinstance(item, dict):
                    continue
                value = item.get("value")
                if not value:
                    continue
                try:
                    address = normalize(str(value), EntityType.EMAIL)
                except NormalizationError:
                    continue
                if address in seen:
                    continue
                seen.add(address)
                emitted += 1
                result.entities.append(
                    EntityFinding(
                        type=EntityType.EMAIL,
                        value=address,
                        method=Method.HEURISTIC,
                        confidence=0.7,
                        rationale=f"Address Hunter.io discovered for {entity_value}",
                        attributes={
                            "position": item.get("position"),
                            "confidence": item.get("confidence"),
                        },
                    )
                )
                # "employee of this domain's org" is a real but not database-certain claim —
                # RELATED_TO is the honest strength, not MEMBER_OF.
                result.relationships.append(
                    RelationshipFinding(
                        source=(EntityType.DOMAIN, entity_value),
                        target=(EntityType.EMAIL, address),
                        type=RelationshipType.RELATED_TO,
                        method=Method.HEURISTIC,
                        confidence=0.7,
                        rationale="Address Hunter.io discovered on this domain",
                    )
                )

        result.stats = {
            "emails_found_total": total,
            "emails_emitted": emitted,
            "cap": MAX_EMAILS,
        }

        if not result.entities:
            result.empty_reason = f"Hunter.io found no usable emails or org for {entity_value}"
        return result
