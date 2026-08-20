"""Breach exposure lookup via Have I Been Pwned.

This is a well-precedented defensive use of HIBP's breach corpus: checking whether an
investigation subject's own email address appears in known breach dumps is standard OSINT
footprint work, not an attack against anyone. HIBP's API itself reflects that framing — a
clean result is a 404, not an error, and this connector treats it exactly that way.

A breach hit is corroboration *about* the email entity already being pivoted from, not a new
node — following ``rdap_domain.py``'s precedent for "the seed entity is already on the
graph, so this describes it rather than inventing something new to link to it", the breach
list goes into ``result.stats`` rather than becoming fabricated ``EntityFinding``s.

Pastes (HIBP's ``pasteaccount`` endpoint) are the exact same category of evidence: a paste
dump mentioning the email is corroboration about the seed email, not a new node to link to —
so it lands in ``result.stats`` too, right alongside the breach list, rather than becoming an
``EntityFinding``. The two lookups are independent HTTP calls against the same convention
(a 404 means "nothing found", not an error) but are made resilient independently of each
other: a paste-search failure must never discard breach results already gathered.
"""

from __future__ import annotations

from app.connectors.base import (
    Connector,
    ConnectorContext,
    ConnectorDescriptor,
    ConnectorError,
    ConnectorResult,
    ConnectorSkipped,
)
from app.models.enums import EntityType, LegalClass, SourceCategory

HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"
HIBP_PASTE_URL = "https://haveibeenpwned.com/api/v3/pasteaccount/{email}"


class HibpConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="hibp",
        name="Have I Been Pwned (breach exposure)",
        category=SourceCategory.BREACH,
        upstream_family="hibp",
        accepts=frozenset({EntityType.EMAIL}),
        reliability=0.9,
        requires_key=True,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,
        docs_url="https://haveibeenpwned.com/API/v3",
        description="Known data breaches an email address appears in.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        if ctx.api_key is None:
            raise ConnectorSkipped("hibp requires a workspace API key")

        url = HIBP_URL.format(email=entity_value)
        try:
            payload, raw = await ctx.http.get_json(url, headers={"hibp-api-key": ctx.api_key})
        except ConnectorError as exc:
            # HIBP's own documented meaning of 404 is "no breaches found" — a normal,
            # common, non-error outcome, not a failure of the lookup.
            if "404" in str(exc):
                return ConnectorResult(empty_reason=f"no known breaches for {entity_value}")
            raise
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"HIBP breach lookup for {entity_value} failed: {exc}") from exc

        if not isinstance(payload, list):
            raise ConnectorError("HIBP breach lookup returned an unexpected payload shape")

        result = ConnectorResult(raw=[raw])
        breaches = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            breaches.append(
                {
                    "name": item.get("Name"),
                    "date": item.get("BreachDate"),
                    "data_classes": item.get("DataClasses") or [],
                }
            )

        result.stats = {"breaches": breaches, "breach_count": len(breaches)}

        pastes: list[dict[str, object]] = []
        paste_url = HIBP_PASTE_URL.format(email=entity_value)
        try:
            paste_payload, paste_raw = await ctx.http.get_json(
                paste_url, headers={"hibp-api-key": ctx.api_key}
            )
        except ConnectorError as exc:
            # Same HIBP convention as the breach endpoint: 404 means "no pastes found".
            if "404" not in str(exc):
                result.stats["paste_lookup_error"] = str(exc)
        except Exception as exc:  # noqa: BLE001 - degrade, don't lose the breach results
            result.stats["paste_lookup_error"] = str(exc)
        else:
            if not isinstance(paste_payload, list):
                result.stats["paste_lookup_error"] = (
                    "HIBP paste lookup returned an unexpected payload shape"
                )
            else:
                result.raw.append(paste_raw)
                for item in paste_payload:
                    if not isinstance(item, dict):
                        continue
                    pastes.append(
                        {
                            "source": item.get("Source"),
                            "title": item.get("Title"),
                            "id": item.get("Id"),
                            "date": item.get("Date"),
                        }
                    )

        result.stats["pastes"] = pastes
        result.stats["paste_count"] = len(pastes)

        if not breaches and not pastes:
            result.empty_reason = f"no known breaches or pastes for {entity_value}"
        return result
