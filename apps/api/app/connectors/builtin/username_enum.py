"""Public username/handle existence checks across a broad set of platforms.

This connector answers one narrow question per platform — "does a profile with this exact
handle exist?" — via each platform's own public, keyless, GET-only endpoint. It deliberately
does not probe anything that requires scraping behind a login, JavaScript rendering, or a
private endpoint.

The one thing this connector must never claim is that a hit on multiple platforms proves
common ownership: usernames collide, and a popular handle like "admin" existing on four
platforms says nothing about a single person. That is a *lead*, not identity evidence — which
is why reliability (0.55) and per-finding confidence (0.7) are capped well below what an
authoritative source like DNS or Certificate Transparency gets, and why the existence check
being an exact match does not make the cross-platform *linkage* claim any stronger than it is.

The site list is data, not code: ``data/sherlock_sites.json`` is a curated subset (accuracy
over breadth) of the check patterns popularised by the Sherlock project
(github.com/sherlock-project/sherlock) — each entry a GET URL template plus how to read
"exists" back out of the response:

- ``check: "status"`` — the runtime HTTP client already turns a 404 into a ``ConnectorError``
  (see ``services.egress``), so "the request didn't 404" is the first signal. ``exists_check``
  then optionally inspects the successful payload for extra confidence:
  - ``"any"``      — a non-404 response is itself sufficient (typical for HTML profile pages).
  - ``"field_present"``      — a named key must be present and truthy in a JSON payload.
  - ``"list_nonempty"``      — the JSON payload must be a non-empty list.
  - ``"path_field_present"`` — walk a path of keys/indices, then require a named key truthy.
- ``check: "error_body"`` — the platform always answers 200; a fixed ``error_string`` in the
  body means "no such account" (Steam's profile page is the canonical example of this shape).

Each platform is independent: one going down, timing out, or changing its response shape
must not take the others with it, so every lookup gets its own try/except and failures are
accumulated in ``result.stats["errors"]`` rather than raised — partial success is the normal
outcome here, not a degraded one.
"""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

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

#: Deliberately permissive — the goal is to reject strings no platform below could ever
#: accept (spaces, "@", path separators, ...), not to enforce any one platform's exact rules.
_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,38}$")

_SITES_PATH = Path(__file__).parent / "data" / "sherlock_sites.json"

#: Sites are checked concurrently, not one full round-trip at a time — the connector's own
#: ``rate_limit_per_second`` (see the descriptor below) already paces how fast requests are
#: *dispatched* via `services.egress`'s shared per-source throttle lock, so this only bounds
#: how many are in flight waiting on a slow/timing-out platform at once. Sequential checking
#: was the single largest contributor to a run "taking forever": with a 20s egress timeout
#: (``Settings.egress_timeout_seconds``) and dozens of sites, one slow or dead platform used
#: to add its whole timeout to every check after it. Kept close to the site count (currently
#: ~34) so a handful of dead platforms cost one timeout's worth of wall time, not several.
_MAX_CONCURRENT_CHECKS = 16

#: A tighter-than-default per-request timeout (`Settings.egress_timeout_seconds` is 20s).
#: This is a yes/no existence probe, not a fetch worth waiting out a slow server for — and
#: with the shared egress client's own retry policy (3 attempts, ~2s of backoff between
#: them), one fully dead platform at the default timeout could stall the whole run for
#: roughly a minute on its own, dwarfing every other site's real check time combined.
_SITE_CHECK_TIMEOUT_SECONDS = 6.0

CheckType = Literal["status", "error_body"]
ExistsCheck = Literal["any", "field_present", "list_nonempty", "path_field_present"]


@dataclass(frozen=True, slots=True)
class _Site:
    name: str
    url: str
    profile_url: str
    response: Literal["json", "text"]
    check: CheckType
    exists_check: ExistsCheck | None = None
    field: str | None = None
    path: tuple[Any, ...] = ()
    error_string: str | None = None


@lru_cache(maxsize=1)
def _load_sites() -> tuple[_Site, ...]:
    raw = json.loads(_SITES_PATH.read_text())
    return tuple(
        _Site(
            name=entry["name"],
            url=entry["url"],
            profile_url=entry["profile_url"],
            response=entry["response"],
            check=entry["check"],
            exists_check=entry.get("exists_check"),
            field=entry.get("field"),
            path=tuple(entry.get("path", ())),
            error_string=entry.get("error_string"),
        )
        for entry in raw
    )


def _walk(payload: Any, path: tuple[Any, ...]) -> Any:
    node = payload
    for step in path:
        try:
            node = node[step]
        except (KeyError, IndexError, TypeError):
            return None
    return node


def _payload_indicates_exists(site: _Site, payload: Any) -> bool:
    match site.exists_check:
        case "list_nonempty":
            return isinstance(payload, list) and len(payload) > 0
        case "field_present":
            return isinstance(payload, dict) and bool(payload.get(site.field))
        case "path_field_present":
            node = _walk(payload, site.path)
            return isinstance(node, dict) and bool(node.get(site.field))
        case _:
            return True  # "any": a non-404 response is sufficient


class UsernameEnumConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="username_enum",
        name="Username enumeration",
        category=SourceCategory.SOCIAL,
        upstream_family="username_enumeration",
        accepts=frozenset({EntityType.USERNAME}),
        reliability=0.55,
        requires_key=False,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=2.0,
        description=(
            "Checks whether an exact handle has a public profile across a curated, "
            "Sherlock-derived list of platforms."
        ),
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        if not _HANDLE_RE.match(entity_value):
            return ConnectorResult(empty_reason=f"{entity_value!r} is not a plausible handle")

        result = ConnectorResult()
        errors: dict[str, str] = {}
        hits: list[str] = []
        semaphore = asyncio.Semaphore(_MAX_CONCURRENT_CHECKS)

        async def probe(site: _Site) -> _Site | None:
            url = site.url.format(u=entity_value)
            async with semaphore:
                try:
                    found = await self._check_site(ctx, site, url, result)
                except ConnectorError as exc:
                    if "404" in str(exc):
                        return None  # not found on this platform — normal, not an error
                    errors[site.name] = str(exc)
                    return None
                except Exception as exc:  # noqa: BLE001 - one platform's failure must not sink the rest
                    errors[site.name] = f"unexpected response shape: {exc}"
                    return None
            return site if found else None

        found_sites = await asyncio.gather(*(probe(site) for site in _load_sites()))

        for site in found_sites:
            if site is None:
                continue
            profile_url = site.profile_url.format(u=entity_value)
            hits.append(site.name)
            profile_value = f"{site.name}:{entity_value}"
            rationale = f"Public {site.name} profile with this exact handle"
            result.entities.append(
                EntityFinding(
                    type=EntityType.SOCIAL_PROFILE,
                    value=profile_value,
                    attributes={"platform": site.name, "profile_url": profile_url},
                    method=Method.EXACT_MATCH,
                    confidence=0.7,
                    rationale=rationale,
                )
            )
            result.relationships.append(
                RelationshipFinding(
                    source=(EntityType.USERNAME, entity_value),
                    target=(EntityType.SOCIAL_PROFILE, profile_value),
                    type=RelationshipType.LINKED_ACCOUNT,
                    method=Method.EXACT_MATCH,
                    confidence=0.7,
                    rationale=rationale,
                )
            )

        result.stats = {"hits": hits, "errors": errors}
        if not hits:
            result.empty_reason = (
                f"no public profile found for {entity_value!r} on any checked platform"
            )
        return result

    @staticmethod
    async def _check_site(
        ctx: ConnectorContext, site: _Site, url: str, result: ConnectorResult
    ) -> bool:
        if site.check == "error_body":
            text, raw = await ctx.http.get_text(url, timeout=_SITE_CHECK_TIMEOUT_SECONDS)
            result.raw.append(raw)
            return site.error_string not in text

        # check == "status": a 404 already raised ConnectorError before we get here.
        if site.response == "json":
            payload, raw = await ctx.http.get_json(url, timeout=_SITE_CHECK_TIMEOUT_SECONDS)
        else:
            payload, raw = await ctx.http.get_text(url, timeout=_SITE_CHECK_TIMEOUT_SECONDS)
        result.raw.append(raw)
        return _payload_indicates_exists(site, payload)
