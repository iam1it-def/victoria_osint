"""Connector egress runtime.

This is the "everything hard" layer ``connectors/base.py`` describes: every byte a
connector sends or receives goes through one shared ``httpx.AsyncClient`` per source so
that proxy routing, rate limiting, retries and SSRF filtering are enforced exactly once,
in one place, instead of per-connector (ARCHITECTURE §7). A connector never sees an
``httpx`` exception — only ``ConnectorError`` — because the base contract says connectors
only need to catch that one type.

Rate limiting is a process-wide, per-source min-interval throttle rather than a true token
bucket: connectors issue requests in short bursts (a handful of sequential lookups), not a
sustained stream, so "no two requests for this source closer together than 1/rate seconds"
is both simpler and sufficient. It is keyed by source id and shared at module level so two
concurrently scheduled tasks for the same connector still serialise against one clock.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunsplit

import httpx

from app.connectors.base import ConnectorError, RawRecord
from app.core.config import Settings

#: Per-source throttle state, shared process-wide so concurrent tasks for the same
#: connector never exceed its declared rate limit.
_rate_locks: dict[str, asyncio.Lock] = {}
_rate_last_call: dict[str, float] = {}

_RETRYABLE_STATUSES = frozenset({429, 502, 503, 504})
_MAX_ATTEMPTS = 3
_BACKOFF_SECONDS = (0.5, 1.5)

#: Query-string parameter names whose values are credentials, not identifying data — a
#: connector that authenticates via `?key=`/`?api_key=` (Shodan, Hunter.io) rather than a
#: header still has that key land in a plain GET URL. Every place a URL is persisted or
#: surfaced in an error must go through ``_redact_url`` first: the "secrets never leave
#: the raw-payload provenance record" guarantee (`models.graph.RawPayload.request_meta`'s
#: own docstring: "headers-minus-secrets") has to hold for the URL too, not just headers.
_SECRET_QUERY_PARAMS = frozenset({"key", "api_key", "apikey", "token", "access_token", "secret"})


def _redact_url(url: str) -> str:
    parts = urlsplit(url)
    if not parts.query:
        return url
    redacted = [
        (name, "REDACTED" if name.lower() in _SECRET_QUERY_PARAMS else value)
        for name, value in parse_qsl(parts.query, keep_blank_values=True)
    ]
    return urlunsplit(parts._replace(query=urlencode(redacted)))


async def _throttle(source_id: str, rate_limit_per_second: float) -> None:
    if rate_limit_per_second <= 0:
        return
    lock = _rate_locks.setdefault(source_id, asyncio.Lock())
    min_interval = 1.0 / rate_limit_per_second
    async with lock:
        last = _rate_last_call.get(source_id)
        now = time.monotonic()
        if last is not None:
            wait = min_interval - (now - last)
            if wait > 0:
                await asyncio.sleep(wait)
        _rate_last_call[source_id] = time.monotonic()


def _is_public_address(host: str) -> bool:
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return True  # not a literal address; resolved separately
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved)


async def _assert_public_host(url: str) -> None:
    hostname = urlparse(url).hostname
    if not hostname:
        raise ConnectorError(f"cannot determine hostname for egress URL: {_redact_url(url)}")

    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(hostname, None)
    except OSError as exc:
        raise ConnectorError(f"DNS resolution failed for {hostname}: {exc}") from exc

    resolved = {info[4][0] for info in infos}
    if not resolved:
        raise ConnectorError(f"DNS resolution returned no addresses for {hostname}")

    if all(not _is_public_address(addr) for addr in resolved):
        raise ConnectorError(
            f"refusing to egress to {hostname}: resolves only to private/reserved addresses"
        )


@dataclass(slots=True)
class EgressHttpClient:
    """Runtime implementation of ``connectors.base.HttpClient``.

    One instance is meant to live for the duration of a single connector task, so its
    ``httpx.AsyncClient`` is reused across every call the task makes (e.g. a DoH connector
    issuing several sequential record-type lookups) rather than reconnecting each time.
    """

    _client: httpx.AsyncClient
    _source_id: str
    _rate_limit_per_second: float
    _settings: Settings

    async def get_json(self, url: str, **kwargs: Any) -> tuple[Any, RawRecord]:
        response, raw = await self._request(url, **kwargs)
        try:
            payload = response.json()
        except ValueError as exc:
            raise ConnectorError(f"invalid JSON from {_redact_url(url)}: {exc}") from exc
        return payload, raw

    async def get_text(self, url: str, **kwargs: Any) -> tuple[str, RawRecord]:
        response, raw = await self._request(url, **kwargs)
        return response.text, raw

    async def _request(self, url: str, **kwargs: Any) -> tuple[httpx.Response, RawRecord]:
        if self._settings.block_private_egress:
            # Checks the request's own host; a public keyless source (e.g. an RDAP
            # bootstrap redirector) that 302s to a private address would still slip
            # through, since the client follows redirects internally. Closing that
            # requires validating every hop via httpx event hooks — acceptable residual
            # risk for the sources this MVP calls, revisit before adding an untrusted one.
            await _assert_public_host(url)

        await _throttle(self._source_id, self._rate_limit_per_second)

        last_exc: Exception | None = None
        for attempt in range(_MAX_ATTEMPTS):
            started = time.monotonic()
            try:
                response = await self._client.get(url, **kwargs)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_exc = exc
                if attempt < _MAX_ATTEMPTS - 1:
                    await asyncio.sleep(_BACKOFF_SECONDS[attempt])
                    continue
                raise ConnectorError(f"request to {_redact_url(url)} failed: {exc}") from exc

            elapsed_ms = (time.monotonic() - started) * 1000

            if response.status_code in _RETRYABLE_STATUSES:
                last_exc = ConnectorError(
                    f"upstream {_redact_url(url)} returned {response.status_code}"
                )
                if attempt < _MAX_ATTEMPTS - 1:
                    await asyncio.sleep(_BACKOFF_SECONDS[attempt])
                    continue
                raise last_exc

            if response.status_code >= 400:
                raise ConnectorError(
                    f"upstream {_redact_url(url)} returned {response.status_code}: "
                    f"{response.text[:200]}"
                )

            raw = RawRecord(
                content=response.content,
                content_type=response.headers.get("content-type", "application/octet-stream"),
                request_meta={
                    "url": _redact_url(url),
                    "method": "GET",
                    "status_code": response.status_code,
                    "elapsed_ms": round(elapsed_ms, 2),
                },
            )
            return response, raw

        # Unreachable: the loop above always returns or raises.
        raise ConnectorError(f"request to {_redact_url(url)} failed: {last_exc}")


def build_http_client(
    settings: Settings,
    *,
    source_id: str,
    rate_limit_per_second: float,
    api_key: str | None = None,
) -> EgressHttpClient:
    """Construct one connector task's ``HttpClient``.

    ``api_key`` is accepted so callers can wire it into auth headers here in future without
    changing the factory signature. It is never written anywhere by this factory itself;
    a connector that instead authenticates via a query-string parameter (rather than a
    header) is still safe because every URL this client stores or raises in an error goes
    through ``_redact_url`` first (see ``models.graph.RawPayload.request_meta``: "secrets
    stripped before persisting").
    """
    headers = {"User-Agent": settings.egress_user_agent}
    client = httpx.AsyncClient(
        headers=headers,
        proxy=settings.egress_proxy_url,
        timeout=settings.egress_timeout_seconds,
        # Several keyless sources are bootstrap redirectors by design (RDAP's rdap.org
        # hands back a 302 to the authoritative registry server) — a connector should
        # never have to know that and re-issue the request itself.
        follow_redirects=True,
    )
    return EgressHttpClient(
        _client=client,
        _source_id=source_id,
        _rate_limit_per_second=rate_limit_per_second,
        _settings=settings,
    )
