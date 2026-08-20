"""Connector interface.

A connector is a small, stateless adapter: *given one entity, return typed findings with
provenance*. Everything hard — HTTP, proxying, rate limiting, retries, caching, raw payload
storage, deduplication, scoring — belongs to the runtime, not to the connector. That
asymmetry is deliberate: it is what keeps 100 connectors maintainable and what guarantees
every request in the system is auditable and proxy-routed (ARCHITECTURE §7).

Writing a connector means:

1. subclass ``Connector``
2. declare ``descriptor`` (identity, reliability, legal class, accepted input types)
3. implement ``async def collect(ctx, entity) -> ConnectorResult``
4. register it in ``connectors.builtin.__init__``

A connector must never import ``httpx`` directly (enforced by a ruff rule) — it uses
``ctx.http``, which applies the egress policy.
"""

from __future__ import annotations

import abc
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from app.models.enums import (
    EntityType,
    LegalClass,
    Method,
    RelationshipType,
    SourceCategory,
)


@dataclass(frozen=True, slots=True)
class ConnectorDescriptor:
    """Static metadata. Mirrored into the ``sources`` table on startup."""

    id: str
    name: str
    category: SourceCategory
    #: Sources sharing a family cannot corroborate each other (ARCHITECTURE §6).
    upstream_family: str
    accepts: frozenset[EntityType]
    #: Prior reliability in [0, 1]; multiplied by the per-finding method weight.
    reliability: float = 0.6
    requires_key: bool = False
    legal_class: LegalClass = LegalClass.PASSIVE
    enabled_by_default: bool = True
    #: Requests per second the runtime will allow for this source, process-wide.
    rate_limit_per_second: float = 1.0
    docs_url: str | None = None
    description: str = ""


@dataclass(slots=True)
class EntityFinding:
    """An entity a connector claims exists, with the reason it says so."""

    type: EntityType
    value: str
    #: Free-form, type-specific facts (registrar, ports, cert serial, …).
    attributes: dict[str, Any] = field(default_factory=dict)
    label: str | None = None
    method: Method = Method.EXACT_MATCH
    #: Connector-local confidence; the scoring service treats this as one input, not a verdict.
    confidence: float = 0.6
    #: One sentence an analyst can read in the inspector without opening the raw payload.
    rationale: str = ""
    observed_at: datetime | None = None


@dataclass(slots=True)
class RelationshipFinding:
    """A claimed edge between two findings, addressed by ``(type, value)`` pairs.

    Connectors do not know database ids — the ingest step resolves these to entities after
    deduplication, which is what lets a connector be tested with no database at all.
    """

    source: tuple[EntityType, str]
    target: tuple[EntityType, str]
    type: RelationshipType
    method: Method = Method.EXACT_MATCH
    confidence: float = 0.6
    rationale: str = ""
    directed: bool = True
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class RawRecord:
    """Exactly what the upstream returned, kept so a finding stays defensible later."""

    content: bytes
    content_type: str = "application/json"
    request_meta: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ConnectorResult:
    entities: list[EntityFinding] = field(default_factory=list)
    relationships: list[RelationshipFinding] = field(default_factory=list)
    raw: list[RawRecord] = field(default_factory=list)
    #: Set when the connector completed but produced nothing actionable (not an error).
    empty_reason: str | None = None
    stats: dict[str, Any] = field(default_factory=dict)


class HttpClient(Protocol):
    """The only network surface a connector is given.

    The runtime implementation applies: proxy/Tor routing, per-source rate limiting,
    retry with backoff, response caching, SSRF filtering, and raw-payload capture.
    """

    async def get_json(self, url: str, **kwargs: Any) -> tuple[Any, RawRecord]: ...

    async def get_text(self, url: str, **kwargs: Any) -> tuple[str, RawRecord]: ...


#: Reads back bytes previously written to the blob store, keyed by ``BlobRef.storage_uri``.
#: A ``Callable[[str], Awaitable[bytes]]`` rather than the ``BlobStore`` protocol itself —
#: this is the one read a connector should ever need, and typing it narrowly means a
#: connector cannot accidentally acquire ``put`` and start writing evidence out of band.
BlobReader = Callable[[str], Awaitable[bytes]]


@dataclass(slots=True)
class ConnectorContext:
    """Per-invocation services handed to a connector."""

    http: HttpClient
    #: Decrypted API key for this source, if the workspace configured one.
    api_key: str | None = None
    #: Remaining request budget for this connector within the current run.
    request_budget: int = 50
    case_id: str | None = None
    run_id: str | None = None
    #: Optional: lets a connector read raw bytes for an entity whose value is a blob
    #: storage URI (currently only ``EntityType.IMAGE``/``FILE`` connectors need this — see
    #: ``media_forensics.py`` and ``image_forensics.py``). Left ``None`` for every other
    #: connector rather than made a required field, so the ~15 string-in/findings-out
    #: connectors never have to think about it. There is also, as of this writing, no
    #: ingest path that creates IMAGE/FILE entities from an upload — this wiring exists so
    #: the connector is correctly integrated the moment that path lands, not before.
    blob_reader: BlobReader | None = None


class ConnectorError(Exception):
    """Recoverable connector failure. The runtime records it on the task and continues —
    one dead source must never abort a run."""


class ConnectorSkipped(ConnectorError):
    """Raised when preconditions are unmet (missing key, unsupported input shape)."""


class Connector(abc.ABC):
    """Base class for all data sources."""

    descriptor: ConnectorDescriptor

    @abc.abstractmethod
    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        """Collect findings for one normalised entity value.

        Implementations should raise ``ConnectorError`` for upstream failures rather than
        letting arbitrary exceptions escape, and must not raise for "nothing found" —
        that is an empty ``ConnectorResult`` with ``empty_reason`` set.
        """

    def accepts(self, entity_type: EntityType) -> bool:
        return entity_type in self.descriptor.accepts

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Connector {self.descriptor.id}>"
