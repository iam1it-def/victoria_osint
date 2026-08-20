"""In-process pub/sub for run/graph progress, broadcast to any WebSocket watching a case.

The local profile is a single OS process with no other subscribers to coordinate with, so
a plain in-memory registry is correct here — same reasoning as ``services.blobs.BlobStore``
and ``services.graph.GraphStore``: the server profile, where multiple API workers each hold
a different subset of connections, would need this backed by Redis pub/sub (``PUBLISH`` on
broadcast, one ``SUBSCRIBE``d task per worker feeding the same ``connect``/``disconnect``
call sites) — but callers would not change, only this module's internals.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger("victoria.ws")

_subscribers: dict[uuid.UUID, set[WebSocket]] = {}


def connect(case_id: uuid.UUID, websocket: WebSocket) -> None:
    """Register an already-accepted socket as a subscriber to a case's events."""
    _subscribers.setdefault(case_id, set()).add(websocket)


def disconnect(case_id: uuid.UUID, websocket: WebSocket) -> None:
    subscribers = _subscribers.get(case_id)
    if subscribers is None:
        return
    subscribers.discard(websocket)
    if not subscribers:
        _subscribers.pop(case_id, None)


async def broadcast(case_id: uuid.UUID, message: dict[str, Any]) -> None:
    """Send ``message`` to every socket watching ``case_id``.

    A safe no-op when nobody is subscribed (the common case — most runs happen with no UI
    attached), so callers in the orchestrator and ingest paths never need to check whether
    anyone is listening before calling this. A socket that fails to send (gone stale, peer
    vanished without a clean close) is dropped rather than allowed to raise into the caller —
    a broadcast is best-effort telemetry, never allowed to fail a run.
    """
    subscribers = _subscribers.get(case_id)
    if not subscribers:
        return
    dead: list[WebSocket] = []
    for websocket in subscribers:
        try:
            await websocket.send_json(message)
        except Exception:  # noqa: BLE001 - a stale peer must never break the run/ingest path
            dead.append(websocket)
    for websocket in dead:
        disconnect(case_id, websocket)
