"""Unit coverage for the in-process pub/sub hub, independent of a real WebSocket.

The orchestrator and ingest call sites depend on ``broadcast`` never raising and never
blocking a run just because nobody (or a dead peer) is listening — that's the behaviour
asserted here, using a stand-in with the same ``send_json`` shape as ``fastapi.WebSocket``.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from app.services import ws_hub


@dataclass(eq=False)  # identity-hashable, like a real WebSocket, so a set can hold sockets
class _FakeSocket:
    sent: list[dict[str, Any]] = field(default_factory=list)
    fails: bool = False

    async def send_json(self, message: dict[str, Any]) -> None:
        if self.fails:
            raise RuntimeError("peer gone")
        self.sent.append(message)


async def test_broadcast_with_no_subscribers_is_a_safe_noop() -> None:
    await ws_hub.broadcast(uuid.uuid4(), {"type": "run_update"})


async def test_broadcast_delivers_to_subscribers_of_that_case_only() -> None:
    case_a, case_b = uuid.uuid4(), uuid.uuid4()
    socket_a, socket_b = _FakeSocket(), _FakeSocket()
    ws_hub.connect(case_a, socket_a)  # type: ignore[arg-type]
    ws_hub.connect(case_b, socket_b)  # type: ignore[arg-type]

    await ws_hub.broadcast(case_a, {"type": "graph_delta", "graph_version": 2})

    assert socket_a.sent == [{"type": "graph_delta", "graph_version": 2}]
    assert socket_b.sent == []

    ws_hub.disconnect(case_a, socket_a)  # type: ignore[arg-type]
    ws_hub.disconnect(case_b, socket_b)  # type: ignore[arg-type]


async def test_broadcast_drops_a_dead_socket_instead_of_raising() -> None:
    case_id = uuid.uuid4()
    dead, alive = _FakeSocket(fails=True), _FakeSocket()
    ws_hub.connect(case_id, dead)  # type: ignore[arg-type]
    ws_hub.connect(case_id, alive)  # type: ignore[arg-type]

    await ws_hub.broadcast(case_id, {"type": "task_update"})

    assert alive.sent == [{"type": "task_update"}]
    # The failing socket was pruned from the registry rather than left to fail again.
    assert case_id not in ws_hub._subscribers or dead not in ws_hub._subscribers[case_id]

    ws_hub.disconnect(case_id, alive)  # type: ignore[arg-type]
