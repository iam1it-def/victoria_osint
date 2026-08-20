"""Tests for the connector egress runtime."""

from __future__ import annotations

import json

import httpx
import pytest

from app.connectors.base import ConnectorError
from app.core.config import Settings
from app.services import egress as egress_module
from app.services.egress import build_http_client


def _settings(**overrides: object) -> Settings:
    defaults: dict[str, object] = {
        "database_url": "sqlite+aiosqlite:///:memory:",
        "block_private_egress": True,
    }
    defaults.update(overrides)
    return Settings(**defaults)


@pytest.fixture(autouse=True)
def _reset_rate_state() -> None:
    egress_module._rate_locks.clear()
    egress_module._rate_last_call.clear()


async def test_get_json_returns_payload_and_raw_record(monkeypatch: pytest.MonkeyPatch) -> None:
    body = {"hello": "world"}

    async def fake_get(self: httpx.AsyncClient, url: str, **kwargs: object) -> httpx.Response:
        request = httpx.Request("GET", url)
        return httpx.Response(
            200,
            content=json.dumps(body).encode(),
            headers={"content-type": "application/json"},
            request=request,
        )

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)
    monkeypatch.setattr(egress_module, "_assert_public_host", _noop_assert_public_host)

    client = build_http_client(_settings(), source_id="test-source", rate_limit_per_second=100)
    payload, raw = await client.get_json("http://example.invalid/data")

    assert payload == body
    assert raw.content == json.dumps(body).encode()
    assert raw.content_type == "application/json"
    assert raw.request_meta["url"] == "http://example.invalid/data"
    assert raw.request_meta["method"] == "GET"
    assert raw.request_meta["status_code"] == 200
    assert "elapsed_ms" in raw.request_meta
    assert "api_key" not in raw.request_meta
    assert "headers" not in raw.request_meta


async def test_persistent_503_retries_then_raises_connector_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    call_count = 0

    async def fake_get(self: httpx.AsyncClient, url: str, **kwargs: object) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        request = httpx.Request("GET", url)
        return httpx.Response(503, content=b"boom", request=request)

    async def fake_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)
    monkeypatch.setattr(egress_module, "_assert_public_host", _noop_assert_public_host)
    monkeypatch.setattr(egress_module.asyncio, "sleep", fake_sleep)

    client = build_http_client(_settings(), source_id="test-source-500", rate_limit_per_second=100)

    with pytest.raises(ConnectorError):
        await client.get_json("http://example.invalid/broken")

    assert call_count == egress_module._MAX_ATTEMPTS


async def test_query_string_secrets_are_redacted_from_persisted_and_error_urls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A connector authenticating via ``?key=``/``?api_key=`` (Shodan, Hunter.io — no header
    option) must never leak that value into stored provenance or an error message."""

    async def fake_get_ok(self: httpx.AsyncClient, url: str, **kwargs: object) -> httpx.Response:
        request = httpx.Request("GET", url)
        return httpx.Response(
            200, content=b"{}", headers={"content-type": "application/json"}, request=request
        )

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get_ok)
    monkeypatch.setattr(egress_module, "_assert_public_host", _noop_assert_public_host)

    client = build_http_client(
        _settings(), source_id="test-source-secret", rate_limit_per_second=100
    )
    secret_url = "http://example.invalid/host?key=super-secret-token&other=1"
    _payload, raw = await client.get_json(secret_url)

    assert "super-secret-token" not in raw.request_meta["url"]
    assert raw.request_meta["url"] == "http://example.invalid/host?key=REDACTED&other=1"

    async def fake_get_error(self: httpx.AsyncClient, url: str, **kwargs: object) -> httpx.Response:
        request = httpx.Request("GET", url)
        return httpx.Response(404, content=b"not found", request=request)

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get_error)

    with pytest.raises(ConnectorError) as excinfo:
        await client.get_json(secret_url)
    assert "super-secret-token" not in str(excinfo.value)


async def test_blocks_private_egress_by_default() -> None:
    client = build_http_client(
        _settings(block_private_egress=True),
        source_id="test-source-ssrf",
        rate_limit_per_second=100,
    )

    with pytest.raises(ConnectorError, match="private/reserved"):
        await client.get_json("http://127.0.0.1:1/")


async def _noop_assert_public_host(_url: str) -> None:
    return None
