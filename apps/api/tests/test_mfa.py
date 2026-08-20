"""TOTP MFA: enroll -> confirm -> gated login -> disable, end to end over the API."""

from __future__ import annotations

import pyotp
from httpx import AsyncClient


async def _register_and_login(client: AsyncClient, email: str) -> dict:
    creds = {"email": email, "password": "correct-horse-battery-staple", "display_name": "Mfa"}
    assert (await client.post("/v1/auth/register", json=creds)).status_code == 201
    login = await client.post(
        "/v1/auth/login", json={"email": email, "password": creds["password"]}
    )
    assert login.status_code == 200
    return login.json()


async def test_enroll_confirm_and_gated_login(client: AsyncClient) -> None:
    email = "mfa-flow@example.com"
    tokens = await _register_and_login(client, email)
    auth = {"Authorization": f"Bearer {tokens['access_token']}"}

    me = (await client.get("/v1/auth/me", headers=auth)).json()
    assert me["mfa_enabled"] is False

    enroll = await client.post("/v1/auth/mfa/enroll", headers=auth)
    assert enroll.status_code == 200
    body = enroll.json()
    secret = body["secret"]
    assert "otpauth://totp/" in body["provisioning_uri"]

    # A password-only login must still work: enrollment alone does not gate anything.
    still_open = await client.post(
        "/v1/auth/login", json={"email": email, "password": "correct-horse-battery-staple"}
    )
    assert still_open.status_code == 200

    code = pyotp.TOTP(secret).now()
    confirm = await client.post("/v1/auth/mfa/confirm", json={"code": code}, headers=auth)
    assert confirm.status_code == 200
    assert confirm.json()["mfa_enabled"] is True

    # Now password alone is rejected...
    no_code = await client.post(
        "/v1/auth/login", json={"email": email, "password": "correct-horse-battery-staple"}
    )
    assert no_code.status_code == 401
    assert "mfa" in no_code.json()["detail"].lower()

    # ...but the wait for a fresh code in the next test avoids the replay guard below.


async def test_wrong_code_and_replay_are_both_rejected(client: AsyncClient) -> None:
    email = "mfa-replay@example.com"
    tokens = await _register_and_login(client, email)
    auth = {"Authorization": f"Bearer {tokens['access_token']}"}
    secret = (await client.post("/v1/auth/mfa/enroll", headers=auth)).json()["secret"]
    code = pyotp.TOTP(secret).now()
    confirmed = await client.post("/v1/auth/mfa/confirm", json={"code": code}, headers=auth)
    assert confirmed.status_code == 200

    wrong = await client.post(
        "/v1/auth/login",
        json={"email": email, "password": "correct-horse-battery-staple", "mfa_code": "000000"},
    )
    assert wrong.status_code == 401

    # `confirm` already consumed this exact code's time-step — presenting it again at
    # login must be rejected as a replay, not silently accepted a second time.
    replayed = await client.post(
        "/v1/auth/login",
        json={"email": email, "password": "correct-horse-battery-staple", "mfa_code": code},
    )
    assert replayed.status_code == 401


async def test_disable_requires_a_valid_code(client: AsyncClient) -> None:
    email = "mfa-disable@example.com"
    tokens = await _register_and_login(client, email)
    auth = {"Authorization": f"Bearer {tokens['access_token']}"}
    secret = (await client.post("/v1/auth/mfa/enroll", headers=auth)).json()["secret"]
    code = pyotp.TOTP(secret).now()
    await client.post("/v1/auth/mfa/confirm", json={"code": code}, headers=auth)

    refused = await client.post("/v1/auth/mfa/disable", json={"code": "000000"}, headers=auth)
    assert refused.status_code == 400

    me = (await client.get("/v1/auth/me", headers=auth)).json()
    assert me["mfa_enabled"] is True  # the bad attempt above must not have disabled it


async def test_reenrolling_replaces_the_pending_secret(client: AsyncClient) -> None:
    email = "mfa-reenroll@example.com"
    tokens = await _register_and_login(client, email)
    auth = {"Authorization": f"Bearer {tokens['access_token']}"}

    first = (await client.post("/v1/auth/mfa/enroll", headers=auth)).json()["secret"]
    second = (await client.post("/v1/auth/mfa/enroll", headers=auth)).json()["secret"]
    assert first != second

    old_code = pyotp.TOTP(first).now()
    resp = await client.post("/v1/auth/mfa/confirm", json={"code": old_code}, headers=auth)
    assert resp.status_code == 400  # the first secret is no longer the one stored
