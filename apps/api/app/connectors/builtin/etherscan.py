"""Ethereum wallet activity via Etherscan's free-tier API.

Key-gated, same ``ctx.api_key``-as-query-param pattern ``hunter.py``/``virustotal.py`` use
(Etherscan's API takes the key as a query parameter, not a header — the egress layer's
``_redact_url`` strips it from anything persisted or logged, same guarantee those two
connectors already rely on). Only proceeds for addresses matching ETH's ``0x`` + 40-hex
shape, mirroring ``btc_wallet.py``'s own address-format gate for the same reason: one
``EntityType.WALLET`` covers both chains, and each connector must reject the other chain's
shape itself rather than send a request the API can only ever fail.

On-chain balance data shares BTC's reliability (0.95): consensus chain state, not opinion.
"""

from __future__ import annotations

import re

from app.connectors.base import (
    Connector,
    ConnectorContext,
    ConnectorDescriptor,
    ConnectorError,
    ConnectorResult,
    ConnectorSkipped,
    EntityFinding,
)
from app.models.enums import EntityType, LegalClass, Method, SourceCategory

ETHERSCAN_URL = (
    "https://api.etherscan.io/api?module=account&action=balance"
    "&address={address}&tag=latest&apikey={api_key}"
)

_ETH_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")

#: Wei per Ether, for rendering a human-readable balance alongside the raw integer.
_WEI_PER_ETH = 10**18


class EtherscanConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="etherscan",
        name="Ethereum wallet activity (Etherscan)",
        category=SourceCategory.BLOCKCHAIN,
        upstream_family="etherscan",
        accepts=frozenset({EntityType.WALLET}),
        reliability=0.95,
        requires_key=True,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,  # free tier: 5 req/s cap, stay well under it
        docs_url="https://docs.etherscan.io/",
        description="On-chain ETH balance for a wallet address.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        if ctx.api_key is None:
            raise ConnectorSkipped("etherscan requires a workspace API key")
        if not _ETH_RE.match(entity_value):
            raise ConnectorSkipped(f"{entity_value!r} is not an Ethereum address")

        url = ETHERSCAN_URL.format(address=entity_value, api_key=ctx.api_key)
        try:
            payload, raw = await ctx.http.get_json(url)
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(f"Etherscan lookup for {entity_value} failed: {exc}") from exc

        if not isinstance(payload, dict):
            raise ConnectorError("Etherscan lookup returned an unexpected payload shape")

        # Etherscan reports API-level failures inside a 200 response body, not via HTTP status.
        if payload.get("status") != "1":
            message = payload.get("message") or payload.get("result") or "unknown error"
            if "invalid" in str(message).lower() or "rate limit" in str(message).lower():
                raise ConnectorError(f"Etherscan rejected the request: {message}")
            return ConnectorResult(
                raw=[raw], empty_reason=f"Etherscan had no balance for {entity_value}: {message}"
            )

        try:
            wei = int(payload.get("result", "0"))
        except (TypeError, ValueError):
            raise ConnectorError("Etherscan returned a non-numeric balance") from None

        result = ConnectorResult(raw=[raw])
        eth = wei / _WEI_PER_ETH
        result.stats = {"balance_wei": wei, "balance_eth": eth}

        if wei > 0:
            result.entities.append(
                EntityFinding(
                    type=EntityType.WALLET,
                    value=entity_value,
                    attributes={"balance_wei": wei, "balance_eth": eth},
                    method=Method.EXACT_MATCH,
                    confidence=0.95,
                    rationale=f"On-chain ETH balance confirmed: {eth:.6f} ETH",
                )
            )
        else:
            result.empty_reason = f"zero on-chain ETH balance for {entity_value}"
        return result
