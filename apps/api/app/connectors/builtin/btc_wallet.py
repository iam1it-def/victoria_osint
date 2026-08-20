"""Bitcoin wallet activity via blockchain.info's free public REST API.

Blockchain data is a public, cryptographically-verifiable ledger — the highest-confidence
kind of source this platform ever sees (0.95, on par with CT logs), since a balance or
transaction count is not blockchain.info's opinion, it is a re-statement of consensus chain
state anyone could verify independently. Free, keyless, GET.

Only proceeds for addresses that look like Bitcoin's own formats (base58 P2PKH/P2SH or
bech32) — ``normalize.py``'s ``_norm_wallet`` accepts both BTC and ETH shapes under one
``EntityType.WALLET``, so this connector must reject ETH addresses itself rather than
sending a P2PKH-shaped API 42-hex-char request that would only ever 404.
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

BTC_RAWADDR_URL = "https://blockchain.info/rawaddr/{address}?limit=0"

_BTC_RE = re.compile(r"^(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")


class BtcWalletConnector(Connector):
    descriptor = ConnectorDescriptor(
        id="btc_wallet",
        name="Bitcoin wallet activity (blockchain.info)",
        category=SourceCategory.BLOCKCHAIN,
        upstream_family="blockchain_info",
        accepts=frozenset({EntityType.WALLET}),
        reliability=0.95,
        requires_key=False,
        legal_class=LegalClass.PASSIVE,
        rate_limit_per_second=1.0,
        docs_url="https://www.blockchain.com/explorer/api/blockchain_api",
        description="Balance, transaction count and first/last activity for a BTC address.",
    )

    async def collect(self, ctx: ConnectorContext, entity_value: str) -> ConnectorResult:
        if not _BTC_RE.match(entity_value):
            raise ConnectorSkipped(f"{entity_value!r} is not a Bitcoin address")

        url = BTC_RAWADDR_URL.format(address=entity_value)
        try:
            payload, raw = await ctx.http.get_json(url)
        except ConnectorError as exc:
            if "404" in str(exc):
                return ConnectorResult(empty_reason=f"no chain activity for {entity_value}")
            raise
        except Exception as exc:  # noqa: BLE001 - normalised into a recoverable error
            raise ConnectorError(
                f"blockchain.info lookup for {entity_value} failed: {exc}"
            ) from exc

        if not isinstance(payload, dict):
            raise ConnectorError("blockchain.info lookup returned an unexpected payload shape")

        result = ConnectorResult(raw=[raw])
        n_tx = payload.get("n_tx", 0)
        total_received = payload.get("total_received", 0)
        total_sent = payload.get("total_sent", 0)
        balance = payload.get("final_balance", 0)

        txs = payload.get("txs") or []
        timestamps = sorted(t.get("time") for t in txs if isinstance(t, dict) and t.get("time"))

        result.stats = {
            "n_tx": n_tx,
            "total_received_satoshi": total_received,
            "total_sent_satoshi": total_sent,
            "final_balance_satoshi": balance,
            "first_seen_unix": timestamps[0] if timestamps else None,
            "last_seen_unix": timestamps[-1] if timestamps else None,
        }

        if n_tx:
            result.entities.append(
                EntityFinding(
                    type=EntityType.WALLET,
                    value=entity_value,
                    attributes={
                        "n_tx": n_tx,
                        "final_balance_satoshi": balance,
                    },
                    method=Method.EXACT_MATCH,
                    confidence=0.95,
                    rationale=f"On-chain activity confirmed: {n_tx} transaction(s) observed",
                )
            )
        else:
            result.empty_reason = f"no on-chain transactions for {entity_value}"
        return result
