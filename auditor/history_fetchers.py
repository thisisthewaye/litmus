import os
import httpx
from auditor.history import NormalizedTransfer

async def fetch_evm_transfers(address: str, limit: int = 50) -> list[NormalizedTransfer]:
    addr = address.lower()
    base = os.getenv("EVM_EXPLORER_API_URL", "https://etherscan.io")
    params = {
        "chainid": os.getenv("EVM_CHAIN_ID", "1"),
        "module": "account",
        "action": "txlist",
        "address": addr,
        "page": 1,
        "offset": limit,
        "sort": "desc",
        "apikey": os.getenv("EXPLORER_API_KEY", ""),
    }
    async with httpx.AsyncClient(timeout=12.0) as client:
        resp = await client.get(base, params=params)
        resp.raise_for_status()
        rows = resp.json().get("result", [])
    if not isinstance(rows, list):
        return []

    out: list[NormalizedTransfer] = []
    for row in rows:
        sender = (row.get("from") or "").lower()
        recipient = (row.get("to") or "").lower()
        is_out = sender == addr
        out.append(
            NormalizedTransfer(
                tx_hash=row.get("hash", ""),
                timestamp=int(row.get("timeStamp", 0)),
                direction="out" if is_out else "in",
                counterparty=recipient if is_out else sender,
                value=int(row.get("value", 0)) / 1e18,
            )
        )
    return out

async def fetch_btc_transfers(address: str, limit: int = 25) -> list[NormalizedTransfer]:
    base = os.getenv("BTC_API_URL", "https://mempool.space").rstrip("/")
    async with httpx.AsyncClient(timeout=12.0) as client:
        resp = await client.get(f"{base}/address/{address}/txs")
        resp.raise_for_status()
        txs = resp.json()[:limit]

    out: list[NormalizedTransfer] = []
    for tx in txs:
        ts = int((tx.get("status") or {}).get("block_time") or 0)
        vin_addrs = {
            (v.get("prevout") or {}).get("scriptpubkey_address", "")
            for v in tx.get("vin", [])
        }
        is_out = address in vin_addrs
        vouts = tx.get("vout", [])
        if is_out:
            others = [v for v in vouts if v.get("scriptpubkey_address") != address]
            cp = others[0].get("scriptpubkey_address", "") if others else ""
            sats = sum(int(v.get("value", 0)) for v in others)
        else:
            mine = [v for v in vouts if v.get("scriptpubkey_address") == address]
            cp = next((a for a in vin_addrs if a and a != address), "")
            sats = sum(int(v.get("value", 0)) for v in mine)

        out.append(
            NormalizedTransfer(
                tx_hash=tx.get("txid", ""),
                timestamp=ts,
                direction="out" if is_out else "in",
                counterparty=cp,
                value=sats / 1e8,
            )
        )
    return out
