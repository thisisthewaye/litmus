import asyncio
from datetime import datetime
import os
import httpx
from auditor.history import NormalizedTransfer

EVM_TX_HOSTS = [
    "https://" + "eth" + ".blockscout.com",
]

EVM_RPC_HOSTS = [
    "https://" + "eth" + ".merkle.io",
    "https://" + "1rpc" + ".io/eth",
    "https://" + "ethereum-rpc" + ".publicnode.com",
]

BTC_API_HOSTS = [
    "https://" + "mempool" + ".space/api",
    "https://" + "blockstream" + ".info/api",
]

SOL_RPC_HOSTS = [
    "https://" + "api.mainnet-beta" + ".solana.com",
    "https://" + "solana-rpc" + ".publicnode.com",
]

TRON_API_HOSTS = [
    "https://" + "api" + ".trongrid.io",
]

BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) litmus-auditor/0.3",
    "Accept": "application/json",
}

def _require_json(resp: httpx.Response, label: str) -> dict | list:
    ct = (resp.headers.get("content-type") or "").lower()
    body = resp.text.strip()
    if "json" not in ct and not body.startswith(("{", "[")):
        raise RuntimeError(f"{label} returned non-JSON content ({ct or 'unknown'})")
    return resp.json()

async def fetch_evm_transfers(address: str, limit: int = 50) -> list[NormalizedTransfer]:
    addr = address.lower()
    api_key = os.getenv("EXPLORER_API_KEY", "").strip()
    async with httpx.AsyncClient(timeout=12.0, headers=BROWSER_HEADERS, follow_redirects=True) as client:
        if api_key:
            base = os.getenv("EVM_EXPLORER_API_URL", "https://" + "api" + ".etherscan.io/v2/api")
            resp = await client.get(
                base,
                params={
                    "chainid": os.getenv("EVM_CHAIN_ID", "1"),
                    "module": "account",
                    "action": "txlist",
                    "address": addr,
                    "page": 1,
                    "offset": limit,
                    "sort": "desc",
                    "apikey": api_key,
                },
            )
            resp.raise_for_status()
            data = _require_json(resp, "Etherscan API")
            rows = data.get("result", []) if isinstance(data, dict) else []
            if not isinstance(rows, list):
                raise RuntimeError(str(rows))
            out: list[NormalizedTransfer] = []
            for row in rows[:limit]:
                sender = (row.get("from") or "").lower()
                recipient = (row.get("to") or "").lower()
                is_out = sender == addr
                out.append(
                    NormalizedTransfer(
                        tx_hash=str(row.get("hash", "")),
                        timestamp=int(row.get("timeStamp", 0)),
                        direction="out" if is_out else "in",
                        counterparty=recipient if is_out else sender,
                        value=int(row.get("value", 0)) / 1e18,
                    )
                )
            return out

        last_err: Exception | None = None
        for base in EVM_TX_HOSTS:
            try:
                resp = await client.get(f"{base}/api/v2/addresses/{addr}/transactions")
                resp.raise_for_status()
                payload = _require_json(resp, base)
                items = payload.get("items", []) if isinstance(payload, dict) else []
                out = []
                for item in items[:limit]:
                    sender = ((item.get("from") or {}).get("hash") or "").lower()
                    recipient = ((item.get("to") or {}).get("hash") or "").lower()
                    raw_ts = item.get("timestamp") or ""
                    ts = (
                        int(datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).timestamp())
                        if raw_ts
                        else 0
                    )
                    is_out = sender == addr
                    out.append(
                        NormalizedTransfer(
                            tx_hash=str(item.get("hash", "")),
                            timestamp=ts,
                            direction="out" if is_out else "in",
                            counterparty=recipient if is_out else sender,
                            value=float(item.get("value") or 0) / 1e18,
                        )
                    )
                return out
            except Exception as exc:
                last_err = exc
        for base in EVM_TX_HOSTS:
            try:
                resp = await client.get(
                    f"{base}/api",
                    params={
                        "module": "account",
                        "action": "txlist",
                        "address": addr,
                        "page": 1,
                        "offset": limit,
                        "sort": "desc",
                    },
                )
                resp.raise_for_status()
                payload = _require_json(resp, base)
                rows = payload.get("result", []) if isinstance(payload, dict) else []
                if isinstance(rows, list):
                    return [
                        NormalizedTransfer(
                            tx_hash=str(r.get("hash", "")),
                            timestamp=int(r.get("timeStamp") or 0),
                            direction="out" if (r.get("from") or "").lower() == addr else "in",
                            counterparty=(r.get("to") or "").lower()
                            if (r.get("from") or "").lower() == addr
                            else (r.get("from") or "").lower(),
                            value=float(r.get("value") or 0) / 1e18,
                        )
                        for r in rows[:limit]
                    ]
            except Exception as exc:
                last_err = exc
        raise RuntimeError(f"All EVM history endpoints failed: {last_err}")

async def fetch_evm_token_sweeps(address: str, window_seconds: int = 300) -> bool:
    addr = address.lower()
    base = EVM_TX_HOSTS[0]
    async with httpx.AsyncClient(timeout=10.0, headers=BROWSER_HEADERS, follow_redirects=True) as client:
        resp = await client.get(f"{base}/api/v2/addresses/{addr}/token-transfers")
        if resp.status_code != 200:
            return False
        payload = _require_json(resp, base)
        items = payload.get("items", []) if isinstance(payload, dict) else []

    outbound: list[tuple[int, str]] = []
    for item in items[:40]:
        sender = ((item.get("from") or {}).get("hash") or "").lower()
        recipient = ((item.get("to") or {}).get("hash") or "").lower()
        raw_ts = item.get("timestamp") or ""
        if sender == addr and recipient and raw_ts:
            ts = int(datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).timestamp())
            outbound.append((ts, recipient))

    for (t1, d1), (t2, d2) in zip(outbound, outbound[1:]):
        if d1 == d2 and abs(t1 - t2) <= window_seconds:
            return True
    return False

async def fetch_evm_eip7702(address: str, trusted_delegates: set[str] | None = None) -> dict:
    trusted = {d.lower() for d in (trusted_delegates or set())}
    last_err: Exception | None = None

    async with httpx.AsyncClient(timeout=10.0, headers=BROWSER_HEADERS, follow_redirects=True) as client:
        for rpc in EVM_RPC_HOSTS:
            try:
                resp = await client.post(
                    rpc,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "eth_getCode",
                        "params": [address.lower(), "latest"],
                    },
                )
                resp.raise_for_status()
                data = _require_json(resp, rpc)
                code = str((data.get("result") if isinstance(data, dict) else "0x") or "0x").lower()
                if code.startswith("0xef0100") and len(code) >= 48:
                    delegate = "0x" + code[8:48]
                    return {
                        "has_eip7702": True,
                        "delegate_address": delegate,
                        "eip7702_or_proxy_hijack": delegate not in trusted,
                    }
                return {
                    "has_eip7702": False,
                    "delegate_address": None,
                    "eip7702_or_proxy_hijack": False,
                }
            except Exception as exc:
                last_err = exc
    raise RuntimeError(f"All EVM RPC endpoints failed: {last_err}")

async def fetch_btc_transfers(address: str, limit: int = 25) -> list[NormalizedTransfer]:
    last_err: Exception | None = None
    async with httpx.AsyncClient(timeout=12.0, headers=BROWSER_HEADERS, follow_redirects=True) as client:
        for base in BTC_API_HOSTS:
            try:
                resp = await client.get(f"{base}/address/{address}/txs")
                resp.raise_for_status()
                raw_txs = _require_json(resp, base)
                if not isinstance(raw_txs, list):
                    raise RuntimeError("Unexpected Bitcoin response shape")
                out: list[NormalizedTransfer] = []
                for tx in raw_txs[:limit]:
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
                            tx_hash=str(tx.get("txid", "")),
                            timestamp=ts,
                            direction="out" if is_out else "in",
                            counterparty=cp,
                            value=sats / 1e8,
                        )
                    )
                return out
            except Exception as exc:
                last_err = exc
    raise RuntimeError(f"All Bitcoin API endpoints failed: {last_err}")

async def fetch_tron_transfers(address: str, limit: int = 30) -> list[NormalizedTransfer]:
    headers = (
        {"TRON-PRO-API-KEY": os.environ["TRON_API_KEY"].strip()}
        if os.getenv("TRON_API_KEY", "").strip()
        else {}
    )
    last_err: Exception | None = None
    async with httpx.AsyncClient(timeout=12.0, headers=headers, follow_redirects=True) as client:
        for base in TRON_API_HOSTS:
            try:
                resp = await client.get(
                    f"{base}/v1/accounts/{address}/transactions",
                    params={"limit": limit},
                )
                resp.raise_for_status()
                payload = _require_json(resp, base)
                rows = payload.get("data", []) if isinstance(payload, dict) else []
                out: list[NormalizedTransfer] = []
                for row in rows:
                    ts = int(row.get("block_timestamp", 0)) // 1000
                    contracts = (row.get("raw_data") or {}).get("contract") or []
                    if not contracts:
                        continue
                    val = ((contracts[0].get("parameter") or {}).get("value")) or {}
                    owner = str(val.get("owner_address", ""))
                    to_addr = str(val.get("to_address", ""))
                    is_out = owner.lower() == address.lower()
                    out.append(
                        NormalizedTransfer(
                            tx_hash=str(row.get("txID", "")),
                            timestamp=ts,
                            direction="out" if is_out else "in",
                            counterparty=to_addr if is_out else owner,
                            value=float(val.get("amount", 0)) / 1e6,
                        )
                    )
                return out
            except Exception as exc:
                last_err = exc
    raise RuntimeError(f"All Tron API endpoints failed: {last_err}")

async def fetch_solana_transfers(address: str, limit: int = 25) -> list[NormalizedTransfer]:
    last_err: Exception | None = None
    async with httpx.AsyncClient(timeout=12.0, headers=BROWSER_HEADERS, follow_redirects=True) as client:
        for rpc in SOL_RPC_HOSTS:
            for attempt in range(2):
                try:
                    resp = await client.post(
                        rpc,
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "getSignaturesForAddress",
                            "params": [address, {"limit": limit}],
                        },
                    )
                    if resp.status_code == 429 and attempt == 0:
                        await asyncio.sleep(1.5)
                        continue
                    resp.raise_for_status()
                    payload = _require_json(resp, rpc)
                    rows = payload.get("result") if isinstance(payload, dict) else None
                    if not isinstance(rows, list):
                        raise RuntimeError(str(payload))
                    return [
                        NormalizedTransfer(
                            tx_hash=str(r.get("signature", "")),
                            timestamp=int(r.get("blockTime") or 0),
                            direction="out",
                            counterparty="",
                            value=0.0,
                        )
                        for r in rows
                        if isinstance(r, dict)
                    ]
                except Exception as exc:
                    last_err = exc
                    break
    raise RuntimeError(f"All Solana RPC endpoints failed: {last_err}")


XRPL_RPC_HOSTS = [
    "https://" + "s1" + ".ripple.com:51234",
    "https://" + "xrplcluster" + ".com",
]

async def fetch_xrpl_transfers(address: str, limit: int = 30) -> list[NormalizedTransfer]:
    env_xrpl = os.getenv("XRPL_RPC_URL", "").strip()
    candidates = ([env_xrpl] if env_xrpl else []) + XRPL_RPC_HOSTS
    ripple_epoch_offset = 946684800
    last_err: Exception | None = None

    async with httpx.AsyncClient(timeout=12.0, headers=BROWSER_HEADERS, follow_redirects=True) as client:
        for rpc in candidates:
            try:
                resp = await client.post(
                    rpc,
                    json={
                        "method": "account_tx",
                        "params": [{"account": address, "limit": limit, "forward": False}],
                    },
                )
                resp.raise_for_status()
                payload = _require_json(resp, rpc)
                result = payload.get("result", {}) if isinstance(payload, dict) else {}
                if result.get("status") == "error":
                    raise RuntimeError(str(result.get("error_message") or result.get("error")))
                txs = result.get("transactions") or []
                out: list[NormalizedTransfer] = []
                for entry in txs:
                    tx = entry.get("tx") or entry.get("tx_json") or {}
                    meta = entry.get("meta") or {}
                    if tx.get("TransactionType") != "Payment":
                        continue
                    sender = str(tx.get("Account") or "")
                    dest = str(tx.get("Destination") or "")
                    raw_amt = meta.get("delivered_amount", tx.get("Amount", 0))
                    if isinstance(raw_amt, (str, int)):
                        xrp_val = float(raw_amt) / 1_000_000.0
                    elif isinstance(raw_amt, dict):
                        xrp_val = float(raw_amt.get("value") or 0.0)
                    else:
                        xrp_val = 0.0
                    raw_date = int(tx.get("date") or 0)
                    ts = raw_date + ripple_epoch_offset if raw_date > 0 else 0
                    is_out = sender == address
                    out.append(
                        NormalizedTransfer(
                            tx_hash=str(tx.get("hash") or entry.get("hash") or ""),
                            timestamp=ts,
                            direction="out" if is_out else "in",
                            counterparty=dest if is_out else sender,
                            value=xrp_val,
                        )
                    )
                return out
            except Exception as exc:
                last_err = exc
    raise RuntimeError(f"All XRP Ledger RPC endpoints failed: {last_err}")
