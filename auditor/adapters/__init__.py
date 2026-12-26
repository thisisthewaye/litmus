import hashlib
import os
import re
import httpx
from auditor.feeds import normalize_address

EVM_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
BTC_RE = re.compile(r"^(bc1[a-zA-HJ-NP-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")
SOL_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
TRON_RE = re.compile(r"^T[1-9A-HJ-NP-Za-km-z]{33}$")

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def _is_valid_solana_pubkey(addr: str) -> bool:
    num = 0
    for ch in addr:
        idx = _B58.find(ch)
        if idx < 0:
            return False
        num = num * 58 + idx
    pad = len(addr) - len(addr.lstrip("1"))
    raw = (b"\x00" * pad) + num.to_bytes((num.bit_length() + 7) // 8, "big")
    return len(raw) == 32


XRP_RE = re.compile(r"^r[rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz]{24,34}$")
_XRP_B58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"

def _is_valid_xrpl_address(addr: str) -> bool:
    if not XRP_RE.match(addr):
        return False
    num = 0
    for ch in addr:
        idx = _XRP_B58.find(ch)
        if idx < 0:
            return False
        num = num * 58 + idx
    pad = len(addr) - len(addr.lstrip("r"))
    raw = (b"\x00" * pad) + num.to_bytes((num.bit_length() + 7) // 8, "big")
    if len(raw) != 25 or raw[0] != 0x00:
        return False
    body, checksum = raw[:-4], raw[-4:]
    return hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] == checksum

def detect_chain(address: str, hint: str | None = None) -> str:
    if hint:
        return hint.strip().lower()
    addr = address.strip()
    if XRP_RE.match(addr) and _is_valid_xrpl_address(addr):
        return "xrpl"
    if EVM_RE.match(addr):
        return "evm"
    if BTC_RE.match(addr):
        return "bitcoin"
    if TRON_RE.match(addr):
        return "tron"
    if SOL_RE.match(addr) and _is_valid_solana_pubkey(addr):
        return "solana"
    raise ValueError(f"Unsupported or invalid wallet address: {address}")

async def _fetch_live_counts(chain: str, addr: str) -> tuple[int, int]:
    async with httpx.AsyncClient(timeout=10.0) as client:
        if chain == "evm":
            rpc = os.getenv("EVM_RPC_URL", "http://127.0.0.1:8545")
            resp = await client.post(
                rpc,
                json={"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionCount", "params": [addr, "latest"]},
            )
            resp.raise_for_status()
            outbound = int(resp.json().get("result", "0x0"), 16)
            return outbound, outbound

        if chain == "solana":
            rpc = os.getenv("SOLANA_RPC_URL", "https://solana.com")
            resp = await client.post(
                rpc,
                json={"jsonrpc": "2.0", "id": 1, "method": "getSignaturesForAddress", "params": [addr, {"limit": 50}]},
            )
            resp.raise_for_status()
            sigs = resp.json().get("result", [])
            return len(sigs), len(sigs)

        if chain == "bitcoin":
            base = os.getenv("BTC_API_URL", "https://mempool.space").rstrip("/")
            resp = await client.get(f"{base}/address/{addr}")
            resp.raise_for_status()
            stats = resp.json().get("chain_stats", {})
            return int(stats.get("spent_txo_count", 0)), int(stats.get("tx_count", 0))

        return 0, 0

async def fetch_multichain_snapshot(
    address: str,
    blocklist: dict[tuple[str, str], str],
    chain_hint: str | None = None,
) -> dict:
    chain = detect_chain(address, chain_hint)
    norm = normalize_address(chain, address)
    try:
        outbound_count, total_count = await _fetch_live_counts(chain, norm)
    except Exception:
        outbound_count, total_count = 0, 0
    block_label = blocklist.get((chain, norm))

    return {
        "chain": chain,
        "address": norm,
        "sanctioned_or_known_scam": block_label is not None,
        "blocklist_label": block_label,
        "outbound_tx_count": outbound_count,
        "total_tx_count": total_count,
        "funded_by_mixer": False,
        "wallet_age_days": 999,
        "dust_attack_pattern": False,
        "deployed_unverified_drainer": False,
        "rapid_sweep_after_deposit": False,
        "unlimited_risky_approvals": 0,
        "eip7702_or_proxy_hijack": False,
        "sudden_dormancy_break": False,
    }

