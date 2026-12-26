from datetime import datetime, timezone
import hashlib
import html
import os
from pathlib import Path
import re
import sqlite3
import httpx

from auditor.feeds import load_blocklist, normalize_address
from auditor.sync_feeds import DEFAULT_FEED_SOURCES, SYNC_HEADERS

DEFAULT_DB_PATH = "data/threat_intel.db"

REASON_DESCRIPTIONS: dict[str, str] = {
    "ofac_sdn_eth": "Listed on the US Treasury OFAC SDN sanctions list (Ethereum).",
    "ofac_sdn_arb": "Listed on the US Treasury OFAC SDN sanctions list (Arbitrum).",
    "ofac_sdn_bsc": "Listed on the US Treasury OFAC SDN sanctions list (BNB Smart Chain).",
    "ofac_sdn_bnb": "Listed on the US Treasury OFAC SDN sanctions list (BNB).",
    "ofac_sdn_xbt": "Listed on the US Treasury OFAC SDN sanctions list (Bitcoin).",
    "ofac_sdn_trx": "Listed on the US Treasury OFAC SDN sanctions list (Tron).",
    "ofac_sdn_sol": "Listed on the US Treasury OFAC SDN sanctions list (Solana).",
    "ofac_sdn_xrp": "Listed on the US Treasury OFAC SDN sanctions list (XRP Ledger).",
    "fbi_tradertraitor_binance_2026": (
        "Named in the FBI TraderTraitor alert (Oct 31, 2026) linked to the Binance attack."
    ),
    "binance_hack_2026": "Added locally as linked to the 2026 Binance incident.",
    "compromised_wallet": "Added locally after reported unauthorized wallet control.",
    "custom_threat_feed": "Matched a custom threat-intelligence feed configured in .env.",
}

def describe_reason(reason_code: str) -> str:
    parts = [p.strip() for p in reason_code.split(";") if p.strip()]
    if not parts:
        return "Matched a configured threat-intelligence list."
    explained = [
        REASON_DESCRIPTIONS.get(p, p.replace("_", " ").capitalize() + ".")
        for p in parts
    ]
    return " ".join(dict.fromkeys(explained))

_XRP_B58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

BNB_BECH32_RE = re.compile(r"\bbnb1[0-9a-z]{38}\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
BTC_RE = re.compile(r"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
TRON_RE = re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")
XRP_RE = re.compile(r"\br[rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz]{24,34}\b")
SOL_RE = re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b")

def _b58_decode(addr: str, alphabet: str, zero_char: str) -> bytes | None:
    num = 0
    for ch in addr:
        idx = alphabet.find(ch)
        if idx < 0:
            return None
        num = num * 58 + idx
    pad = len(addr) - len(addr.lstrip(zero_char))
    return (b"\x00" * pad) + num.to_bytes((num.bit_length() + 7) // 8, "big")

def _valid_checksum_25(addr: str, alphabet: str, zero_char: str, prefix: int) -> bool:
    raw = _b58_decode(addr, alphabet, zero_char)
    if not raw or len(raw) != 25 or raw[0] != prefix:
        return False
    body, checksum = raw[:-4], raw[-4:]
    return hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] == checksum

def _valid_solana(addr: str) -> bool:
    raw = _b58_decode(addr, _B58, "1")
    return raw is not None and len(raw) == 32

def extract_typed_addresses(text: str, hint_chain: str = "multi") -> list[tuple[str, str]]:
    plain = html.unescape(re.sub(r"<[^>]+>", "\n", text))
    hint = hint_chain.strip().lower()
    results: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(chain: str, raw: str) -> None:
        norm = normalize_address(chain, raw)
        key = (chain, norm)
        if key not in seen:
            seen.add(key)
            results.append(key)

    for m in ETH_RE.findall(plain):
        add("evm", m)
    for m in BNB_BECH32_RE.findall(plain):
        add("evm", m)
    for m in BTC_RE.findall(plain):
        add("bitcoin", m)
    for m in TRON_RE.findall(plain):
        if _valid_checksum_25(m, _B58, "1", 0x41):
            add("tron", m)
    for m in XRP_RE.findall(plain):
        if _valid_checksum_25(m, _XRP_B58, "r", 0x00):
            add("xrpl", m)
    if hint in ("solana", "multi"):
        for m in SOL_RE.findall(plain):
            if m.startswith(("T", "r")):
                continue
            if _valid_solana(m):
                add("solana", m)
    return results

def init_db(db_path: str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15.0)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS flagged_addresses (
            chain TEXT NOT NULL,
            address TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'flagged',
            reason TEXT NOT NULL,
            reason_detail TEXT NOT NULL DEFAULT '',
            source_url TEXT NOT NULL,
            first_seen_utc TEXT NOT NULL,
            last_seen_utc TEXT NOT NULL,
            PRIMARY KEY (chain, address)
        )
        """
    )
    cols = {row[1] for row in conn.execute("PRAGMA table_info(flagged_addresses)").fetchall()}
    if "status" not in cols:
        conn.execute("ALTER TABLE flagged_addresses ADD COLUMN status TEXT NOT NULL DEFAULT 'flagged'")
    if "reason_detail" not in cols:
        conn.execute("ALTER TABLE flagged_addresses ADD COLUMN reason_detail TEXT NOT NULL DEFAULT ''")
    for chain, addr, reason in conn.execute(
        "SELECT chain, address, reason FROM flagged_addresses WHERE reason_detail = ''"
    ).fetchall():
        conn.execute(
            "UPDATE flagged_addresses SET reason_detail = ? WHERE chain = ? AND address = ?",
            (describe_reason(reason), chain, addr),
        )
    conn.commit()
    return conn

def upsert_addresses(
    rows: list[tuple[str, str, str, str]],
    db_path: str = DEFAULT_DB_PATH,
    status: str = "flagged",
) -> int:
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = init_db(db_path)
    added = 0
    try:
        for chain, raw_addr, reason, source_url in rows:
            norm = normalize_address(chain.lower(), raw_addr)
            cur = conn.execute(
                "SELECT reason FROM flagged_addresses WHERE chain = ? AND address = ?",
                (chain.lower(), norm),
            ).fetchone()
            if cur is None:
                conn.execute(
                    """
                    INSERT INTO flagged_addresses
                        (chain, address, status, reason, reason_detail, source_url, first_seen_utc, last_seen_utc)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        chain.lower(),
                        norm,
                        status,
                        reason,
                        describe_reason(reason),
                        source_url,
                        now_iso,
                        now_iso,
                    ),
                )
                added += 1
            else:
                merged_reasons = [r.strip() for r in cur[0].split(";") if r.strip()]
                if reason not in merged_reasons:
                    merged_reasons.append(reason)
                combined = "; ".join(merged_reasons)
                conn.execute(
                    """
                    UPDATE flagged_addresses
                    SET reason = ?, reason_detail = ?, last_seen_utc = ?
                    WHERE chain = ? AND address = ?
                    """,
                    (combined, describe_reason(combined), now_iso, chain.lower(), norm),
                )
        conn.commit()
    finally:
        conn.close()
    return added

def migrate_csv_into_db(
    csv_path: str = "data/blocklist.csv",
    db_path: str = DEFAULT_DB_PATH,
) -> int:
    existing = load_blocklist(csv_path)
    rows = [
        (chain, addr, label.split(" [", 1)[0].strip(), f"local_csv:{csv_path}")
        for (chain, addr), label in existing.items()
    ]
    return upsert_addresses(rows, db_path=db_path) if rows else 0

def load_intel_map(db_path: str = DEFAULT_DB_PATH) -> dict[tuple[str, str], dict]:
    conn = init_db(db_path)
    try:
        rows = conn.execute(
            """
            SELECT chain, address, status, reason, reason_detail, source_url, first_seen_utc
            FROM flagged_addresses
            WHERE status = 'flagged'
            """
        ).fetchall()
    finally:
        conn.close()
    return {
        (chain, addr): {
            "status": status,
            "reason": reason,
            "reason_detail": reason_detail or describe_reason(reason),
            "source_url": source_url,
            "first_seen_utc": first_seen,
        }
        for chain, addr, status, reason, reason_detail, source_url, first_seen in rows
    }

def _configured_urls() -> list[tuple[str, str, str]]:
    sources = list(DEFAULT_FEED_SOURCES)
    extra = os.getenv("THREAT_FEED_URLS", "").strip()
    if extra:
        for entry in extra.split(","):
            parts = [p.strip() for p in entry.split("|", 2)]
            if len(parts) == 3 and all(parts):
                sources.append((parts[0].lower(), parts[1], parts[2]))
            elif len(parts) == 1 and parts[0].startswith(("http://", "https://")):
                sources.append(("multi", "custom_threat_feed", parts[0]))
    return sources

def discover_and_store_feeds(db_path: str = DEFAULT_DB_PATH) -> dict:
    migrate_csv_into_db(os.getenv("SANCTIONS_FEED_FILE", "data/blocklist.csv"), db_path)
    total_added = 0
    failed: list[str] = []

    with httpx.Client(timeout=12.0, headers=SYNC_HEADERS, follow_redirects=True) as client:
        for chain_hint, reason, feed_url in _configured_urls():
            try:
                resp = client.get(feed_url)
                resp.raise_for_status()
            except httpx.HTTPError as exc:
                failed.append(f"{reason}: {exc}")
                continue

            extracted = extract_typed_addresses(resp.text, hint_chain=chain_hint)
            batch = [(c, a, reason, feed_url) for c, a in extracted]
            total_added += upsert_addresses(batch, db_path=db_path)

    total_tracked = len(load_intel_map(db_path))
    return {"added": total_added, "total": total_tracked, "failed": failed}

if __name__ == "__main__":
    stats = discover_and_store_feeds()
    print(f"New addresses added: {stats['added']} | Total active in DB: {stats['total']}")
    if stats["failed"]:
        print("Skipped:", "; ".join(stats["failed"]))
