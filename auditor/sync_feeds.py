import html
import os
import re
import httpx
from auditor.feeds import load_blocklist, normalize_address, save_blocklist

OFAC_RAW_BASE = (
    "https://githubusercontent.com"
    "0xB10C/ofac-sanctioned-digital-currency-addresses/lists"
)

FBI_BINANCE_2026_URL = (
    "https://www.fbi.gov/investigate/cyber/alerts/2026/"
    "north-korea-responsible-for-6-billion-binance-attack"
)

DEFAULT_FEED_SOURCES: list[tuple[str, str, str]] = [
    ("evm", "ofac_sdn_eth", f"{OFAC_RAW_BASE}/sanctioned_addresses_ETH.txt"),
    ("evm", "ofac_sdn_arb", f"{OFAC_RAW_BASE}/sanctioned_addresses_ARB.txt"),
    ("evm", "ofac_sdn_bsc", f"{OFAC_RAW_BASE}/sanctioned_addresses_BSC.txt"),
    ("bitcoin", "ofac_sdn_xbt", f"{OFAC_RAW_BASE}/sanctioned_addresses_XBT.txt"),
    ("tron", "ofac_sdn_trx", f"{OFAC_RAW_BASE}/sanctioned_addresses_TRX.txt"),
    ("solana", "ofac_sdn_sol", f"{OFAC_RAW_BASE}/sanctioned_addresses_SOL.txt"),
    ("xrpl", "ofac_sdn_xrp", f"{OFAC_RAW_BASE}/sanctioned_addresses_XRP.txt"),
    ("multi", "fbi_tradertraitor_binance_2026", FBI_BINANCE_2026_URL),
]

ETH_ADDR_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
BTC_ADDR_RE = re.compile(r"\bbc1[a-zA-HJ-NP-Z0-9]{25,62}\b")
SOL_ADDR_RE = re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b")

SYNC_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) litmus-auditor/0.3",
    "Accept": "text/html,application/json,text/plain;q=0.9,*/*;q=0.8",
}

def _extract_multichain_html(page_html: str) -> list[tuple[str, str]]:
    plain = html.unescape(re.sub(r"<[^>]+>", "\n", page_html))
    found: list[tuple[str, str]] = []
    section: str | None = None

    for raw_line in plain.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        if low == "eth addresses":
            section = "evm"
            continue
        if low == "btc addresses":
            section = "bitcoin"
            continue
        if low == "sol addresses":
            section = "solana"
            continue

        if section == "evm":
            for addr in ETH_ADDR_RE.findall(line):
                found.append(("evm", addr))
        elif section == "bitcoin":
            for addr in BTC_ADDR_RE.findall(line):
                found.append(("bitcoin", addr))
        elif section == "solana":
            for addr in SOL_ADDR_RE.findall(line):
                found.append(("solana", addr))
            section = None
    return found

def _extract_addresses(chain: str, resp: httpx.Response) -> list[tuple[str, str]]:
    if chain == "multi":
        return _extract_multichain_html(resp.text)

    content_type = resp.headers.get("content-type", "")
    if "json" in content_type or resp.text.lstrip().startswith("["):
        data = resp.json()
        if isinstance(data, list):
            return [
                (chain, str(item).strip())
                for item in data
                if isinstance(item, str) and item.strip()
            ]
        return []
    return [
        (chain, line.strip())
        for line in resp.text.splitlines()
        if line.strip() and not line.startswith("#")
    ]

def _load_feed_sources() -> list[tuple[str, str, str]]:
    sources = list(DEFAULT_FEED_SOURCES)
    raw_extra = os.getenv("PUBLIC_FEED_SOURCES", "").strip()
    if raw_extra:
        for item in raw_extra.split(","):
            parts = [p.strip() for p in item.split("|", 2)]
            if len(parts) == 3 and all(parts):
                sources.append((parts[0].lower(), parts[1], parts[2]))
    return sources

def sync_configured_feeds(target_csv: str = "data/blocklist.csv") -> dict[str, int | list[str]]:
    entries = load_blocklist(target_csv)
    added = 0
    failed: list[str] = []

    with httpx.Client(timeout=12.0, headers=SYNC_HEADERS, follow_redirects=True) as client:
        for chain, label, feed_url in _load_feed_sources():
            try:
                resp = client.get(feed_url)
                resp.raise_for_status()
            except httpx.HTTPError as exc:
                failed.append(f"{label}: {exc}")
                continue

            for item_chain, raw_addr in _extract_addresses(chain, resp):
                key = (item_chain, normalize_address(item_chain, raw_addr))
                if key not in entries:
                    entries[key] = label
                    added += 1

    save_blocklist(target_csv, entries)
    return {"added": added, "total": len(entries), "failed": failed}

if __name__ == "__main__":
    stats = sync_configured_feeds()
    print(f"Added {stats['added']} new addresses (total tracked: {stats['total']}).")
    if stats["failed"]:
        print("Skipped feeds:", "; ".join(stats["failed"]))
