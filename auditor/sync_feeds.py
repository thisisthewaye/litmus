import os
import httpx
from auditor.feeds import load_blocklist, normalize_address, save_blocklist

OFAC_RAW_BASE = (
    "https://githubusercontent.com"
    "0xB10C/ofac-sanctioned-digital-currency-addresses/lists"
)

DEFAULT_FEED_SOURCES: list[tuple[str, str, str]] = [
    ("evm", "ofac_sdn_eth", f"{OFAC_RAW_BASE}/sanctioned_addresses_ETH.txt"),
    ("evm", "ofac_sdn_arb", f"{OFAC_RAW_BASE}/sanctioned_addresses_ARB.txt"),
    ("evm", "ofac_sdn_bsc", f"{OFAC_RAW_BASE}/sanctioned_addresses_BSC.txt"),
    ("bitcoin", "ofac_sdn_xbt", f"{OFAC_RAW_BASE}/sanctioned_addresses_XBT.txt"),
    ("tron", "ofac_sdn_trx", f"{OFAC_RAW_BASE}/sanctioned_addresses_TRX.txt"),
    ("solana", "ofac_sdn_sol", f"{OFAC_RAW_BASE}/sanctioned_addresses_SOL.txt"),
]

def _extract_addresses(resp: httpx.Response) -> list[str]:
    content_type = resp.headers.get("content-type", "")
    if "json" in content_type or resp.text.lstrip().startswith("["):
        data = resp.json()
        if isinstance(data, list):
            return [str(item).strip() for item in data if isinstance(item, str) and item.strip()]
        return []
    return [
        line.strip()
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

    with httpx.Client(timeout=20.0, follow_redirects=True) as client:
        for chain, label, feed_url in _load_feed_sources():
            try:
                resp = client.get(feed_url)
                resp.raise_for_status()
            except httpx.HTTPError as exc:
                failed.append(f"{label}: {exc}")
                continue

            for raw_addr in _extract_addresses(resp):
                key = (chain, normalize_address(chain, raw_addr))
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
