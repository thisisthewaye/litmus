import csv
from pathlib import Path

def normalize_address(chain: str, address: str) -> str:
    cleaned = address.strip()
    if chain == "evm":
        return cleaned.lower()
    return cleaned

def load_blocklist(path_str: str) -> dict[tuple[str, str], str]:
    path = Path(path_str)
    if not path.exists():
        return {}
    entries: dict[tuple[str, str], str] = {}
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            chain = row["chain"].strip().lower()
            addr = normalize_address(chain, row["address"])
            if chain and addr:
                entries[(chain, addr)] = row.get("label", "flagged").strip()
    return entries

def save_blocklist(path_str: str, entries: dict[tuple[str, str], str]) -> None:
    path = Path(path_str)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["chain", "address", "label"])
        writer.writeheader()
        for (chain, addr), label in sorted(entries.items()):
            writer.writerow({"chain": chain, "address": addr, "label": label})
