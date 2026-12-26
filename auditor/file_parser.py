from io import BytesIO
from pathlib import Path
import re
import xml.etree.ElementTree as ET
import zipfile

ADDRESS_PATTERNS = [
    re.compile(r"\br[rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz]{24,34}\b"),
    re.compile(r"\b0x[a-fA-F0-9]{40}\b"),
    re.compile(r"\bbc1[a-zA-HJ-NP-Z0-9]{25,62}\b"),
    re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b"),
    re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b"),
    re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b"),
]

SUPPORTED_EXTENSIONS = {".txt", ".csv", ".docx", ".xlsx", ".xls"}

def extract_addresses_from_text(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for token in re.split(r"[\s,;\"'()\[\]{}|]+", text):
        cleaned = token.strip()
        if not cleaned:
            continue
        if any(p.fullmatch(cleaned) for p in ADDRESS_PATTERNS):
            key = cleaned.lower() if cleaned.startswith("0x") else cleaned
            if key not in seen:
                seen.add(key)
                found.append(cleaned)
    return found

def _read_docx_text(raw: bytes) -> str:
    chunks: list[str] = []
    with zipfile.ZipFile(BytesIO(raw)) as archive:
        for name in archive.namelist():
            if name.startswith("word/") and name.endswith(".xml"):
                root = ET.fromstring(archive.read(name))
                chunks.extend(t.text for t in root.iter() if t.text)
    return "\n".join(chunks)

def _read_xlsx_text(raw: bytes) -> str:
    chunks: list[str] = []
    with zipfile.ZipFile(BytesIO(raw)) as archive:
        for name in archive.namelist():
            if name.startswith("xl/") and name.endswith(".xml"):
                root = ET.fromstring(archive.read(name))
                chunks.extend(t.text for t in root.iter() if t.text)
    return "\n".join(chunks)

def _read_xls_text(raw: bytes) -> str:
    try:
        import xlrd
    except ImportError as exc:
        raise ValueError("Legacy .xls support requires xlrd. Run: pip install xlrd") from exc

    book = xlrd.open_workbook(file_contents=raw)
    chunks: list[str] = []
    for sheet in book.sheets():
        for row_idx in range(sheet.nrows):
            for cell_val in sheet.row_values(row_idx):
                text = str(cell_val).strip()
                if text:
                    chunks.append(text)
    return "\n".join(chunks)

def extract_addresses_from_file(filename: str, raw: bytes) -> list[str]:
    ext = Path(filename or "").suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        allowed = ", ".join(sorted(SUPPORTED_EXTENSIONS))
        raise ValueError(f"Unsupported file type '{ext or 'unknown'}'. Upload one of: {allowed}")

    if ext in {".txt", ".csv"}:
        text = raw.decode("utf-8", errors="ignore")
    elif ext == ".docx":
        text = _read_docx_text(raw)
    elif ext == ".xlsx":
        text = _read_xlsx_text(raw)
    else:
        text = _read_xls_text(raw)

    addresses = extract_addresses_from_text(text)
    if not addresses:
        raise ValueError(f"No supported public wallet addresses found in '{filename}'.")
    return addresses
