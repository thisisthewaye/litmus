import re

HEX_KEY_RE = re.compile(r"^(0x)?[a-fA-F0-9]{64}$")
WORD_RE = re.compile(r"^[a-z]+$")
VALID_PHRASE_LENGTHS = {12, 15, 18, 21, 24}

def assert_public_address_only(raw_input: str) -> str:
    cleaned = raw_input.strip()
    words = cleaned.lower().split()
    if len(words) in VALID_PHRASE_LENGTHS and all(WORD_RE.match(w) for w in words):
        raise ValueError(
            "Input looks like a secret recovery phrase. Submit public wallet addresses only."
        )
    if HEX_KEY_RE.match(cleaned):
        raise ValueError(
            "Input looks like a 32-byte private key or transaction hash. Submit a public address only."
        )
    return cleaned
