from datetime import datetime, timezone
import hashlib
import json

SUPPORTED_ALGORITHMS = {"sha256", "sha3_256", "sha3_512"}

def hash_payload(raw_bytes: bytes, algorithm: str = "sha256") -> str:
    algo = algorithm.strip().lower().replace("-", "_")
    if algo not in SUPPORTED_ALGORITHMS:
        raise ValueError(
            f"Unsupported hash algorithm '{algorithm}'. Choose from: {sorted(SUPPORTED_ALGORITHMS)}"
        )
    return hashlib.new(algo, raw_bytes).hexdigest()

def build_evidence_bundle(
    audit_result: dict,
    rules_version: str = "0.3.0",
    algorithm: str = "sha256",
) -> dict:
    canonical = json.dumps(audit_result, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hash_payload(canonical, algorithm=algorithm)
    return {
        "schema": "wallet-audit-evidence/v1",
        "rules_version": rules_version,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "hash_algorithm": algorithm.strip().lower().replace("-", "_"),
        "integrity_digest": digest,
        "verdict": audit_result,
    }
