from fastapi.testclient import TestClient
import app as app_module
from auditor import llm_analyst

client = TestClient(app_module.app)

def _setup_offline_env(tmp_path, monkeypatch):
    csv_path = tmp_path / "blocklist.csv"
    csv_path.write_text(
        "chain,address,label\n"
        "tron,TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL,compromised_multisig\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SANCTIONS_FEED_FILE", str(csv_path))
    app_module._snapshot_cache._store.clear()

    async def fake_snapshot(address: str, blocklist: dict, chain_hint: str | None = None) -> dict:
        chain = "tron" if address.startswith("T") else "evm"
        norm = address.lower() if chain == "evm" else address
        label = blocklist.get((chain, norm))
        return {
            "chain": chain,
            "address": norm,
            "sanctioned_or_known_scam": label is not None,
            "blocklist_label": label,
            "outbound_tx_count": 2,
            "total_tx_count": 4,
            "funded_by_mixer": False,
            "wallet_age_days": 120,
            "dust_attack_pattern": False,
            "deployed_unverified_drainer": False,
            "rapid_sweep_after_deposit": False,
            "unlimited_risky_approvals": 0,
            "eip7702_or_proxy_hijack": False,
            "sudden_dormancy_break": False,
        }

    async def fake_empty_transfers(address: str, limit: int = 50) -> list:
        return []

    monkeypatch.setattr(app_module, "fetch_multichain_snapshot", fake_snapshot)
    monkeypatch.setattr(app_module, "fetch_evm_transfers", fake_empty_transfers)

def test_audit_offline_without_llm_and_sha256_bundle(tmp_path, monkeypatch):
    _setup_offline_env(tmp_path, monkeypatch)

    resp = client.post(
        "/audit",
        json={
            "sender": "0x0000000000000000000000000000000000000001",
            "recipients": ["TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL"],
            "explain_with_ai": False,
            "hash_algorithm": "sha256",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["schema"] == "wallet-audit-evidence/v1"
    assert body["hash_algorithm"] == "sha256"
    assert len(body["integrity_digest"]) == 64

    verdict = body["verdict"]
    assert verdict["overall_action"] == "Block"
    assert verdict["summary_source"] == "deterministic_template"
    assert "Action: Block" in verdict["summary"]
    assert verdict["sender"]["action"] == "Proceed"
    assert verdict["recipients"][0]["action"] == "Block"

def test_audit_falls_back_when_llm_fails_and_supports_sha3_512(tmp_path, monkeypatch):
    _setup_offline_env(tmp_path, monkeypatch)

    async def broken_provider(profile, user_text, system_prompt=llm_analyst.SYSTEM_PROMPT):
        raise RuntimeError("connection refused")

    monkeypatch.setattr(llm_analyst, "call_profile", broken_provider)

    resp = client.post(
        "/audit",
        json={
            "sender": "0x0000000000000000000000000000000000000001",
            "explain_with_ai": True,
            "hash_algorithm": "sha3_512",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["hash_algorithm"] == "sha3_512"
    assert len(body["integrity_digest"]) == 128

    verdict = body["verdict"]
    assert verdict["summary_source"] == "deterministic_template"
    assert verdict["overall_action"] == "Proceed"
    assert any("LLM explanation unavailable" in w for w in verdict["warnings"])

def test_audit_rejects_seed_phrase_input(tmp_path, monkeypatch):
    _setup_offline_env(tmp_path, monkeypatch)
    sample_phrase = " ".join(["abandon"] * 12)

    resp = client.post("/audit", json={"sender": sample_phrase})
    assert resp.status_code == 422
    assert "recovery phrase" in resp.json()["detail"].lower()
