import httpx
from auditor.adapters import detect_chain
from auditor.heuristics import evaluate_recipient, evaluate_sender
from auditor.sync_feeds import sync_configured_feeds

def test_detect_chain_families():
    assert detect_chain("0x000000000000000000000000000000000000dead") == "evm"
    assert detect_chain("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4") == "bitcoin"
    assert detect_chain("TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL") == "tron"
    assert detect_chain("11111111111111111111111111111111") == "solana"

def test_sender_burner_and_mixer_flags_high():
    verdict = evaluate_sender({
        "chain": "evm",
        "address": "0x0000000000000000000000000000000000000001",
        "funded_by_mixer": True,
        "wallet_age_days": 1,
        "outbound_tx_count": 25,
    })
    assert verdict.score == 65
    assert verdict.tier == "high"
    assert verdict.role == "sender"

def test_recipient_solana_delegate_flags_high():
    verdict = evaluate_recipient({
        "chain": "solana",
        "address": "11111111111111111111111111111111",
        "solana_unknown_token_delegates": 2,
    })
    assert verdict.score == 50
    assert verdict.tier == "high"
    assert [f.code for f in verdict.findings] == ["SOLANA_TOKEN_DELEGATE"]

def test_recipient_tron_multisig_takeover_flags_critical():
    verdict = evaluate_recipient({
        "chain": "tron",
        "address": "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
        "tron_multisig_owner_replaced": True,
    })
    assert verdict.score == 70
    assert verdict.tier == "critical"
    assert [f.code for f in verdict.findings] == ["TRON_MULTISIG_TAKEOVER"]

def test_sync_configured_feeds_offline_dedup(tmp_path, monkeypatch):
    fake_payloads = {
        "ofac_sdn_eth": "0xDeaD000000000000000000000000000000000001\n",
        "ofac_sdn_arb": "0xdead000000000000000000000000000000000001\n",
        "ofac_sdn_trx": "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL\n",
    }

    def fake_get(self, url, *args, **kwargs):
        for name, body in fake_payloads.items():
            if name.split("_")[-1].upper() in url:
                return httpx.Response(200, text=body, request=httpx.Request("GET", url))
        return httpx.Response(200, text="", request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx.Client, "get", fake_get)
    target_csv = tmp_path / "blocklist.csv"
    stats = sync_configured_feeds(str(target_csv))

    assert stats["added"] == 2
    assert stats["total"] == 2
    assert stats["failed"] == []
