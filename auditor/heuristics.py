from dataclasses import dataclass, field

@dataclass
class RiskFinding:
    code: str
    points: int
    evidence: str

@dataclass
class AddressVerdict:
    address: str
    chain: str
    role: str
    score: int
    tier: str
    findings: list[RiskFinding] = field(default_factory=list)

def _tier(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 15:
        return "moderate"
    return "low"

def evaluate_sender(snapshot: dict) -> AddressVerdict:
    findings: list[RiskFinding] = []
    if snapshot.get("sanctioned_or_known_scam"):
        label = snapshot.get("blocklist_label") or "local sanctions/scam list"
        findings.append(RiskFinding("SENDER_BLOCKLIST_HIT", 80, f"Matched blocklist ({label})."))
    if snapshot.get("funded_by_mixer"):
        findings.append(RiskFinding("MIXER_FUNDING", 35, "Initial gas came from a flagged mixer cluster."))
    if snapshot.get("flagged_inbound_taint", 0) > 0:
        taint_count = snapshot["flagged_inbound_taint"]
        findings.append(
            RiskFinding(
                "SENDER_LAUNDERING_TAINT",
                55,
                f"Received {taint_count} inbound transfer(s) directly from flagged address(es).",
            )
        )
    if snapshot.get("peel_chain_pattern"):
        findings.append(
            RiskFinding(
                "SENDER_PEEL_CHAIN",
                40,
                "Repeatedly forwards 75%–99.5% of inbound deposits within 1 hour (peel-chain layering).",
            )
        )
    if snapshot.get("rapid_fanout_laundering"):
        findings.append(
            RiskFinding(
                "SENDER_RAPID_FANOUT",
                35,
                "Split outbound funds across 5+ distinct addresses within 1 hour.",
            )
        )
    if snapshot.get("rapid_sweep_after_deposit") or snapshot.get("eip7702_or_proxy_hijack"):
        findings.append(
            RiskFinding(
                "SENDER_COMPROMISED_CONTROL",
                55,
                "History or bytecode shows automated sweeping or unexpected delegation control.",
            )
        )
    if snapshot.get("sudden_dormancy_break"):
        findings.append(
            RiskFinding(
                "SENDER_DORMANT_TAKEOVER",
                25,
                "Inactive 180+ days, then executed multiple outbound transfers.",
            )
        )
    if snapshot.get("wallet_age_days", 999) < 3 and snapshot.get("outbound_tx_count", 0) >= 20:
        findings.append(RiskFinding("BURNER_SPRAY", 30, "Wallet under 3 days old with 20+ outbound transfers."))
    if snapshot.get("dust_attack_pattern"):
        findings.append(RiskFinding("DUST_OR_POISONING", 25, "Repeated tiny transfers mimicking target prefixes/suffixes."))
    if snapshot.get("deployed_unverified_drainer"):
        findings.append(RiskFinding("DRAINER_DEPLOYER", 50, "Deployed a contract flagged for Permit/approval drains."))

    score = min(100, sum(f.points for f in findings))
    return AddressVerdict(
        snapshot["address"],
        snapshot.get("chain", "evm"),
        "sender",
        score,
        _tier(score),
        findings,
    )

def evaluate_recipient(snapshot: dict) -> AddressVerdict:
    findings: list[RiskFinding] = []
    if snapshot.get("sanctioned_or_known_scam"):
        label = snapshot.get("blocklist_label") or "local sanctions/scam list"
        findings.append(RiskFinding("RECIPIENT_BLOCKLIST_HIT", 80, f"Matched blocklist ({label})."))
    if snapshot.get("rapid_sweep_after_deposit"):
        findings.append(RiskFinding("AUTO_SWEEPER_BOT", 55, "Inbound funds leave within 1–2 blocks to one collector."))
    if snapshot.get("unlimited_risky_approvals", 0) > 0:
        count = snapshot["unlimited_risky_approvals"]
        findings.append(RiskFinding("RISKY_APPROVALS", 40, f"{count} active unlimited approval(s) to flagged spenders."))
    if snapshot.get("eip7702_or_proxy_hijack"):
        findings.append(RiskFinding("DELEGATION_HIJACK", 60, "Unexpected delegated code pointing to an unverified contract."))
    if snapshot.get("solana_unknown_token_delegates", 0) > 0:
        count = snapshot["solana_unknown_token_delegates"]
        findings.append(
            RiskFinding(
                "SOLANA_TOKEN_DELEGATE",
                50,
                f"{count} SPL token account(s) grant delegate authority to an unverified address.",
            )
        )
    if snapshot.get("tron_multisig_owner_replaced"):
        findings.append(
            RiskFinding(
                "TRON_MULTISIG_TAKEOVER",
                70,
                "Owner or active permission threshold includes an external key that blocks withdrawals.",
            )
        )
    if snapshot.get("sudden_dormancy_break"):
        findings.append(RiskFinding("DORMANT_TAKEOVER", 25, "Inactive 180+ days, then drained across multiple tokens."))

    score = min(100, sum(f.points for f in findings))
    return AddressVerdict(
        snapshot["address"],
        snapshot.get("chain", "evm"),
        "recipient",
        score,
        _tier(score),
        findings,
    )
