from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from typing import Literal
from pydantic import BaseModel, Field

ComplianceDecision = Literal["CLEAR", "REQUEST_DOCUMENTS_RFI", "ESCALATE_STR_REVIEW"]

HIGH_RISK_CATEGORIES = {
    "sanctions",
    "darknet_market",
    "ransomware",
    "fraud_drainer",
    "terrorist_financing",
    "proliferation_financing",
}

OBFUSCATION_TYPES = {
    "mixer_tumbler",
    "privacy_coin_bridge",
    "p2p_desk",
    "cross_chain_bridge",
    "unregulated_exchange",
}

class ExposureEdge(BaseModel):
    direction: Literal["inbound", "outbound"]
    category: str
    label: str
    hop_distance: int = Field(ge=0)
    value_fiat: float = Field(ge=0.0)
    share_pct: float = Field(ge=0.0, le=100.0)
    tx_hash: str
    timestamp_utc: str

class CounterpartyAttribution(BaseModel):
    address: str
    chain: str
    wallet_type: Literal["hosted_vasp", "unhosted_private", "smart_contract", "unknown"]
    vasp_name: str | None = None
    jurisdiction: str | None = None
    label_source: Literal[
        "public_sanctions_list",
        "exchange_disclosure",
        "behavioral_clustering",
        "heuristic_guess",
    ]
    confidence: Literal["high", "medium", "low"]
    ownership_verified: bool = False

class BatchTransferRecord(BaseModel):
    address: str
    chain: str
    role: Literal["sender", "recipient"]
    tx_hash: str
    timestamp_utc: str
    amount_fiat: float = Field(ge=0.0)
    gas_funder: str | None = None
    funding_source: str | None = None
    destination: str | None = None
    spent_by_owner: bool = True

def detect_batch_links(records: list[BatchTransferRecord]) -> dict:
    by_gas: dict[str, set[str]] = defaultdict(set)
    by_funder: dict[str, set[str]] = defaultdict(set)
    by_dest: dict[str, set[str]] = defaultdict(set)
    parsed_times: list[tuple[datetime, str]] = []

    for rec in records:
        addr = rec.address.lower()
        if rec.gas_funder:
            by_gas[rec.gas_funder.lower()].add(addr)
        if rec.funding_source:
            by_funder[rec.funding_source.lower()].add(addr)
        if rec.destination:
            by_dest[rec.destination.lower()].add(addr)
        if rec.timestamp_utc:
            dt = datetime.fromisoformat(rec.timestamp_utc.replace("Z", "+00:00"))
            parsed_times.append((dt, addr))

    parsed_times.sort(key=lambda item: item[0])
    tight_clusters: list[dict] = []
    for (t1, a1), (t2, a2) in zip(parsed_times, parsed_times[1:]):
        delta = (t2 - t1).total_seconds()
        if a1 != a2 and 0 <= delta <= 300:
            tight_clusters.append(
                {"addresses": sorted([a1, a2]), "seconds_apart": int(delta)}
            )

    return {
        "common_gas_funders": {k: sorted(v) for k, v in by_gas.items() if len(v) > 1},
        "shared_funding_sources": {k: sorted(v) for k, v in by_funder.items() if len(v) > 1},
        "consolidated_destinations": {k: sorted(v) for k, v in by_dest.items() if len(v) > 1},
        "tightly_timed_pairs": tight_clusters,
    }

def _split_exposure(edges: list[ExposureEdge], direction: str) -> dict:
    scoped = [e for e in edges if e.direction == direction]
    direct = [e.model_dump() for e in scoped if e.hop_distance <= 1]
    indirect = [e.model_dump() for e in scoped if e.hop_distance >= 2]
    total_fiat = round(sum(e.value_fiat for e in scoped), 2)
    total_share = round(min(100.0, sum(e.share_pct for e in scoped)), 2)
    return {
        "total_value_fiat": total_fiat,
        "total_share_pct": total_share,
        "direct_hits": direct,
        "indirect_hits": indirect,
    }

def build_compliance_evidence_pack(
    *,
    case_id: str,
    verdicts: list[dict],
    exposure_edges: list[ExposureEdge],
    counterparties: list[CounterpartyAttribution],
    batch_records: list[BatchTransferRecord],
    pinned_blocks: dict[str, int],
    chains_scanned: list[str],
    transfer_value_fiat: float,
    sof_sow_origin_note: str,
    typology_flags: list[str],
    currency: str = "USD",
    travel_rule_threshold: float = 1000.0,
    retention_years: int = 5,
    regulatory_framework: str = "FATF Recommendation 15 / 16 (Configurable)",
    fiu_recipient: str = "Applicable National Financial Intelligence Unit (FIU)",
    rules_version: str = "0.3.0",
) -> dict:
    now_utc = datetime.now(timezone.utc)
    ccy = currency.strip().upper()
    inbound_exp = _split_exposure(exposure_edges, "inbound")
    outbound_exp = _split_exposure(exposure_edges, "outbound")

    obfuscation_hits = [
        e.model_dump() for e in exposure_edges if e.category in OBFUSCATION_TYPES
    ]
    direct_severe = any(
        e.hop_distance <= 1
        and e.category in HIGH_RISK_CATEGORIES
        and (e.share_pct >= 1.0 or e.value_fiat >= travel_rule_threshold)
        for e in exposure_edges
    )
    material_indirect = any(
        e.hop_distance >= 2
        and e.category in HIGH_RISK_CATEGORIES
        and e.share_pct >= 5.0
        for e in exposure_edges
    )
    unverified_unhosted = [
        c.address
        for c in counterparties
        if c.wallet_type == "unhosted_private" and not c.ownership_verified
    ]
    unspent_dust = [
        {
            "address": r.address,
            "tx_hash": r.tx_hash,
            "amount_fiat": r.amount_fiat,
            "currency": ccy,
            "timestamp_utc": r.timestamp_utc,
            "note": "Unsolicited inbound dust never spent by wallet owner.",
        }
        for r in batch_records
        if not r.spent_by_owner and r.amount_fiat < 5.0
    ]
    batch_links = detect_batch_links(batch_records)

    travel_rule_triggered = transfer_value_fiat >= travel_rule_threshold
    if direct_severe or "structuring" in typology_flags:
        recommended_action: ComplianceDecision = "ESCALATE_STR_REVIEW"
    elif material_indirect or obfuscation_hits or unverified_unhosted or typology_flags:
        recommended_action = "REQUEST_DOCUMENTS_RFI"
    else:
        recommended_action = "CLEAR"

    str_sar_draft = {
        "reporting_authority": fiu_recipient,
        "applicable_framework": regulatory_framework,
        "status": "DRAFT_FOR_HUMAN_REVIEW_NO_AUTO_FREEZE",
        "summary_narrative": (
            f"Case {case_id}: Screened {len(verdicts)} wallet(s) across "
            f"{', '.join(chains_scanned)} for transfer value {ccy} {transfer_value_fiat:,.2f}. "
            f"Inbound exposure: {ccy} {inbound_exp['total_value_fiat']:,.2f} "
            f"({inbound_exp['total_share_pct']}%). "
            f"Outbound exposure: {ccy} {outbound_exp['total_value_fiat']:,.2f} "
            f"({outbound_exp['total_share_pct']}%). "
            f"Typologies observed: {', '.join(typology_flags) or 'none'}. "
            f"Origin assessment: {sof_sow_origin_note}."
        ),
    }

    body = {
        "schema": "litmus-evidence-pack/v1",
        "case_id": case_id,
        "automated_freeze_executed": False,
        "recommended_compliance_decision": recommended_action,
        "regulatory_checks": {
            "framework": regulatory_framework,
            "currency": ccy,
            "transfer_value_fiat": round(transfer_value_fiat, 2),
            "travel_rule_threshold": round(travel_rule_threshold, 2),
            "travel_rule_required": travel_rule_triggered,
            "minimum_record_retention_years": retention_years,
            "retention_until_utc": now_utc.replace(year=now_utc.year + retention_years).isoformat(),
        },
        "sanctions_and_illicit_exposure": {
            "inbound": inbound_exp,
            "outbound": outbound_exp,
            "obfuscation_touchpoints": obfuscation_hits,
        },
        "counterparty_attribution": [c.model_dump() for c in counterparties],
        "sof_sow_and_behavior": {
            "origin_trail_note": sof_sow_origin_note,
            "typology_red_flags": typology_flags,
            "unverified_unhosted_wallets": unverified_unhosted,
            "batch_linkage": batch_links,
        },
        "audit_trail_and_context": {
            "pinned_block_heights": pinned_blocks,
            "snapshot_utc": now_utc.isoformat(),
            "chains_scanned": chains_scanned,
            "rules_version": rules_version,
            "mitigating_unspent_dust": unspent_dust,
            "address_verdicts": verdicts,
            "str_sar_draft": str_sar_draft,
        },
        "human_signoff": {
            "decision_status": "PENDING_COMPLIANCE_OFFICER",
            "reviewer_id": None,
            "final_decision": None,
            "signed_at_utc": None,
            "rationale": None,
        },
    }

    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["integrity_sha256"] = hashlib.sha256(canonical).hexdigest()
    return body
