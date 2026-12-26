from collections import Counter
from dataclasses import dataclass

@dataclass
class NormalizedTransfer:
    tx_hash: str
    timestamp: int
    direction: str
    counterparty: str
    value: float

def analyze_tx_history(
    transfers: list[NormalizedTransfer],
    now_ts: int,
    flagged_addresses: set[str],
    dust_threshold: float = 0.0001,
    sweep_window_seconds: int = 120,
    dormancy_seconds: int = 180 * 86400,
    laundering_window_seconds: int = 3600,
) -> dict:
    confirmed = sorted(
        (t for t in transfers if t.timestamp > 0),
        key=lambda t: t.timestamp,
    )
    if not confirmed:
        return {
            "wallet_age_days": 999,
            "outbound_tx_count": 0,
            "funded_by_mixer": False,
            "dust_attack_pattern": False,
            "rapid_sweep_after_deposit": False,
            "sudden_dormancy_break": False,
            "flagged_inbound_taint": 0,
            "peel_chain_pattern": False,
            "rapid_fanout_laundering": False,
            "flagged_counterparties": [],
        }

    flagged_norm = {addr.strip().lower() for addr in flagged_addresses if addr.strip()}
    wallet_age_days = max(0, (now_ts - confirmed[0].timestamp) // 86400)
    inbound = [t for t in confirmed if t.direction == "in"]
    outbound = [t for t in confirmed if t.direction == "out"]

    earliest_in = inbound[0].counterparty.lower() if inbound else ""
    funded_by_mixer = earliest_in in flagged_norm

    dust_count = sum(1 for t in confirmed if 0 <= t.value <= dust_threshold)
    dust_attack_pattern = dust_count >= 3

    sweep_collectors: Counter[str] = Counter()
    for inc in inbound:
        for out in outbound:
            delta = out.timestamp - inc.timestamp
            if 0 <= delta <= sweep_window_seconds:
                sweep_collectors[out.counterparty.lower()] += 1
                break
    rapid_sweep_after_deposit = any(count >= 2 for count in sweep_collectors.values())

    max_gap = max(
        (b.timestamp - a.timestamp for a, b in zip(confirmed, confirmed[1:])),
        default=0,
    )
    sudden_dormancy_break = max_gap >= dormancy_seconds and len(outbound) >= 2

    flagged_inbound_taint = sum(
        1 for t in inbound if t.counterparty.lower() in flagged_norm
    )

    peel_hits = 0
    for inc in inbound:
        if inc.value <= 0:
            continue
        for out in outbound:
            delta = out.timestamp - inc.timestamp
            if 0 <= delta <= laundering_window_seconds:
                ratio = out.value / inc.value
                if 0.75 <= ratio <= 0.995:
                    peel_hits += 1
                    break
    peel_chain_pattern = peel_hits >= 2

    recent_out = outbound[-10:]
    unique_dests = {t.counterparty.lower() for t in recent_out if t.counterparty}
    burst_span = (
        recent_out[-1].timestamp - recent_out[0].timestamp
        if len(recent_out) >= 5
        else laundering_window_seconds + 1
    )
    rapid_fanout_laundering = len(unique_dests) >= 5 and burst_span <= laundering_window_seconds

    flagged_hits = sorted(
        {
            t.counterparty.lower()
            for t in confirmed
            if t.counterparty.lower() in flagged_norm
        }
    )

    return {
        "wallet_age_days": wallet_age_days,
        "outbound_tx_count": len(outbound),
        "funded_by_mixer": funded_by_mixer,
        "dust_attack_pattern": dust_attack_pattern,
        "rapid_sweep_after_deposit": rapid_sweep_after_deposit,
        "sudden_dormancy_break": sudden_dormancy_break,
        "flagged_inbound_taint": flagged_inbound_taint,
        "peel_chain_pattern": peel_chain_pattern,
        "rapid_fanout_laundering": rapid_fanout_laundering,
        "flagged_counterparties": flagged_hits,
    }
