from dataclasses import asdict
import os
import time
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from auditor.adapters import fetch_multichain_snapshot
from auditor.adapters.evm_checks import check_evm_delegation
from auditor.cache import TTLCache
from auditor.evidence_pack import (
    BatchTransferRecord,
    CounterpartyAttribution,
    ExposureEdge,
    build_compliance_evidence_pack,
)
from auditor.feeds import load_blocklist
from auditor.guards import assert_public_address_only
from auditor.heuristics import evaluate_recipient, evaluate_sender
from auditor.history import analyze_tx_history
from auditor.history_fetchers import fetch_btc_transfers, fetch_evm_transfers
from auditor.llm_analyst import (
    LLMProfile,
    build_deterministic_summary,
    call_profile,
    list_provider_models,
    load_profiles,
    save_profiles,
    summarize_audit,
)
from auditor.report import build_evidence_bundle
from auditor.sync_feeds import sync_configured_feeds

load_dotenv()
app = FastAPI(title="litmus")
_snapshot_cache = TTLCache(ttl_seconds=120, max_entries=1024)

ACTION_RANK = {"Proceed": 0, "Verify Out-of-Band": 1, "Block": 2}

def _tier_to_action(tier: str) -> str:
    if tier == "critical":
        return "Block"
    if tier in ("moderate", "high"):
        return "Verify Out-of-Band"
    return "Proceed"

def _is_lookalike(candidate: str, known_good: list[str]) -> str | None:
    cand = candidate.strip().lower()
    for ref in known_good:
        ref_norm = ref.strip().lower()
        if cand != ref_norm and cand[:6] == ref_norm[:6] and cand[-4:] == ref_norm[-4:]:
            return ref_norm
    return None

class AuditRequest(BaseModel):
    sender: str | None = None
    recipients: list[str] = Field(default_factory=list)
    known_good_recipients: list[str] = Field(default_factory=list)
    explain_with_ai: bool = False
    llm_profile_ids: list[str] = Field(default_factory=list)
    llm_rotate: bool = False
    hash_algorithm: str = "sha256"

class EvidencePackRequest(BaseModel):
    case_id: str
    verdicts: list[dict]
    exposure_edges: list[ExposureEdge] = Field(default_factory=list)
    counterparties: list[CounterpartyAttribution] = Field(default_factory=list)
    batch_records: list[BatchTransferRecord] = Field(default_factory=list)
    pinned_blocks: dict[str, int] = Field(default_factory=dict)
    chains_scanned: list[str]
    transfer_value_fiat: float = Field(ge=0.0)
    sof_sow_origin_note: str = "Pending customer corroboration."
    typology_flags: list[str] = Field(default_factory=list)
    currency: str = "USD"
    travel_rule_threshold: float = Field(default=1000.0, ge=0.0)
    retention_years: int = Field(default=5, ge=1)
    regulatory_framework: str = "FATF Recommendation 15 / 16 (Configurable)"
    fiu_recipient: str = "Applicable National Financial Intelligence Unit (FIU)"

async def _collect_enriched_snapshot(
    raw_address: str,
    blocklist: dict[tuple[str, str], str],
    flagged_set: set[str],
    warnings: list[str],
) -> dict:
    cleaned = assert_public_address_only(raw_address)
    cached = _snapshot_cache.get(cleaned.lower())
    if cached is not None:
        return dict(cached)

    snap = await fetch_multichain_snapshot(cleaned, blocklist)
    chain = snap["chain"]
    addr = snap["address"]

    if chain == "evm":
        rpc_url = os.getenv("EVM_RPC_URL", "").strip()
        if rpc_url:
            try:
                snap.update(await check_evm_delegation(addr, rpc_url, trusted_delegates=set()))
            except Exception as exc:
                warnings.append(f"EVM delegation check skipped for {addr}: {exc}")
        try:
            transfers = await fetch_evm_transfers(addr)
            snap.update(analyze_tx_history(transfers, int(time.time()), flagged_set))
        except Exception as exc:
            warnings.append(f"EVM history fetch skipped for {addr}: {exc}")
    elif chain == "bitcoin":
        try:
            transfers = await fetch_btc_transfers(addr)
            snap.update(analyze_tx_history(transfers, int(time.time()), flagged_set))
        except Exception as exc:
            warnings.append(f"Bitcoin history fetch skipped for {addr}: {exc}")
    else:
        warnings.append(f"{chain} live history enrichment not enabled; evaluated blocklist and snapshot rules")

    _snapshot_cache.set(cleaned.lower(), snap)
    return dict(snap)

@app.post("/audit")
async def audit_wallets(req: AuditRequest) -> dict:
    if not req.sender and not req.recipients:
        raise HTTPException(status_code=400, detail="Provide a sender and/or at least one recipient.")

    blocklist = load_blocklist(os.getenv("SANCTIONS_FEED_FILE", "data/blocklist.csv"))
    flagged_set = {addr for (_, addr) in blocklist.keys()}
    warnings: list[str] = []
    actions_seen: list[str] = []

    sender_verdict: dict | None = None
    recipient_verdicts: list[dict] = []

    try:
        if req.sender:
            snap = await _collect_enriched_snapshot(req.sender, blocklist, flagged_set, warnings)
            verdict = asdict(evaluate_sender(snap))
            verdict["action"] = _tier_to_action(verdict["tier"])
            actions_seen.append(verdict["action"])
            sender_verdict = verdict

        for addr in req.recipients:
            snap = await _collect_enriched_snapshot(addr, blocklist, flagged_set, warnings)
            if _is_lookalike(snap["address"], req.known_good_recipients):
                snap["dust_attack_pattern"] = True
            verdict = asdict(evaluate_recipient(snap))
            verdict["action"] = _tier_to_action(verdict["tier"])
            actions_seen.append(verdict["action"])
            recipient_verdicts.append(verdict)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    overall_action = max(actions_seen, key=lambda a: ACTION_RANK[a])
    core_payload = {"sender": sender_verdict, "recipients": recipient_verdicts}

    if req.explain_with_ai:
        summary, summary_source, llm_warnings = await summarize_audit(
            core_payload,
            expected_action=overall_action,
            llm_profile_ids=req.llm_profile_ids or None,
            llm_rotate=req.llm_rotate,
        )
        warnings.extend(llm_warnings)
    else:
        summary = build_deterministic_summary(core_payload, expected_action=overall_action)
        summary_source = "deterministic_template"

    audit_result = {
        "overall_action": overall_action,
        "scan_status": "partial" if warnings else "complete",
        "warnings": warnings,
        "sender": sender_verdict,
        "recipients": recipient_verdicts,
        "summary": summary,
        "summary_source": summary_source,
    }
    try:
        return build_evidence_bundle(audit_result, algorithm=req.hash_algorithm)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

@app.post("/evidence-pack")
async def generate_evidence_pack(req: EvidencePackRequest) -> dict:
    return build_compliance_evidence_pack(**req.model_dump())

@app.post("/sync-feeds")
async def sync_feeds_route() -> dict:
    return sync_configured_feeds(os.getenv("SANCTIONS_FEED_FILE", "data/blocklist.csv"))

@app.get("/api/llm/profiles")
async def get_llm_profiles() -> list[dict]:
    return [
        {**p.model_dump(exclude={"api_key"}), "has_api_key": bool(p.api_key)}
        for p in load_profiles()
    ]

@app.post("/api/llm/profiles")
async def upsert_llm_profile(profile: LLMProfile) -> dict:
    profiles = [p for p in load_profiles() if p.id != profile.id]
    profiles.append(profile)
    save_profiles(profiles)
    return {"saved": profile.id, "total": len(profiles)}

@app.post("/api/llm/models")
async def refresh_llm_models(profile: LLMProfile) -> dict:
    try:
        return {"models": await list_provider_models(profile)}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

@app.post("/api/llm/test")
async def test_llm_connection(profile: LLMProfile) -> dict:
    try:
        reply = await call_profile(profile, "Reply with OK.", system_prompt="Connection check.")
        return {"ok": True, "reply": reply.strip()}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

@app.get("/settings/llm", response_class=HTMLResponse)
async def llm_settings_page() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>litmus &mdash; LLM Configuration</title></head>
<body style="font-family:system-ui;max-width:640px;margin:2rem auto;padding:0 1rem">
  <h2>System &rarr; LLM Configuration (Optional)</h2>
  <label>Profile ID <input id="pid" value="primary" style="width:100%"></label><br><br>
  <label>Name <input id="name" value="Primary Provider" style="width:100%"></label><br><br>
  <label>Format
    <select id="provider" style="width:100%">
      <option value="anthropic">Anthropic (no /v1)</option>
      <option value="openai">OpenAI Chat Completions (/v1)</option>
      <option value="openai-responses">OpenAI Responses (/v1)</option>
      <option value="ollama">Ollama (keyless local /v1)</option>
    </select>
  </label><br><br>
  <label>Base URL <input id="base" placeholder="https://openai.com" style="width:100%"></label><br><br>
  <label>API Key (leave blank for Ollama) <input id="key" type="password" style="width:100%"></label><br><br>
  <label>Model <input id="model" placeholder="gpt-4.1-mini / claude-sonnet-4-5 / qwen3.8:27b" style="width:100%"></label><br><br>
  <label>Proxy (optional) <input id="proxy" style="width:100%"></label><br><br>
  <button onclick="hit('/api/llm/models')">Refresh Models</button>
  <button onclick="hit('/api/llm/test')">Test Connection</button>
  <button onclick="hit('/api/llm/profiles')">Save Profile</button>
  <pre id="out" style="background:#f4f4f5;padding:1rem;margin-top:1rem;white-space:pre-wrap"></pre>
  <script>
    const defaults = {
      anthropic: "https://anthropic.com",
      openai: "https://openai.com",
      "openai-responses": "https://openai.com",
      ollama: "http://127.0.0"
    };
    const prov = document.getElementById("provider");
    const base = document.getElementById("base");
    prov.onchange = () => { base.value = defaults[prov.value]; };
    base.value = defaults[prov.value];
    async function hit(path) {
      const payload = {
        id: document.getElementById("pid").value,
        name: document.getElementById("name").value,
        provider: prov.value,
        base_url: base.value,
        api_key: document.getElementById("key").value,
        model: document.getElementById("model").value,
        proxy: document.getElementById("proxy").value
      };
      const res = await fetch(path, {
        method: "POST",
        headers: {"content-type": "application/json"},
        body: JSON.stringify(payload)
      });
      document.getElementById("out").textContent = JSON.stringify(await res.json(), null, 2);
    }
  </script>
</body>
</html>"""

from auditor.ui import HOME_HTML

@app.get("/", response_class=HTMLResponse)
async def home_page() -> str:
    return HOME_HTML

from fastapi import File, Form, UploadFile
from auditor.file_parser import extract_addresses_from_file

MAX_UPLOAD_BYTES = 5 * 1024 * 1024

@app.post("/check-file")
async def check_wallets_from_file(
    file: UploadFile = File(...),
    explain_with_ai: bool = Form(False),
    hash_algorithm: str = Form("sha256"),
) -> dict:
    raw = await file.read()
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds 5 MB limit.")
    try:
        addresses = extract_addresses_from_file(file.filename or "", raw)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return await check_wallets(
        SimpleCheckRequest(
            addresses=addresses,
            explain_with_ai=explain_with_ai,
            hash_algorithm=hash_algorithm,
        )
    )

from auditor.history_fetchers import (
    fetch_evm_eip7702,
    fetch_evm_token_sweeps,
    fetch_solana_transfers,
    fetch_tron_transfers,
    fetch_xrpl_transfers,
)

COMPROMISE_CODES = {
    "AUTO_SWEEPER_BOT",
    "RISKY_APPROVALS",
    "DELEGATION_HIJACK",
    "SOLANA_TOKEN_DELEGATE",
    "TRON_MULTISIG_TAKEOVER",
    "DORMANT_TAKEOVER",
    "SENDER_COMPROMISED_CONTROL",
    "SENDER_DORMANT_TAKEOVER",
}

LAUNDERING_CODES = {
    "SENDER_BLOCKLIST_HIT",
    "RECIPIENT_BLOCKLIST_HIT",
    "MIXER_FUNDING",
    "SENDER_LAUNDERING_TAINT",
    "SENDER_PEEL_CHAIN",
    "SENDER_RAPID_FANOUT",
    "DUST_OR_POISONING",
    "BURNER_SPRAY",
}

class SimpleCheckRequest(BaseModel):
    addresses: list[str] = Field(min_length=1)
    explain_with_ai: bool = False
    hash_algorithm: str = "sha256"

def _ensure_fresh_feeds(feed_path: str, warnings: list[str]) -> dict[tuple[str, str], str]:
    max_age = 6 * 3600
    needs_sync = (not os.path.exists(feed_path)) or (
        (time.time() - os.path.getmtime(feed_path)) > max_age
    )
    if needs_sync:
        stats = sync_configured_feeds(feed_path)
        if stats.get("failed"):
            warnings.append("Some public sanctions feed URLs could not be reached.")
    return load_blocklist(feed_path)

import asyncio
from fastapi import File, Form, UploadFile
from fastapi.responses import Response
from auditor.file_parser import extract_addresses_from_file
from auditor.pdf_report import render_pdf_report

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
LIVE_CONCURRENCY = 10
MAX_LIVE_ENRICH_PER_BATCH = 40

async def _scan_single_wallet(
    raw_addr: str,
    blocklist: dict[tuple[str, str], str],
    flagged_set: set[str],
    sem: asyncio.Semaphore,
    allow_live: bool,
) -> tuple[dict, list[str]]:
    cleaned = assert_public_address_only(raw_addr)
    chain = detect_chain(cleaned) if "detect_chain" in globals() else (
        "evm" if cleaned.startswith("0x")
        else "bitcoin" if cleaned.startswith(("bc1", "1", "3"))
        else "xrpl" if cleaned.startswith("r")
        else "tron" if cleaned.startswith("T")
        else "solana"
    )
    addr = cleaned.lower() if chain == "evm" else cleaned
    label = blocklist.get((chain, addr)) or next(
        (v for (c, a), v in blocklist.items() if c == chain and a.lower() == addr.lower()),
        None,
    )
    sources = ["public_sanctions_feeds"]
    wallet_warnings: list[str] = []
    tx_scanned = 0

    snap: dict = {
        "chain": chain,
        "address": addr,
        "sanctioned_or_known_scam": label is not None,
        "blocklist_label": label,
        "outbound_tx_count": 0,
        "total_tx_count": 0,
        "funded_by_mixer": False,
        "wallet_age_days": 999,
        "dust_attack_pattern": False,
        "deployed_unverified_drainer": False,
        "rapid_sweep_after_deposit": False,
        "unlimited_risky_approvals": 0,
        "eip7702_or_proxy_hijack": False,
        "sudden_dormancy_break": False,
    }

    if label is None and allow_live:
        async with sem:
            if chain == "evm":
                sources.append("evm_tx_history_api")
                try:
                    transfers = await fetch_evm_transfers(addr)
                    tx_scanned = len(transfers)
                    snap.update(analyze_tx_history(transfers, int(time.time()), flagged_set))
                except Exception as exc:
                    wallet_warnings.append(f"EVM history unavailable for {addr}: {exc}")

                sources.append("evm_token_sweep_check")
                try:
                    if await fetch_evm_token_sweeps(addr):
                        snap["rapid_sweep_after_deposit"] = True
                except Exception as exc:
                    wallet_warnings.append(f"EVM token sweep check unavailable for {addr}: {exc}")

                sources.append("evm_eip7702_rpc")
                try:
                    snap.update(await fetch_evm_eip7702(addr, trusted_delegates=set()))
                except Exception as exc:
                    wallet_warnings.append(f"EVM delegation RPC unavailable for {addr}: {exc}")

            elif chain == "bitcoin":
                sources.append("mempool_btc_history_api")
                try:
                    transfers = await fetch_btc_transfers(addr)
                    tx_scanned = len(transfers)
                    snap.update(analyze_tx_history(transfers, int(time.time()), flagged_set))
                except Exception as exc:
                    wallet_warnings.append(f"Bitcoin history unavailable for {addr}: {exc}")

            elif chain == "xrpl":
                sources.append("xrpl_account_tx_rpc")
                try:
                    transfers = await fetch_xrpl_transfers(addr)
                    tx_scanned = len(transfers)
                    snap.update(analyze_tx_history(transfers, int(time.time()), flagged_set))
                except Exception as exc:
                    wallet_warnings.append(f"XRP Ledger history unavailable for {addr}: {exc}")

            elif chain == "tron":
                sources.append("trongrid_history_api")
                try:
                    transfers = await fetch_tron_transfers(addr)
                    tx_scanned = len(transfers)
                    snap.update(analyze_tx_history(transfers, int(time.time()), flagged_set))
                except Exception as exc:
                    wallet_warnings.append(f"Tron history unavailable for {addr}: {exc}")

            elif chain == "solana":
                sources.append("solana_rpc_signatures")
                try:
                    transfers = await fetch_solana_transfers(addr)
                    tx_scanned = len(transfers)
                    snap.update(analyze_tx_history(transfers, int(time.time()), flagged_set))
                except Exception as exc:
                    wallet_warnings.append(f"Solana RPC unavailable for {addr}: {exc}")
    elif label is None and not allow_live:
        wallet_warnings.append(
            f"Skipped live RPC for {addr} (batch cap of {MAX_LIVE_ENRICH_PER_BATCH} unlisted live lookups reached; local blocklist checked)."
        )

    sender_v = evaluate_sender(snap)
    rec_v = evaluate_recipient(snap)
    merged: dict[str, dict] = {}
    for item in [*sender_v.findings, *rec_v.findings]:
        merged.setdefault(item.evidence, asdict(item))

    score = max(0, 100 - sum(f["points"] for f in merged.values()))
    tier = (
        "critical" if score <= 30
        else "high" if score <= 60
        else "moderate" if score <= 85
        else "low"
    )
    action = _tier_to_action(tier)
    if action == "Proceed" and wallet_warnings:
        action = "Verify Out-of-Band"

    codes = {f["code"] for f in merged.values()}
    label_text = str(snap.get("blocklist_label") or "").lower()
    wallet_entry = {
        "address": addr,
        "chain": chain,
        "tx_scanned": tx_scanned,
        "score": score,
        "tier": tier,
        "action": action,
        "takeover_indicators": bool(codes & COMPROMISE_CODES) or ("compromised" in label_text),
        "illicit_flow_indicators": bool(codes & LAUNDERING_CODES),
        "findings": list(merged.values()),
        "sources_checked": sources,
        "incomplete": bool(wallet_warnings),
    }
    return wallet_entry, wallet_warnings

@app.post("/check")
async def check_wallets(req: SimpleCheckRequest) -> dict:
    feed_path = os.getenv("SANCTIONS_FEED_FILE", "data/blocklist.csv")
    warnings: list[str] = []
    blocklist = _ensure_fresh_feeds(feed_path, warnings)
    for (c, a), meta in load_intel_map(DEFAULT_DB_PATH).items():
        blocklist[(c, a)] = f"{meta['reason_detail']} (Source: {meta['source_url']})"
    flagged_set = {addr for (_, addr) in blocklist.keys()}
    sem = asyncio.Semaphore(LIVE_CONCURRENCY)

    live_budget = MAX_LIVE_ENRICH_PER_BATCH
    tasks = []
    try:
        for raw_addr in req.addresses:
            cleaned = assert_public_address_only(raw_addr)
            norm_low = cleaned.lower()
            in_local = any(a.lower() == norm_low for (_, a) in blocklist.keys())
            allow_live = False
            if not in_local and live_budget > 0:
                allow_live = True
                live_budget -= 1
            tasks.append(_scan_single_wallet(cleaned, blocklist, flagged_set, sem, allow_live))
        results = await asyncio.gather(*tasks)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    wallets_out = [w for w, _ in results]
    for _, w_warns in results:
        warnings.extend(w_warns)

    overall_action = max((w["action"] for w in wallets_out), key=lambda a: ACTION_RANK[a])
    audit_result = {
        "overall_action": overall_action,
        "scan_status": "partial" if warnings else "complete",
        "warnings": warnings[:30],
        "wallets": wallets_out,
    }
    return build_evidence_bundle(audit_result, algorithm=req.hash_algorithm)

@app.post("/check-file")
async def check_wallets_from_file(
    file: UploadFile = File(...),
    explain_with_ai: bool = Form(False),
    hash_algorithm: str = Form("sha256"),
) -> dict:
    raw = await file.read()
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds 5 MB limit.")
    try:
        addresses = extract_addresses_from_file(file.filename or "", raw)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return await check_wallets(
        SimpleCheckRequest(
            addresses=addresses,
            explain_with_ai=explain_with_ai,
            hash_algorithm=hash_algorithm,
        )
    )

@app.post("/report-pdf")
async def export_report_pdf(bundle: dict) -> Response:
    pdf_bytes = render_pdf_report(bundle)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="litmus-check-report.pdf"'},
    )

from auditor.intel_db import (
    DEFAULT_DB_PATH,
    discover_and_store_feeds,
    load_intel_map,
    migrate_csv_into_db,
)

async def _periodic_intel_sync() -> None:
    hours = max(1, int(os.getenv("THREAT_SYNC_INTERVAL_HOURS", "6")))
    while True:
        try:
            await asyncio.to_thread(discover_and_store_feeds, DEFAULT_DB_PATH)
        except Exception:
            pass
        await asyncio.sleep(hours * 3600)

@app.on_event("startup")
async def _start_intel_scheduler() -> None:
    migrate_csv_into_db(os.getenv("SANCTIONS_FEED_FILE", "data/blocklist.csv"), DEFAULT_DB_PATH)
    asyncio.create_task(_periodic_intel_sync())

@app.post("/intel/sync")
async def trigger_intel_sync() -> dict:
    return await asyncio.to_thread(discover_and_store_feeds, DEFAULT_DB_PATH)

@app.get("/intel/stats")
async def get_intel_stats() -> dict:
    records = load_intel_map(DEFAULT_DB_PATH)
    by_reason: dict[str, int] = {}
    for meta in records.values():
        by_reason[meta["reason"]] = by_reason.get(meta["reason"], 0) + 1
    return {"total": len(records), "by_reason": by_reason}

FAVICON_SVG = (
    '<svg xmlns="http://w3.org" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="8" fill="#111827"/>'
    '<text x="16" y="22" font-family="system-ui,sans-serif" font-size="18" '
    'font-weight="700" fill="#ffffff" text-anchor="middle">L</text>'
    '</svg>'
)

@app.get("/favicon.ico", include_in_schema=False)
async def favicon() -> Response:
    return Response(content=FAVICON_SVG, media_type="image/svg+xml")
