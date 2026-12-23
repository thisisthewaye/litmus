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
