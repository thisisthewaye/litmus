import json
import os
from pathlib import Path
from typing import Literal
import httpx
from pydantic import BaseModel

ProviderFormat = Literal["anthropic", "openai", "openai-responses", "ollama"]

SYSTEM_PROMPT = (
    "You are a blockchain security auditor. Explain the provided sender and "
    "recipient verdicts in plain English. Cite only facts inside the JSON. "
    "End with one clear action: Proceed, Verify Out-of-Band, or Block."
)

PROFILES_FILE = Path("data/llm_profiles.json")
_rotation_cursor = 0

class LLMProfile(BaseModel):
    id: str
    name: str
    provider: ProviderFormat
    base_url: str = ""
    model: str
    api_key: str = ""
    proxy: str = ""

def default_base_url(provider: ProviderFormat) -> str:
    if provider == "anthropic":
        return "https://anthropic.com"
    if provider in ("openai", "openai-responses"):
        return "https://openai.com"
    return "http://127.0.0"

def load_profiles(path: Path = PROFILES_FILE) -> list[LLMProfile]:
    if not path.exists():
        return []
    raw = json.loads(path.read_text(encoding="utf-8"))
    return [LLMProfile(**item) for item in raw]

def save_profiles(profiles: list[LLMProfile], path: Path = PROFILES_FILE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps([p.model_dump() for p in profiles], indent=2),
        encoding="utf-8",
    )

def _resolve_base(profile: LLMProfile) -> str:
    base = (profile.base_url or default_base_url(profile.provider)).strip().rstrip("/")
    if profile.provider == "anthropic" and base.endswith("/v1"):
        base = base[:-3]
    return base

async def call_profile(profile: LLMProfile, user_text: str, system_prompt: str = SYSTEM_PROMPT) -> str:
    base = _resolve_base(profile)
    proxy = profile.proxy.strip() or None

    async with httpx.AsyncClient(timeout=60.0, proxy=proxy) as client:
        if profile.provider == "anthropic":
            resp = await client.post(
                f"{base}/v1/messages",
                headers={
                    "x-api-key": profile.api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": profile.model,
                    "max_tokens": 800,
                    "system": system_prompt,
                    "messages": [{"role": "user", "content": user_text}],
                },
            )
            resp.raise_for_status()
            blocks = resp.json().get("content", [])
            return "".join(b.get("text", "") for b in blocks if b.get("type") == "text")

        headers = {"content-type": "application/json"}
        if profile.api_key:
            headers["authorization"] = f"Bearer {profile.api_key}"

        if profile.provider == "openai-responses":
            resp = await client.post(
                f"{base}/responses",
                headers=headers,
                json={
                    "model": profile.model,
                    "instructions": system_prompt,
                    "input": user_text,
                },
            )
            resp.raise_for_status()
            data = resp.json()
            if data.get("output_text"):
                return data["output_text"]
            parts = [
                c.get("text", "")
                for item in data.get("output", [])
                for c in item.get("content", [])
                if c.get("type") == "output_text"
            ]
            return "".join(parts)

        resp = await client.post(
            f"{base}/chat/completions",
            headers=headers,
            json={
                "model": profile.model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_text},
                ],
            },
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"]

async def list_provider_models(profile: LLMProfile) -> list[str]:
    base = _resolve_base(profile)
    headers: dict[str, str] = {}
    if profile.provider == "anthropic":
        headers = {"x-api-key": profile.api_key, "anthropic-version": "2023-06-01"}
        url = f"{base}/v1/models"
    else:
        if profile.api_key:
            headers["authorization"] = f"Bearer {profile.api_key}"
        url = f"{base}/models"

    async with httpx.AsyncClient(timeout=20.0, proxy=profile.proxy.strip() or None) as client:
        resp = await client.get(url, headers=headers)
        resp.raise_for_status()
        return [m["id"] for m in resp.json().get("data", []) if isinstance(m, dict) and "id" in m]

def _select_chain(
    llm_profile_ids: list[str] | None = None,
    llm_rotate: bool = False,
) -> list[LLMProfile]:
    global _rotation_cursor
    saved = load_profiles()
    if llm_profile_ids:
        by_id = {p.id: p for p in saved}
        chain = [by_id[pid] for pid in llm_profile_ids if pid in by_id]
    else:
        chain = saved

    if not chain:
        env_provider = os.getenv("AUDIT_LLM_PROVIDER", "ollama").strip().lower()
        chain = [
            LLMProfile(
                id="env-default",
                name="Environment Default",
                provider=env_provider,
                base_url=os.getenv("AUDIT_LLM_BASE_URL", ""),
                model=os.getenv("AUDIT_LLM_MODEL", "qwen3.8:27b"),
                api_key=os.getenv("AUDIT_LLM_API_KEY", ""),
                proxy=os.getenv("AUDIT_LLM_PROXY", ""),
            )
        ]

    if llm_rotate and len(chain) > 1:
        offset = _rotation_cursor % len(chain)
        _rotation_cursor += 1
        chain = chain[offset:] + chain[:offset]
    return chain

def enforce_action_consistency(summary: str, expected_action: str) -> str:
    tail = summary.strip().splitlines()[-1] if summary.strip() else ""
    if expected_action.lower() not in tail.lower():
        return f"{summary.strip()}\n\nVerified Action: {expected_action}"
    return summary

def build_deterministic_summary(payload: dict, expected_action: str) -> str:
    lines: list[str] = []
    sender = payload.get("sender")
    if sender:
        codes = [f["code"] for f in sender.get("findings", [])]
        detail = ", ".join(codes) if codes else "no flagged rules"
        lines.append(
            f"Sender {sender['address']} ({sender['chain']}): "
            f"score {sender['score']}/100 ({sender['tier']}) — {detail}."
        )

    for rec in payload.get("recipients", []):
        codes = [f["code"] for f in rec.get("findings", [])]
        detail = ", ".join(codes) if codes else "no flagged rules"
        lines.append(
            f"Recipient {rec['address']} ({rec['chain']}): "
            f"score {rec['score']}/100 ({rec['tier']}) — {detail}."
        )

    if not lines:
        lines.append("No wallet verdicts were generated.")
    lines.append(f"Action: {expected_action}")
    return "\n".join(lines)

async def summarize_audit(
    payload: dict,
    expected_action: str,
    llm_profile_ids: list[str] | None = None,
    llm_rotate: bool = False,
) -> tuple[str, str, list[str]]:
    body = json.dumps(payload, indent=2)
    errors: list[str] = []

    for profile in _select_chain(llm_profile_ids, llm_rotate=llm_rotate):
        try:
            raw = await call_profile(profile, body)
            return (
                enforce_action_consistency(raw, expected_action),
                f"llm:{profile.provider}:{profile.model}",
                [],
            )
        except Exception as exc:
            errors.append(f"{profile.name} ({profile.provider}): {exc}")

    warning = (
        "LLM explanation unavailable; used deterministic template fallback ("
        + "; ".join(errors)
        + ")"
    )
    return (
        build_deterministic_summary(payload, expected_action),
        "deterministic_template",
        [warning],
    )
