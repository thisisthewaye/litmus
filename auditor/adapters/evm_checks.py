import httpx

async def check_evm_delegation(address: str, rpc_url: str, trusted_delegates: set[str]) -> dict:
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.post(
            rpc_url,
            json={"jsonrpc": "2.0", "id": 1, "method": "eth_getCode", "params": [address, "latest"]},
        )
        resp.raise_for_status()
        code = (resp.json().get("result") or "0x").lower()

    if code.startswith("0xef0100") and len(code) >= 48:
        delegate = "0x" + code[8:48]
        return {
            "has_eip7702": True,
            "delegate_address": delegate,
            "eip7702_or_proxy_hijack": delegate not in trusted_delegates,
        }
    return {
        "has_eip7702": False,
        "delegate_address": None,
        "eip7702_or_proxy_hijack": False,
    }
