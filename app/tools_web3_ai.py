"""Tools 16-20: Web3 On-Chain (Base/EVM, Solana, ABI Calldata) & AI-Agent Primitives (Regex Guard, RAG Chunker)."""

from __future__ import annotations

import json
import re
import urllib.request
from typing import Any

# ---------------------------------------------------------------------------
# Tool 16: Live EVM Wallet Balance & USDC Inspector (Base / Ethereum / Arbitrum / Optimism)
# ---------------------------------------------------------------------------
_EVM_CHAINS: dict[str, dict[str, Any]] = {
    "base": {
        "chain_id": 8453,
        "rpcs": ["https://mainnet.base.org", "https://base.llamarpc.com"],
        "usdc": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    },
    "ethereum": {
        "chain_id": 1,
        "rpcs": ["https://ethereum-rpc.publicnode.com", "https://eth.llamarpc.com"],
        "usdc": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    },
    "arbitrum": {
        "chain_id": 42161,
        "rpcs": ["https://arb1.arbitrum.io/rpc", "https://arbitrum-one-rpc.publicnode.com"],
        "usdc": "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    },
    "optimism": {
        "chain_id": 10,
        "rpcs": ["https://mainnet.optimism.io", "https://optimism-rpc.publicnode.com"],
        "usdc": "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
    },
}


def _rpc_post(rpcs: list[str], payload: Any) -> Any:
    last_err: Exception | None = None
    for rpc in rpcs:
        try:
            req = urllib.request.Request(
                rpc,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "AgentDataForge/1.0"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                return json.loads(r.read().decode("utf-8"))
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"All RPC endpoints failed: {last_err}")


def inspect_evm_wallet(address: str, chain: str = "base") -> dict[str, Any]:
    addr = address.strip()
    if not re.match(r"^0x[0-9a-fA-F]{40}$", addr):
        raise ValueError("Invalid EVM address (expected 0x + 40 hex characters).")
    c = chain.strip().lower()
    cfg = _EVM_CHAINS.get(c)
    if not cfg:
        raise ValueError(f"Unsupported chain '{chain}'. Supported: {sorted(_EVM_CHAINS)}")

    padded_addr = addr[2:].lower().rjust(64, "0")
    balance_of_data = "0x70a08231" + padded_addr
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [addr, "latest"]},
        {"jsonrpc": "2.0", "id": 2, "method": "eth_call", "params": [{"to": cfg["usdc"], "data": balance_of_data}, "latest"]},
        {"jsonrpc": "2.0", "id": 3, "method": "eth_getTransactionCount", "params": [addr, "latest"]},
        {"jsonrpc": "2.0", "id": 4, "method": "eth_getCode", "params": [addr, "latest"]},
    ]
    raw_res = _rpc_post(cfg["rpcs"], batch)
    by_id = {item["id"]: item.get("result") for item in raw_res if isinstance(item, dict)}

    wei = int(by_id.get(1) or "0x0", 16)
    usdc_raw = int(by_id.get(2) or "0x0", 16)
    nonce = int(by_id.get(3) or "0x0", 16)
    code = str(by_id.get(4) or "0x")
    return {
        "chain": c,
        "chain_id": cfg["chain_id"],
        "address": addr,
        "account_type": "smart_contract" if len(code) > 2 else "eoa",
        "tx_nonce": nonce,
        "native_eth": round(wei / 1e18, 8),
        "usdc_contract": cfg["usdc"],
        "usdc_balance": round(usdc_raw / 1e6, 6),
    }


# ---------------------------------------------------------------------------
# Tool 17: Live Solana Mainnet Wallet Balance & SPL USDC Inspector
# ---------------------------------------------------------------------------
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_SOLANA_RPCS = ["https://api.mainnet-beta.solana.com", "https://solana-rpc.publicnode.com"]
_SOLANA_USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"


def _is_valid_solana_address(addr: str) -> bool:
    if not (32 <= len(addr) <= 44) or any(c not in _B58_ALPHABET for c in addr):
        return False
    n = 0
    for c in addr:
        n = n * 58 + _B58_ALPHABET.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    leading_zeros = len(addr) - len(addr.lstrip("1"))
    return (leading_zeros + len(raw)) == 32


def inspect_solana_wallet(address: str) -> dict[str, Any]:
    addr = address.strip()
    if not _is_valid_solana_address(addr):
        raise ValueError("Invalid Solana Base58 public key (expected 32-byte Ed25519 address).")

    sol_resp = _rpc_post(_SOLANA_RPCS, {"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [addr]})
    lamports = int((sol_resp.get("result") or {}).get("value") or 0)

    tok_resp = _rpc_post(
        _SOLANA_RPCS,
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "getTokenAccountsByOwner",
            "params": [addr, {"mint": _SOLANA_USDC_MINT}, {"encoding": "jsonParsed"}],
        },
    )
    usdc_total = 0.0
    ata_count = 0
    for acc in (tok_resp.get("result") or {}).get("value") or []:
        ata_count += 1
        amt = (((acc.get("account") or {}).get("data") or {}).get("parsed") or {}).get("info", {}).get("tokenAmount", {})
        usdc_total += float(amt.get("uiAmount") or 0.0)

    return {
        "network": "solana-mainnet",
        "address": addr,
        "sol_balance": round(lamports / 1e9, 9),
        "usdc_mint": _SOLANA_USDC_MINT,
        "usdc_balance": round(usdc_total, 6),
        "usdc_token_accounts": ata_count,
    }


# ---------------------------------------------------------------------------
# Tool 18: EVM ABI Calldata Decoder (ERC-20, ERC-721, EIP-3009, WETH)
# ---------------------------------------------------------------------------
_KNOWN_SELECTORS: dict[str, tuple[str, list[tuple[str, str]]]] = {
    "0xa9059cbb": ("transfer(address,uint256)", [("to", "address"), ("amount", "uint256")]),
    "0x095ea7b3": ("approve(address,uint256)", [("spender", "address"), ("amount", "uint256")]),
    "0x23b872dd": ("transferFrom(address,address,uint256)", [("from", "address"), ("to", "address"), ("amount", "uint256")]),
    "0x70a08231": ("balanceOf(address)", [("account", "address")]),
    "0xdd62ed3e": ("allowance(address,address)", [("owner", "address"), ("spender", "address")]),
    "0x42842e0e": ("safeTransferFrom(address,address,uint256)", [("from", "address"), ("to", "address"), ("tokenId", "uint256")]),
    "0xe3ee160e": ("transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)", [
        ("from", "address"), ("to", "address"), ("value", "uint256"), ("validAfter", "uint256"),
        ("validBefore", "uint256"), ("nonce", "bytes32"), ("v", "uint8"), ("r", "bytes32"), ("s", "bytes32"),
    ]),
    "0xef55bec6": ("receiveWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)", [
        ("from", "address"), ("to", "address"), ("value", "uint256"), ("validAfter", "uint256"),
        ("validBefore", "uint256"), ("nonce", "bytes32"), ("v", "uint8"), ("r", "bytes32"), ("s", "bytes32"),
    ]),
    "0x2e1a7d4d": ("withdraw(uint256)", [("wad", "uint256")]),
    "0xd0e30db0": ("deposit()", []),
}


def decode_abi_calldata(calldata: str) -> dict[str, Any]:
    raw = calldata.strip().lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    if len(raw) < 8 or not re.match(r"^[0-9a-f]+$", raw) or len(raw) % 2 != 0:
        raise ValueError("Invalid hex calldata (need at least 4-byte selector).")

    selector = "0x" + raw[:8]
    body = raw[8:]
    words = [body[i : i + 64] for i in range(0, len(body), 64) if len(body[i : i + 64]) == 64]
    spec = _KNOWN_SELECTORS.get(selector)
    decoded: dict[str, Any] = {}
    human_amounts: dict[str, Any] = {}

    if spec:
        sig, params = spec
        for idx, (pname, ptype) in enumerate(params):
            if idx >= len(words):
                break
            w = words[idx]
            if ptype == "address":
                decoded[pname] = "0x" + w[24:]
            elif ptype in ("uint256", "uint8"):
                val = int(w, 16)
                decoded[pname] = str(val)
                if pname in ("amount", "value", "wad"):
                    human_amounts[pname] = {
                        "if_6_decimals_usdc": round(val / 1e6, 6),
                        "if_18_decimals_eth": round(val / 1e18, 8),
                    }
            else:
                decoded[pname] = "0x" + w
    else:
        sig = "unknown"

    return {
        "selector": selector,
        "known_function": spec is not None,
        "signature": sig,
        "word_count": len(words),
        "decoded_args": decoded,
        "human_amount_previews": human_amounts,
        "raw_words": ["0x" + w for w in words[:16]],
    }


# ---------------------------------------------------------------------------
# Tool 19: ReDoS-Safe Regex Tester & Catastrophic Backtracking Auditor
# ---------------------------------------------------------------------------
_REDOS_PATTERNS = [
    (r"\([^)]*[+*][^)]*\)[+*?{]", "nested_quantifier"),
    (r"\([^)]*\|[^)]*\)[+*]{1,2}", "alternation_quantifier"),
    (r"(\.\*){2,}", "multiple_greedy_wildcards"),
]


def test_and_explain_regex(pattern: str, text: str, flags: str = "", replace_with: str | None = None) -> dict[str, Any]:
    if not pattern:
        raise ValueError("Regex pattern cannot be empty.")
    if len(pattern) > 500:
        raise ValueError("Regex pattern exceeds 500 characters.")
    if len(text) > 100_000:
        raise ValueError("Input text exceeds 100 KB limit.")

    redos_risks = [label for rp, label in _REDOS_PATTERNS if re.search(rp, pattern)]
    if redos_risks:
        return {
            "valid_regex": True,
            "redos_risk": "high",
            "redos_signals": redos_risks,
            "executed": False,
            "detail": "Execution refused to prevent ReDoS catastrophic backtracking; simplify nested quantifiers.",
        }

    re_flags = 0
    for ch in flags.lower():
        if ch == "i":
            re_flags |= re.IGNORECASE
        elif ch == "m":
            re_flags |= re.MULTILINE
        elif ch == "s":
            re_flags |= re.DOTALL

    try:
        rx = re.compile(pattern, re_flags)
    except re.error as exc:
        raise ValueError(f"Invalid regex syntax: {exc}") from exc

    matches: list[dict[str, Any]] = []
    for m in rx.finditer(text):
        matches.append({
            "match": m.group(0),
            "start": m.start(),
            "end": m.end(),
            "groups": list(m.groups()),
            "named_groups": m.groupdict(),
        })
        if len(matches) >= 200:
            break

    out: dict[str, Any] = {
        "valid_regex": True,
        "redos_risk": "low",
        "redos_signals": [],
        "executed": True,
        "match_count": len(matches),
        "matches": matches,
    }
    if replace_with is not None:
        out["replaced_text"] = rx.sub(replace_with, text, count=500)
    return out


# ---------------------------------------------------------------------------
# Tool 20: Smart Token-Aware RAG & Markdown Document Chunker
# ---------------------------------------------------------------------------
def _est_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4) if text else 0


def chunk_for_rag(text: str, chunk_tokens: int = 256, overlap_tokens: int = 32) -> dict[str, Any]:
    if not text or not text.strip():
        raise ValueError("Text cannot be empty.")
    if len(text) > 500_000:
        raise ValueError("Input text exceeds 500 KB limit.")
    chunk_tokens = max(32, min(4096, int(chunk_tokens)))
    overlap_tokens = max(0, min(chunk_tokens // 2, int(overlap_tokens)))

    max_chars = chunk_tokens * 4
    overlap_chars = overlap_tokens * 4

    # Split into heading-aware sections first
    sections: list[tuple[str, str]] = []
    cur_heading = ""
    cur_lines: list[str] = []
    for line in text.splitlines():
        if re.match(r"^#{1,6}\s+", line.strip()):
            if cur_lines:
                sections.append((cur_heading, "\n".join(cur_lines).strip()))
            cur_heading = line.strip().lstrip("#").strip()
            cur_lines = [line]
        else:
            cur_lines.append(line)
    if cur_lines:
        sections.append((cur_heading, "\n".join(cur_lines).strip()))

    chunks: list[dict[str, Any]] = []
    char_cursor = 0
    for heading, body in sections:
        if not body:
            continue
        paras = [p.strip() for p in re.split(r"\n\s*\n", body) if p.strip()]
        buf = ""
        for p in paras:
            # Break oversized paragraph by sentences/words
            parts = [p] if len(p) <= max_chars else re.findall(rf".{{1,{max_chars}}}(?:\s+|$)", p, flags=re.DOTALL)
            for part in parts:
                part = part.strip()
                if not part:
                    continue
                if buf and (len(buf) + len(part) + 2) > max_chars:
                    chunks.append({
                        "index": len(chunks),
                        "heading": heading or None,
                        "text": buf,
                        "char_count": len(buf),
                        "estimated_tokens": _est_tokens(buf),
                        "approx_start_char": char_cursor,
                    })
                    char_cursor += max(1, len(buf) - overlap_chars)
                    tail = buf[-overlap_chars:].strip() if overlap_chars > 0 else ""
                    buf = (tail + "\n\n" + part).strip() if tail else part
                else:
                    buf = (buf + "\n\n" + part).strip() if buf else part
        if buf:
            chunks.append({
                "index": len(chunks),
                "heading": heading or None,
                "text": buf,
                "char_count": len(buf),
                "estimated_tokens": _est_tokens(buf),
                "approx_start_char": char_cursor,
            })
            char_cursor += len(buf)

    return {
        "chunk_count": len(chunks),
        "target_chunk_tokens": chunk_tokens,
        "overlap_tokens": overlap_tokens,
        "total_estimated_tokens": sum(c["estimated_tokens"] for c in chunks),
        "chunks": chunks,
    }
