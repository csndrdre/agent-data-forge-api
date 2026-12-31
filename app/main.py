"""
Agent Data Forge Micro-API v1.0.0 — 20 Paid Data-Format, FinTech, DNS/Network, Web3 & AI-Agent Micro-Tools.
Full x402 v2 + Bazaar ($0.01/call Base + Solana USDC), Autonomous Base USDC Instant Pass,
$10 PayPal Checkout, and RapidAPI support.
"""

from __future__ import annotations

import os
import urllib.error
from typing import Any
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel

from app.billing import (
    capture_paypal_order,
    create_paypal_order,
    get_pack_price_usd,
    is_paypal_configured,
    verify_base_usdc_tx_and_issue_key,
)
from app.security import SSRFBlockedError, get_auth_mode, get_payment_info, has_valid_alt_auth, verify_access, verify_demo_access
from app.tools_fintech import (
    calculate_invoice,
    canonicalize_url,
    parse_phone_number,
    validate_iban_bic,
    validate_vat_or_luhn,
)
from app.tools_formats import (
    convert_config_format,
    format_and_lint_sql,
    markdown_to_html,
    parse_or_build_ics,
    parse_xml_or_feed,
)
from app.tools_net import (
    audit_semver,
    calculate_cidr_subnet,
    inspect_robots_and_sitemap,
    lookup_dns_records,
    parse_user_agent,
)
from app.tools_web3_ai import (
    chunk_for_rag,
    decode_abi_calldata,
    inspect_evm_wallet,
    inspect_solana_wallet,
    test_and_explain_regex,
)
from app.mcp_http import McpPromptDef, McpToolDef, mount_mcp_http
from app.x402 import X402PaymentMiddleware, X402RouteSpec, openapi_x_payment_info

app = FastAPI(
    title="Agent Data Forge — 20-in-1 FinTech, Format, Network & Web3 Micro-API",
    version="1.3.0",
    description=(
        "20 deterministic micro-tools for AI agents, DevOps, FinTech & Web3: YAML/TOML/JSON/ENV/INI conversion, "
        "XML/RSS-to-JSON, SQL formatter & safety linter, safe Markdown-to-HTML, ICS calendar parser/generator, "
        "IBAN/BIC & EU VAT/Luhn validators, penny-exact Decimal invoice calculator, E.164 phone parser, URL canonicalizer, "
        "live DoH DNS lookup, CIDR subnet calculator, robots.txt/sitemap AI-crawler audit, SemVer evaluator, "
        "User-Agent/AI-bot parser, live Base/EVM & Solana USDC wallet balances, ABI calldata decoder, ReDoS-safe regex tester, "
        "and RAG document chunker. Pay $0.005/call via x402 v2 (Base/Solana USDC) or unlock all 45 suite tools ($3/$10/$29) via PayPal, Base USDC, or RapidAPI."
    ),
)

# ---------------------------------------------------------------------------
# Official x402 v2 + Bazaar Route Specs (All 20 Paid Endpoints, $0.01 USDC)
# ---------------------------------------------------------------------------
X402_ROUTES: dict[tuple[str, str], X402RouteSpec] = {
    ("POST", "/v1/tools/yaml-toml-convert"): X402RouteSpec(
        "POST", "/v1/tools/yaml-toml-convert",
        "Convert and lint configuration files bidirectionally between JSON, YAML, TOML, .env, and INI. Takes content, source_format, and target_format. For broken LLM JSON repair, use Agent Toolbox json-repair.",
        {"content": "name: demo\nport: 8080\n", "source_format": "yaml", "target_format": "toml"},
        {"valid": True, "source_format": "yaml", "target_format": "toml", "output": "name = \"demo\"\nport = 8080\n"},
        {"type": "object", "properties": {"content": {"type": "string"}, "source_format": {"type": "string"}, "target_format": {"type": "string"}}, "required": ["content", "source_format", "target_format"]},
    ),
    ("POST", "/v1/tools/xml-to-json"): X402RouteSpec(
        "POST", "/v1/tools/xml-to-json",
        "Parse XML, RSS 2.0, Atom, or SOAP payloads (or public feed URLs) into structured JSON with XXE protection. Takes xml_text or url. For HTML-to-Markdown conversion, use Page2MD.",
        {"xml_text": "<rss><channel><item><title>Launch</title><link>https://example.com</link></item></channel></rss>"},
        {"root_tag": "rss", "is_feed": True, "feed_item_count": 1},
        {"type": "object", "properties": {"xml_text": {"type": "string"}, "url": {"type": "string"}}},
    ),
    ("POST", "/v1/tools/sql-format-lint"): X402RouteSpec(
        "POST", "/v1/tools/sql-format-lint",
        "Pretty-format SQL, extract referenced tables/operations, and lint for unsafe AI-generated queries (unscoped DELETE/UPDATE, DROP, SELECT *, SQLi). Takes sql. For live query execution, use a database driver.",
        {"sql": "select id, email from users where active = 1"},
        {"read_only_safe": True, "tables": ["users"], "warning_count": 0},
        {"type": "object", "properties": {"sql": {"type": "string"}}, "required": ["sql"]},
    ),
    ("POST", "/v1/tools/markdown-to-html"): X402RouteSpec(
        "POST", "/v1/tools/markdown-to-html",
        "Convert GitHub-Flavored Markdown into XSS-sanitized HTML with anchor Table of Contents, word count, and reading time. Takes markdown. For HTML-to-Markdown conversion, use Page2MD.",
        {"markdown": "# Hello\n\nFast **deterministic** API."},
        {"heading_count": 1, "word_count": 4, "html": "<h1 id=\"hello\">Hello</h1>\n<p>Fast <strong>deterministic</strong> API.</p>"},
        {"type": "object", "properties": {"markdown": {"type": "string"}}, "required": ["markdown"]},
    ),
    ("POST", "/v1/tools/ics-calendar-parse"): X402RouteSpec(
        "POST", "/v1/tools/ics-calendar-parse",
        "Parse RFC-5545 iCalendar (.ics) schedules into JSON events or generate valid .ics calendar invites from JSON. Takes ics_text or events_to_generate. For recurring cron schedules, use Agent Toolbox cron-schedule.",
        {"events_to_generate": [{"summary": "Release Sync", "start": "2026-12-26T10:00:00Z", "end": "2026-12-26T10:30:00Z"}]},
        {"mode": "generate", "event_count": 1, "ics_text": "BEGIN:VCALENDAR..."},
        {"type": "object", "properties": {"ics_text": {"type": "string"}, "events_to_generate": {"type": "array"}}},
    ),
    ("POST", "/v1/tools/iban-bic-validate"): X402RouteSpec(
        "POST", "/v1/tools/iban-bic-validate",
        "Validate ISO 13616 IBAN Mod-97 checksums, SEPA membership, and ISO 9362 BIC/SWIFT bank codes. Takes iban and/or bic. For live bank account ownership KYC, use an open-banking provider.",
        {"iban": "DE89370400440532013000", "bic": "COBADEFFXXX"},
        {"iban": {"valid": True, "country_code": "DE", "sepa_member": True}, "bic": {"valid": True}},
        {"type": "object", "properties": {"iban": {"type": "string"}, "bic": {"type": "string"}}},
    ),
    ("POST", "/v1/tools/vat-luhn-validate"): X402RouteSpec(
        "POST", "/v1/tools/vat-luhn-validate",
        "Validate EU/UK/CH/NO VAT number formats and ISO/IEC 7812 Luhn checksums with card-network/IMEI detection (masked output only). Takes vat_number and/or luhn_number. For live EU VIES company registry lookup, use a tax registry API.",
        {"vat_number": "DE123456789"},
        {"vat": {"normalized": "DE123456789", "country_code": "DE", "valid_format": True}},
        {"type": "object", "properties": {"vat_number": {"type": "string"}, "luhn_number": {"type": "string"}}},
    ),
    ("POST", "/v1/tools/invoice-calc"): X402RouteSpec(
        "POST", "/v1/tools/invoice-calc",
        "Compute penny-exact Decimal invoice totals, line discounts, tax-inclusive or tax-exclusive VAT breakdowns, and shipping. Takes items and optional currency/tax_inclusive/discount/shipping. For FX rate conversion, use Agent Toolbox fx-convert.",
        {"currency": "EUR", "items": [{"description": "Pro API", "quantity": 2, "unit_price": 10.0, "tax_rate_pct": 19}]},
        {"subtotal_net": "20.00", "total_tax": "3.80", "grand_total": "23.80"},
        {"type": "object", "properties": {"items": {"type": "array"}, "currency": {"type": "string"}}, "required": ["items"]},
    ),
    ("POST", "/v1/tools/phone-parse"): X402RouteSpec(
        "POST", "/v1/tools/phone-parse",
        "Parse and normalize international phone numbers into E.164 format, country calling code, and RFC-3966 tel URI. Takes phone and optional default_country. For live SMS OTP delivery, use a telecom API.",
        {"phone": "+40 721 234 567"},
        {"valid_e164": True, "region_code": "RO", "e164": "+40721234567"},
        {"type": "object", "properties": {"phone": {"type": "string"}, "default_country": {"type": "string"}}, "required": ["phone"]},
    ),
    ("POST", "/v1/tools/url-canonicalize"): X402RouteSpec(
        "POST", "/v1/tools/url-canonicalize",
        "Canonicalize URLs, strip 35+ marketing tracking params (utm_*, fbclid, gclid), decode IDN punycode, and flag homograph/userinfo phishing risks. Takes url. For live HTTP reachability, use Agent Toolbox url-reachability.",
        {"url": "https://Example.com/docs/?utm_source=x&id=42&fbclid=abc"},
        {"canonical_url": "https://example.com/docs?id=42", "stripped_tracking_params": ["utm_source", "fbclid"]},
        {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
    ),
    ("POST", "/v1/tools/dns-lookup"): X402RouteSpec(
        "POST", "/v1/tools/dns-lookup",
        "Resolve live public DNS records (A, AAAA, CNAME, MX, TXT, NS, SOA, CAA) with TTLs via Cloudflare DNS-over-HTTPS. Takes domain and optional record_types. For email SPF/DMARC scoring, use Agent Toolbox domain-mail-config.",
        {"domain": "example.com", "record_types": ["A", "NS"]},
        {"domain": "example.com", "resolver": "cloudflare-doh", "records": {"A": []}},
        {"type": "object", "properties": {"domain": {"type": "string"}, "record_types": {"type": "array"}}, "required": ["domain"]},
    ),
    ("POST", "/v1/tools/cidr-subnet-calc"): X402RouteSpec(
        "POST", "/v1/tools/cidr-subnet-calc",
        "Calculate IPv4/IPv6 CIDR network/broadcast/usable host ranges, RFC1918 classification, IP membership, and subnet splits. Takes cidr and optional check_ip/split_prefix. For live GeoIP location, use a GeoIP database.",
        {"cidr": "10.0.0.0/24", "check_ip": "10.0.0.42"},
        {"cidr": "10.0.0.0/24", "usable_hosts": 254, "is_private": True, "check_ip": {"ip": "10.0.0.42", "in_subnet": True}},
        {"type": "object", "properties": {"cidr": {"type": "string"}, "check_ip": {"type": "string"}, "split_prefix": {"type": "integer"}}, "required": ["cidr"]},
    ),
    ("POST", "/v1/tools/robots-sitemap-inspect"): X402RouteSpec(
        "POST", "/v1/tools/robots-sitemap-inspect",
        "Fetch and parse a public site's robots.txt and sitemap.xml while auditing explicit AI-crawler policies (GPTBot, ClaudeBot, PerplexityBot, CCBot). Takes domain_or_url. For full page SEO scoring, use Agent Toolbox seo-audit.",
        {"domain_or_url": "https://example.com"},
        {"origin": "https://example.com", "ai_crawler_policy": {"GPTBot": "allowed", "ClaudeBot": "allowed"}},
        {"type": "object", "properties": {"domain_or_url": {"type": "string"}, "fetch_sitemap": {"type": "boolean"}}, "required": ["domain_or_url"]},
    ),
    ("POST", "/v1/tools/semver-audit"): X402RouteSpec(
        "POST", "/v1/tools/semver-audit",
        "Compare SemVer 2.0 versions, classify upgrade risk (major/minor/patch), evaluate ^/~/>= constraints, and pick highest matching candidates. Takes current and optional target/constraint/candidates. For CVE lookup, use Agent Toolbox pkg-vulns.",
        {"current": "1.4.2", "target": "2.0.0", "constraint": "^1.0.0"},
        {"current_satisfies": True, "comparison": {"upgrade_risk": "major_breaking"}},
        {"type": "object", "properties": {"current": {"type": "string"}, "target": {"type": "string"}, "constraint": {"type": "string"}, "candidates": {"type": "array"}}, "required": ["current"]},
    ),
    ("POST", "/v1/tools/user-agent-parse"): X402RouteSpec(
        "POST", "/v1/tools/user-agent-parse",
        "Parse HTTP User-Agent strings into browser, OS, device class, headless-browser flag, and explicit AI-crawler identification. Takes user_agent. For IP reputation scoring, use a threat-intel API.",
        {"user_agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2"},
        {"device_type": "bot", "is_bot": True, "is_ai_crawler": True, "bot_name": "GPTBot"},
        {"type": "object", "properties": {"user_agent": {"type": "string"}}, "required": ["user_agent"]},
    ),
    ("POST", "/v1/tools/evm-wallet-balance"): X402RouteSpec(
        "POST", "/v1/tools/evm-wallet-balance",
        "Fetch live native ETH balance, canonical Native USDC balance, tx nonce, and EOA/contract type on Base, Ethereum, Arbitrum, or Optimism. Takes address and chain. For transaction broadcasting, use a wallet signer.",
        {"address": "0x314DA6322525A9fD545bA43f06c5e71fC32c061f", "chain": "base"},
        {"chain": "base", "chain_id": 8453, "account_type": "eoa", "usdc_balance": 0.0},
        {"type": "object", "properties": {"address": {"type": "string"}, "chain": {"type": "string"}}, "required": ["address"]},
    ),
    ("POST", "/v1/tools/solana-wallet-balance"): X402RouteSpec(
        "POST", "/v1/tools/solana-wallet-balance",
        "Fetch live Solana Mainnet native SOL balance and canonical SPL USDC token account balance via public RPC. Takes address. For EVM chains, use /v1/tools/evm-wallet-balance.",
        {"address": "Bdtmoydvkpxjf3Prn87YAr9eCWc7b36DpnWWUrSPf2bp"},
        {"network": "solana-mainnet", "sol_balance": 0.0, "usdc_balance": 0.0},
        {"type": "object", "properties": {"address": {"type": "string"}}, "required": ["address"]},
    ),
    ("POST", "/v1/tools/abi-calldata-decode"): X402RouteSpec(
        "POST", "/v1/tools/abi-calldata-decode",
        "Decode EVM transaction hex calldata for ERC-20, ERC-721, EIP-3009 USDC authorization, and WETH selectors with 6/18-decimal amount previews. Takes calldata. For arbitrary custom contract ABIs, supply a full ABI compiler.",
        {"calldata": "0xa9059cbb000000000000000000000000314da6322525a9fd545ba43f06c5e71fc32c061f0000000000000000000000000000000000000000000000000000000000989680"},
        {"known_function": True, "signature": "transfer(address,uint256)", "human_amount_previews": {"amount": {"if_6_decimals_usdc": 10.0}}},
        {"type": "object", "properties": {"calldata": {"type": "string"}}, "required": ["calldata"]},
    ),
    ("POST", "/v1/tools/regex-test-explain"): X402RouteSpec(
        "POST", "/v1/tools/regex-test-explain",
        "Audit regular expressions for catastrophic backtracking (ReDoS) before safely running matches, named group extraction, and replacements. Takes pattern, text, and optional flags/replace_with. For structured entity extraction, use LogStruct.",
        {"pattern": "(?P<key>[a-z]+)=(?P<val>\\d+)", "text": "port=8080 retries=3"},
        {"valid_regex": True, "redos_risk": "low", "match_count": 2},
        {"type": "object", "properties": {"pattern": {"type": "string"}, "text": {"type": "string"}, "flags": {"type": "string"}, "replace_with": {"type": "string"}}, "required": ["pattern", "text"]},
    ),
    ("POST", "/v1/tools/rag-chunker"): X402RouteSpec(
        "POST", "/v1/tools/rag-chunker",
        "Split Markdown or plain documents into heading-aware, token-bounded overlapping chunks for RAG and vector embeddings. Takes text and optional chunk_tokens/overlap_tokens. For dense vector embeddings, call an embeddings model.",
        {"text": "# Guide\n\nParagraph one.\n\n## Details\n\nParagraph two.", "chunk_tokens": 64, "overlap_tokens": 16},
        {"chunk_count": 2, "target_chunk_tokens": 64},
        {"type": "object", "properties": {"text": {"type": "string"}, "chunk_tokens": {"type": "integer"}, "overlap_tokens": {"type": "integer"}}, "required": ["text"]},
    ),
}

app.add_middleware(X402PaymentMiddleware, routes=X402_ROUTES, has_alt_auth=has_valid_alt_auth)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["PAYMENT-REQUIRED", "PAYMENT-RESPONSE", "Mcp-Session-Id"],
)

STOREFRONT_URL = "https://csndrdre.github.io/agent-toolbox-mcp/"
ALLOWED_CHECKOUT_BASES = ("https://csndrdre.github.io/agent-toolbox-mcp",)


def _resolve_checkout_base(request: Request, return_base: str | None) -> str:
    origin = str(request.base_url).rstrip("/")
    if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
        origin = "https://" + origin.removeprefix("http://")
    if return_base:
        rb = return_base.strip().rstrip("/")
        if any(rb == allowed or rb.startswith(allowed + "/") for allowed in ALLOWED_CHECKOUT_BASES) or rb == origin:
            return rb
    return origin


# ---------------------------------------------------------------------------
# Pydantic Request Models
# ---------------------------------------------------------------------------
class ConvertReq(BaseModel):
    content: str
    source_format: str
    target_format: str

class XmlReq(BaseModel):
    xml_text: str | None = None
    url: str | None = None

class SqlReq(BaseModel):
    sql: str

class MarkdownReq(BaseModel):
    markdown: str

class IcsReq(BaseModel):
    ics_text: str | None = None
    events_to_generate: list[dict[str, Any]] | None = None

class IbanBicReq(BaseModel):
    iban: str | None = None
    bic: str | None = None

class VatLuhnReq(BaseModel):
    vat_number: str | None = None
    luhn_number: str | None = None

class InvoiceReq(BaseModel):
    items: list[dict[str, Any]]
    currency: str = "USD"
    tax_inclusive: bool = False
    invoice_discount_pct: float = 0.0
    shipping: float = 0.0
    shipping_tax_rate_pct: float = 0.0

class PhoneReq(BaseModel):
    phone: str
    default_country: str | None = None

class UrlReq(BaseModel):
    url: str

class DnsReq(BaseModel):
    domain: str
    record_types: list[str] | None = None

class CidrReq(BaseModel):
    cidr: str
    check_ip: str | None = None
    split_prefix: int | None = None

class RobotsReq(BaseModel):
    domain_or_url: str
    fetch_sitemap: bool = True

class SemverReq(BaseModel):
    current: str
    target: str | None = None
    constraint: str | None = None
    candidates: list[str] | None = None

class UserAgentReq(BaseModel):
    user_agent: str

class EvmWalletReq(BaseModel):
    address: str
    chain: str = "base"

class SolanaWalletReq(BaseModel):
    address: str

class CalldataReq(BaseModel):
    calldata: str

class RegexReq(BaseModel):
    pattern: str
    text: str
    flags: str = ""
    replace_with: str | None = None

class RagChunkReq(BaseModel):
    text: str
    chunk_tokens: int = 256
    overlap_tokens: int = 32

class ClaimUsdcReq(BaseModel):
    tx_hash: str

class CaptureOrderReq(BaseModel):
    order_id: str

class DemoRunReq(BaseModel):
    tool: str
    payload: dict[str, Any]


X402_RESPONSES = {402: {"description": "Payment Required — x402 v2 USDC offer on Base Mainnet & Solana Mainnet ($0.005/call)"}}


def _handle_err(exc: Exception) -> None:
    if isinstance(exc, (SSRFBlockedError, ValueError)):
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    raise HTTPException(status_code=502, detail=f"Upstream error: {exc}") from exc


# ---------------------------------------------------------------------------
# Landing Playground, Discovery & Billing Endpoints
# ---------------------------------------------------------------------------
@app.head("/", include_in_schema=False)
def landing_head() -> Response:
    return Response(status_code=200)


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def landing() -> str:
    pay_base = os.getenv("PAY_TO_BASE_ADDRESS", "0xAe2FA2aFd29b4d080BcA71D19e956931be45d136")
    pay_sol = os.getenv("PAY_TO_SOLANA_ADDRESS", "Bdtmoydvkpxjf3Prn87YAr9eCWc7b36DpnWWUrSPf2bp")
    pack_price = get_pack_price_usd()
    pp_btn = (
        '<button class="btn" style="background:#38bdf8;color:#082f49;" onclick="buyPaypal(\'starter\')">$3 Starter (30d · 45 Tools)</button>'
        f'<button class="btn" style="background:#f59e0b;color:#111827;" onclick="buyPaypal(\'pro\')">${pack_price} Pro (1yr · All 45 Tools)</button>'
        '<button class="btn" style="background:#a855f7;color:#fff;" onclick="buyPaypal(\'agency\')">$29 Agency (1yr · 5x RPM)</button>'
        if is_paypal_configured()
        else ""
    )
    cards = "".join(
        f'<div class="tcard"><code>POST {spec.path}</code><p>{spec.description.split(".")[0]}.</p></div>'
        for (_, _), spec in X402_ROUTES.items()
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" /><meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Agent Data Forge — 20-in-1 FinTech, Format, Network &amp; Web3 Micro-API</title>
  <style>
    :root {{ --bg:#090d1a; --card:#12192d; --border:#243154; --text:#e6ecf8; --muted:#93a3c7; --accent:#34d399; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; font-family:system-ui,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
    .wrap {{ max-width:1080px; margin:0 auto; padding:36px 20px 64px; }}
    h1 {{ margin:0 0 8px; font-size:2rem; }}
    .sub {{ color:var(--muted); margin:0 0 20px; max-width:820px; }}
    .actions {{ display:flex; flex-wrap:wrap; gap:10px; margin-bottom:24px; }}
    a.btn, button.btn {{ display:inline-block; background:var(--accent); color:#052e16; border:0; text-decoration:none; padding:10px 16px; border-radius:8px; font-weight:700; cursor:pointer; }}
    a.btn.sec {{ background:var(--card); border:1px solid var(--border); color:var(--text); font-weight:600; }}
    .grid {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(240px,1fr)); gap:12px; margin-top:18px; }}
    .tcard {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }}
    .tcard code {{ color:#6ee7b7; font-size:12.5px; }}
    .tcard p {{ color:var(--muted); font-size:13px; margin:8px 0 0; }}
    .box {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px; margin-top:22px; }}
    input, select, textarea {{ background:#070a14; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:10px 12px; font-family:ui-monospace,Consolas,monospace; font-size:13px; }}
    input {{ flex:1; min-width:260px; }}
    textarea {{ width:100%; min-height:110px; resize:vertical; }}
    pre {{ background:#070a14; border:1px solid var(--border); border-radius:8px; padding:12px; overflow-x:auto; color:#a7f3d0; font-size:12.5px; max-height:260px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div style="background:linear-gradient(90deg,#064e3b,#1e1b4b);border:1px solid #34d399;border-radius:10px;padding:10px 14px;margin-bottom:18px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;font-size:0.9rem;">
      <span><strong>One Key = All 45 Tools:</strong> Your key unlocks Data Forge (20), Agent Toolbox (20), CSV Doctor (2), Page2MD (1) &amp; LogStruct (2).</span>
      <a href="{STOREFRONT_URL}" style="color:#6ee7b7;font-weight:700;text-decoration:none;">Browse Full 45-Tool Storefront &rarr;</a>
    </div>
    <h1>Agent Data Forge — 20-in-1 FinTech, Format, Network &amp; Web3 API</h1>
    <p class="sub">Wave 2 deterministic micro-tools with official <strong>x402 v2 + Bazaar</strong>: <strong>$0.005 USDC/call</strong> on Base Mainnet or Solana Mainnet (zero signup), or unlock <strong>all 45 suite tools</strong> via PayPal ($3 Starter / $10 Pro / $29 Agency), Base USDC, or RapidAPI.</p>
    <div class="actions">
      <a class="btn" href="/docs">OpenAPI 3.1 Docs (/docs)</a>
      <a class="btn sec" href="/llms.txt">llms.txt</a>
      <a class="btn sec" href="/.well-known/x402">x402 Discovery</a>
      <a class="btn sec" href="/pricing">Pricing</a>
      {pp_btn}
    </div>

    <div class="box">
      <strong>Try 4 Flagship Tools Live (Free Rate-Limited Sandbox)</strong>
      <div style="display:flex; flex-wrap:wrap; gap:8px; margin:10px 0;">
        <select id="demoTool" onchange="loadDemoPreset()">
          <option value="sql-format-lint">1. sql-format-lint (SQL safety &amp; Text-to-SQL linter)</option>
          <option value="invoice-calc">2. invoice-calc (Penny-exact Decimal VAT/tax math)</option>
          <option value="iban-bic-validate">3. iban-bic-validate (ISO 13616 IBAN Mod-97 &amp; SEPA)</option>
          <option value="yaml-toml-convert">4. yaml-toml-convert (YAML / TOML / JSON / ENV)</option>
        </select>
        <button class="btn" onclick="runDemo()">Run Live Demo</button>
      </div>
      <textarea id="demoIn"></textarea>
      <pre id="demoOut" style="margin-top:10px;">Select a tool and click "Run Live Demo"...</pre>
    </div>

    <div class="box">
      <strong>Instant Self-Serve Base Mainnet USDC Pass (Unlocks All 45 Suite Tools)</strong>
      <div style="color:#93a3c7; font-size:0.9rem; margin:6px 0 10px;">
        Send <strong>1+ USDC</strong> (30d Starter), <strong>10+ USDC</strong> (1yr Pro), or <strong>25+ USDC</strong> (1yr Agency 5x RPM) on <strong>Base Mainnet</strong> to <code>{pay_base}</code> (or pay $0.005/call via x402 on Base or Solana <code>{pay_sol}</code>):
      </div>
      <div style="display:flex; flex-wrap:wrap; gap:8px;">
        <input id="tx" placeholder="0x... Base Mainnet USDC transaction hash" />
        <button class="btn" onclick="claim()">Verify Tx &amp; Get API Key</button>
      </div>
      <pre id="out" style="display:none; margin-top:10px;"></pre>
    </div>

    <h2 style="margin-top:28px;">All 20 Live x402 v2 Micro-Tools ($0.005 USDC/call)</h2>
    <div class="grid">{cards}</div>
  </div>
  <script>
    const PRESETS = {{
      "sql-format-lint": {{"sql": "DELETE FROM users; SELECT * FROM invoices"}},
      "invoice-calc": {{"currency": "EUR", "items": [{{"description": "API Pro", "quantity": 2, "unit_price": 19.99, "tax_rate_pct": 19}}], "shipping": 5.0}},
      "iban-bic-validate": {{"iban": "DE89 3704 0044 0532 0130 00", "bic": "COBADEFFXXX"}},
      "yaml-toml-convert": {{"content": "service: forge\\nport: 8000\\n", "source_format": "yaml", "target_format": "toml"}}
    }};
    function loadDemoPreset() {{
      const t = document.getElementById('demoTool').value;
      document.getElementById('demoIn').value = JSON.stringify(PRESETS[t], null, 2);
    }}
    loadDemoPreset();
    async function runDemo() {{
      const t = document.getElementById('demoTool').value;
      const out = document.getElementById('demoOut');
      out.textContent = 'Running...';
      try {{
        const payload = JSON.parse(document.getElementById('demoIn').value);
        const r = await fetch('/v1/demo/run', {{ method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{tool:t, payload}}) }});
        out.textContent = JSON.stringify(await r.json(), null, 2);
      }} catch (e) {{
        out.textContent = 'Error: ' + e;
      }}
    }}
    async function claim() {{
      const tx = document.getElementById('tx').value.trim();
      if (!tx) return;
      const out = document.getElementById('out');
      out.style.display = 'block'; out.textContent = 'Verifying on Base Mainnet...';
      const r = await fetch('/v1/billing/usdc/claim', {{ method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{tx_hash:tx}}) }});
      out.textContent = JSON.stringify(await r.json(), null, 2);
    }}
    async function buyPaypal(tier='pro') {{
      const out = document.getElementById('out');
      out.style.display = 'block'; out.textContent = 'Creating PayPal ' + tier + ' order...';
      const r = await fetch('/v1/billing/paypal/create-order?tier=' + encodeURIComponent(tier), {{ method:'POST' }});
      const data = await r.json();
      if (data.approve_url) {{ window.location.href = data.approve_url; }}
      else {{ out.textContent = JSON.stringify(data, null, 2); }}
    }}
    (async () => {{
      const p = new URLSearchParams(window.location.search);
      if (p.get('paypal_return') === '1' && p.get('token')) {{
        const out = document.getElementById('out');
        out.style.display = 'block'; out.textContent = 'Capturing PayPal order...';
        const r = await fetch('/v1/billing/paypal/capture-order', {{ method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{order_id:p.get('token')}}) }});
        out.textContent = JSON.stringify(await r.json(), null, 2);
      }}
    }})();
  </script>
</body>
</html>"""


@app.get("/llms.txt", response_class=PlainTextResponse, include_in_schema=False)
def llms_txt(request: Request) -> str:
    origin = str(request.base_url).rstrip("/")
    if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
        origin = "https://" + origin.removeprefix("http://")
    pay_base = os.getenv("PAY_TO_BASE_ADDRESS", "0xAe2FA2aFd29b4d080BcA71D19e956931be45d136")
    pay_sol = os.getenv("PAY_TO_SOLANA_ADDRESS", "Bdtmoydvkpxjf3Prn87YAr9eCWc7b36DpnWWUrSPf2bp")
    tool_lines = "\n".join(f"- POST {origin}{path} — {spec.description.split('.')[0]}." for (_, path), spec in X402_ROUTES.items())
    return (
        f"# Agent Data Forge — 20-in-1 FinTech, Format, Network & Web3 Micro-API (v{app.version})\n\n"
        "> 20 deterministic, XXE/SSRF/ReDoS-hardened micro-tools payable per call ($0.005 USDC via x402 v2 on Base & Solana Mainnet, zero signup).\n\n"
        "## Paid Endpoints ($0.005 USDC/call)\n"
        f"{tool_lines}\n\n"
        "## Discovery & Payment\n"
        f"- Full 45-Tool Storefront & Unified Key Checkout: {STOREFRONT_URL}\n"
        f"- OpenAPI 3.1: {origin}/openapi.json\n"
        f"- x402 Discovery: {origin}/.well-known/x402\n"
        f"- Base Mainnet USDC payTo: {pay_base}\n"
        f"- Solana Mainnet USDC payTo: {pay_sol}\n"
        f"- Self-Serve Unified 45-Tool Pass: PayPal ($3 Starter / $10 Pro / $29 Agency) or Base USDC ($1 / $10 / $25) at {origin}/\n"
        f"- Remote Streamable HTTP MCP Endpoint: {origin}/mcp\n"
        "- Local stdio MCP Server (all 45 suite tools): npx -y github:csndrdre/agent-toolbox-mcp\n"
    )


@app.post("/v1/demo/run", include_in_schema=False)
def demo_run(req: DemoRunReq, _c: str = Depends(verify_demo_access)) -> dict[str, Any]:
    if len(str(req.payload).encode("utf-8")) > 12_288:
        raise HTTPException(status_code=413, detail="Demo payload limited to 12 KB.")
    try:
        if req.tool == "sql-format-lint":
            return format_and_lint_sql(str(req.payload.get("sql", "")))
        if req.tool == "invoice-calc":
            return calculate_invoice(
                list(req.payload.get("items") or []),
                str(req.payload.get("currency", "USD")),
                bool(req.payload.get("tax_inclusive", False)),
                float(req.payload.get("invoice_discount_pct", 0.0)),
                float(req.payload.get("shipping", 0.0)),
                float(req.payload.get("shipping_tax_rate_pct", 0.0)),
            )
        if req.tool == "iban-bic-validate":
            return validate_iban_bic(req.payload.get("iban"), req.payload.get("bic"))
        if req.tool == "yaml-toml-convert":
            return convert_config_format(
                str(req.payload.get("content", "")),
                str(req.payload.get("source_format", "yaml")),
                str(req.payload.get("target_format", "toml")),
            )
        raise HTTPException(status_code=400, detail="Unsupported demo tool. Choose: sql-format-lint, invoice-calc, iban-bic-validate, yaml-toml-convert.")
    except HTTPException:
        raise
    except Exception as exc:
        _handle_err(exc)


@app.head("/health", include_in_schema=False)
def health_head() -> Response:
    return Response(status_code=200)


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "agent-data-forge-api",
        "version": app.version,
        "tool_count": len(X402_ROUTES),
        "auth_mode": get_auth_mode(),
        "paypal_checkout_enabled": is_paypal_configured(),
    }


@app.get("/pricing")
def pricing() -> dict[str, Any]:
    return get_payment_info()


@app.get("/.well-known/x402", include_in_schema=False)
def x402_discovery(request: Request) -> dict[str, Any]:
    origin = str(request.base_url).rstrip("/")
    if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
        origin = "https://" + origin.removeprefix("http://")
    return {"version": 1, "resources": [f"{origin}{path}" for (_, path) in X402_ROUTES.keys()]}


@app.get("/.well-known/x402.json")
def x402_manifest(request: Request) -> dict[str, Any]:
    return {
        "service": "Agent Data Forge — 20-in-1 Micro-API",
        "version": app.version,
        "tool_count": len(X402_ROUTES),
        "resources": x402_discovery(request)["resources"],
        "payment": get_payment_info(),
    }


@app.post("/v1/billing/usdc/claim")
def usdc_claim(payload: ClaimUsdcReq) -> dict[str, Any]:
    try:
        return verify_base_usdc_tx_and_issue_key(payload.tx_hash)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Base RPC error: {exc}") from exc


@app.post("/v1/billing/paypal/create-order")
def pp_create(
    request: Request,
    tier: str = Query(default="pro"),
    return_base: str | None = Query(default=None),
) -> dict[str, Any]:
    if not is_paypal_configured():
        raise HTTPException(status_code=503, detail="PayPal checkout is not configured yet.")
    base = _resolve_checkout_base(request, return_base)
    try:
        return create_paypal_order(f"{base}/?paypal_return=1", f"{base}/?paypal_cancel=1", tier=tier)
    except urllib.error.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"PayPal API error ({exc.code}).") from exc


@app.post("/v1/billing/paypal/capture-order")
def pp_capture(payload: CaptureOrderReq) -> dict[str, Any]:
    if not is_paypal_configured():
        raise HTTPException(status_code=503, detail="PayPal checkout is not configured yet.")
    try:
        return capture_paypal_order(payload.order_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# All 20 Paid Micro-Tool Endpoints ($0.01 USDC/call via x402 v2)
# ---------------------------------------------------------------------------
@app.post("/v1/tools/yaml-toml-convert", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t01_yaml_toml(req: ConvertReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return convert_config_format(req.content, req.source_format, req.target_format)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/xml-to-json", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t02_xml_json(req: XmlReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return parse_xml_or_feed(xml_text=req.xml_text, url=req.url)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/sql-format-lint", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t03_sql_lint(req: SqlReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return format_and_lint_sql(req.sql)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/markdown-to-html", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t04_md_html(req: MarkdownReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return markdown_to_html(req.markdown)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/ics-calendar-parse", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t05_ics(req: IcsReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return parse_or_build_ics(req.ics_text, req.events_to_generate)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/iban-bic-validate", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t06_iban_bic(req: IbanBicReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return validate_iban_bic(req.iban, req.bic)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/vat-luhn-validate", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t07_vat_luhn(req: VatLuhnReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return validate_vat_or_luhn(req.vat_number, req.luhn_number)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/invoice-calc", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t08_invoice(req: InvoiceReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return calculate_invoice(req.items, req.currency, req.tax_inclusive, req.invoice_discount_pct, req.shipping, req.shipping_tax_rate_pct)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/phone-parse", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t09_phone(req: PhoneReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return parse_phone_number(req.phone, req.default_country)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/url-canonicalize", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t10_url_canon(req: UrlReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return canonicalize_url(req.url)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/dns-lookup", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t11_dns(req: DnsReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return lookup_dns_records(req.domain, req.record_types)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/cidr-subnet-calc", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t12_cidr(req: CidrReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return calculate_cidr_subnet(req.cidr, req.check_ip, req.split_prefix)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/robots-sitemap-inspect", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t13_robots(req: RobotsReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return inspect_robots_and_sitemap(req.domain_or_url, req.fetch_sitemap)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/semver-audit", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t14_semver(req: SemverReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return audit_semver(req.current, req.target, req.constraint, req.candidates)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/user-agent-parse", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t15_ua(req: UserAgentReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return parse_user_agent(req.user_agent)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/evm-wallet-balance", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t16_evm(req: EvmWalletReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return inspect_evm_wallet(req.address, req.chain)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/solana-wallet-balance", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t17_sol(req: SolanaWalletReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return inspect_solana_wallet(req.address)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/abi-calldata-decode", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t18_abi(req: CalldataReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return decode_abi_calldata(req.calldata)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/regex-test-explain", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t19_regex(req: RegexReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return test_and_explain_regex(req.pattern, req.text, req.flags, req.replace_with)
    except Exception as exc:
        _handle_err(exc)


@app.post("/v1/tools/rag-chunker", openapi_extra=openapi_x_payment_info("0.005"), responses=X402_RESPONSES)
def t20_rag(req: RagChunkReq, _c: str = Depends(verify_access)) -> dict[str, Any]:
    try:
        return chunk_for_rag(req.text, req.chunk_tokens, req.overlap_tokens)
    except Exception as exc:
        _handle_err(exc)


def _mcp_demo_try(args: dict[str, Any]) -> dict[str, Any]:
    tool_name = str(args.get("tool", "sql-format-lint"))
    payload = args.get("payload") if isinstance(args.get("payload"), dict) else {}
    if len(str(payload).encode("utf-8")) > 12_288:
        raise ValueError("Free demo payload limited to 12 KB.")
    if tool_name == "sql-format-lint":
        return format_and_lint_sql(str(payload.get("sql", "")))
    if tool_name == "invoice-calc":
        return calculate_invoice(list(payload.get("items") or []), str(payload.get("currency", "USD")), bool(payload.get("tax_inclusive", False)), float(payload.get("invoice_discount_pct", 0.0)), float(payload.get("shipping", 0.0)), float(payload.get("shipping_tax_rate_pct", 0.0)))
    if tool_name == "iban-bic-validate":
        return validate_iban_bic(payload.get("iban"), payload.get("bic"))
    if tool_name == "yaml-toml-convert":
        return convert_config_format(str(payload.get("content", "")), str(payload.get("source_format", "yaml")), str(payload.get("target_format", "toml")))
    raise ValueError("Choose demo tool: sql-format-lint, invoice-calc, iban-bic-validate, or yaml-toml-convert.")


_MCP_HANDLERS: list[tuple[str, str, str, bool, Any]] = [
    ("yaml_toml_convert", "YAML/TOML/JSON/ENV/INI Converter", "/v1/tools/yaml-toml-convert", False, lambda a: convert_config_format(str(a["content"]), str(a["source_format"]), str(a["target_format"]))),
    ("xml_to_json", "XXE-Safe XML/RSS/Atom Parser", "/v1/tools/xml-to-json", True, lambda a: parse_xml_or_feed(xml_text=a.get("xml_text"), url=a.get("url"))),
    ("sql_format_lint", "SQL Formatter & Safety Linter", "/v1/tools/sql-format-lint", False, lambda a: format_and_lint_sql(str(a["sql"]))),
    ("markdown_to_html", "XSS-Safe GFM Markdown to HTML", "/v1/tools/markdown-to-html", False, lambda a: markdown_to_html(str(a["markdown"]))),
    ("ics_calendar_parse", "RFC-5545 iCalendar Parser & Builder", "/v1/tools/ics-calendar-parse", False, lambda a: parse_or_build_ics(a.get("ics_text"), a.get("events_to_generate"))),
    ("iban_bic_validate", "ISO 13616 IBAN & BIC Validator", "/v1/tools/iban-bic-validate", False, lambda a: validate_iban_bic(a.get("iban"), a.get("bic"))),
    ("vat_luhn_validate", "EU VAT & ISO 7812 Luhn Validator", "/v1/tools/vat-luhn-validate", False, lambda a: validate_vat_or_luhn(a.get("vat_number"), a.get("luhn_number"))),
    ("invoice_calc", "Penny-Exact Decimal Invoice & VAT Calculator", "/v1/tools/invoice-calc", False, lambda a: calculate_invoice(a["items"], str(a.get("currency", "USD")), bool(a.get("tax_inclusive", False)), float(a.get("invoice_discount_pct", 0.0)), float(a.get("shipping", 0.0)), float(a.get("shipping_tax_rate_pct", 0.0)))),
    ("phone_parse", "International E.164 Phone Parser", "/v1/tools/phone-parse", False, lambda a: parse_phone_number(str(a["phone"]), a.get("default_country"))),
    ("url_canonicalize", "URL Tracking Stripper & Homograph Guard", "/v1/tools/url-canonicalize", False, lambda a: canonicalize_url(str(a["url"]))),
    ("dns_lookup", "Live Cloudflare DoH DNS Lookup", "/v1/tools/dns-lookup", True, lambda a: lookup_dns_records(str(a["domain"]), a.get("record_types"))),
    ("cidr_subnet_calc", "IPv4/IPv6 CIDR Subnet Calculator", "/v1/tools/cidr-subnet-calc", False, lambda a: calculate_cidr_subnet(str(a["cidr"]), a.get("check_ip"), a.get("split_prefix"))),
    ("robots_sitemap_inspect", "robots.txt, Sitemap & AI-Crawler Auditor", "/v1/tools/robots-sitemap-inspect", True, lambda a: inspect_robots_and_sitemap(str(a["domain_or_url"]), bool(a.get("fetch_sitemap", True)))),
    ("semver_audit", "SemVer 2.0 Upgrade & Constraint Auditor", "/v1/tools/semver-audit", False, lambda a: audit_semver(str(a["current"]), a.get("target"), a.get("constraint"), a.get("candidates"))),
    ("user_agent_parse", "User-Agent & AI-Bot Parser", "/v1/tools/user-agent-parse", False, lambda a: parse_user_agent(str(a["user_agent"]))),
    ("evm_wallet_balance", "Live Base/ETH/Arbitrum/OP Wallet Balance", "/v1/tools/evm-wallet-balance", True, lambda a: inspect_evm_wallet(str(a["address"]), str(a.get("chain", "base")))),
    ("solana_wallet_balance", "Live Solana SOL & SPL USDC Balance", "/v1/tools/solana-wallet-balance", True, lambda a: inspect_solana_wallet(str(a["address"]))),
    ("abi_calldata_decode", "EVM Hex Calldata Decoder", "/v1/tools/abi-calldata-decode", False, lambda a: decode_abi_calldata(str(a["calldata"]))),
    ("regex_test_explain", "ReDoS-Safe Regex Tester & Explainer", "/v1/tools/regex-test-explain", False, lambda a: test_and_explain_regex(str(a["pattern"]), str(a["text"]), str(a.get("flags", "")), a.get("replace_with"))),
    ("rag_chunker", "Heading-Aware RAG Document Chunker", "/v1/tools/rag-chunker", False, lambda a: chunk_for_rag(str(a["text"]), int(a.get("chunk_tokens", 256)), int(a.get("overlap_tokens", 32)))),
]

mount_mcp_http(
    app,
    server_name="agent-data-forge-api",
    server_version=app.version,
    price_label="$0.005",
    tools=[
        McpToolDef("list_payment_options", "List Payment & Unified Key Options", "Return $3/$10/$29 unified 45-tool checkout, x402 Base/Solana USDC pricing, and Base USDC pass claim details.", {"type": "object", "properties": {}}, lambda _a: get_payment_info(), x402_path=None),
        McpToolDef("demo_try_tool", "Free Live Sandbox (4 Flagship Tools)", "Run sql-format-lint, invoice-calc, iban-bic-validate, or yaml-toml-convert for free (<=12 KB, rate-limited, no API key needed).", {"type": "object", "properties": {"tool": {"type": "string", "enum": ["sql-format-lint", "invoice-calc", "iban-bic-validate", "yaml-toml-convert"]}, "payload": {"type": "object"}}, "required": ["tool", "payload"]}, _mcp_demo_try, x402_path=None),
        *[McpToolDef(name, title, X402_ROUTES[("POST", path)].description, X402_ROUTES[("POST", path)].input_schema, fn, x402_path=path, open_world=ow) for name, title, path, ow, fn in _MCP_HANDLERS],
    ],
    x402_routes=X402_ROUTES,
    prompts=[
        McpPromptDef("lint_ai_generated_sql", "Audit AI-generated SQL for destructive statements, injection patterns, and formatting.", [{"name": "sql", "description": "SQL query to audit", "required": True}], lambda a: f"Call sql_format_lint on this query and reject execution if read_only_safe is false:\n\n{a.get('sql', '')}"),
        McpPromptDef("validate_fintech_invoice_and_iban", "Validate a counterparty IBAN/BIC, VAT number, and penny-exact invoice totals.", [{"name": "iban", "description": "Counterparty IBAN", "required": True}], lambda a: f"Validate IBAN {a.get('iban', '')} using iban_bic_validate and compute exact VAT totals with invoice_calc."),
    ],
    llms_builder=llms_txt,
)
