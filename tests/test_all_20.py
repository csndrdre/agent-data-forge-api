"""Comprehensive test suite covering all 20 Agent Data Forge tools, XXE/SSRF/ReDoS guards, and x402 v2."""

from __future__ import annotations

import base64
import json
import pytest
from unittest.mock import patch
from fastapi.testclient import TestClient

from app.main import X402_ROUTES, app
from app.security import reset_rate_limits

client = TestClient(app)


@pytest.fixture(autouse=True)
def _clear_auth_env(monkeypatch):
    for var in (
        "PAY_TO_BASE_ADDRESS",
        "PAY_TO_SOLANA_ADDRESS",
        "API_KEYS",
        "TOKEN_SIGNING_SECRET",
        "RAPIDAPI_PROXY_SECRET",
        "PAYPAL_CLIENT_ID",
        "PAYPAL_CLIENT_SECRET",
    ):
        monkeypatch.delenv(var, raising=False)
    reset_rate_limits()


def test_health_discovery_and_20_tools_registered(monkeypatch):
    monkeypatch.delenv("PAY_TO_BASE_ADDRESS", raising=False)
    monkeypatch.delenv("PAY_TO_SOLANA_ADDRESS", raising=False)
    monkeypatch.delenv("API_KEYS", raising=False)
    monkeypatch.delenv("TOKEN_SIGNING_SECRET", raising=False)
    reset_rate_limits()

    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["tool_count"] == 20

    r_disc = client.get("/.well-known/x402")
    assert r_disc.status_code == 200
    assert len(r_disc.json()["resources"]) == 20

    r_home = client.get("/")
    assert r_home.status_code == 200 and "Agent Data Forge" in r_home.text


def test_tools_1_to_5_formats_and_xxe_guard(monkeypatch):
    monkeypatch.delenv("PAY_TO_BASE_ADDRESS", raising=False)
    monkeypatch.delenv("PAY_TO_SOLANA_ADDRESS", raising=False)
    reset_rate_limits()

    # 1. YAML -> TOML & ENV
    r1 = client.post("/v1/tools/yaml-toml-convert", json={"content": "name: forge\nport: 8080\n", "source_format": "yaml", "target_format": "toml"})
    assert r1.status_code == 200 and 'name = "forge"' in r1.json()["output"]
    r1b = client.post("/v1/tools/yaml-toml-convert", json={"content": "API_PORT=9000\nDEBUG=true", "source_format": "env", "target_format": "json"})
    assert r1b.status_code == 200 and r1b.json()["data"]["API_PORT"] == "9000"

    # 2. XML/RSS -> JSON + XXE block
    r2 = client.post("/v1/tools/xml-to-json", json={"xml_text": "<rss><channel><item><title>Hi</title><link>https://example.com</link></item></channel></rss>"})
    assert r2.status_code == 200 and r2.json()["is_feed"] and r2.json()["feed_item_count"] == 1
    r2_xxe = client.post("/v1/tools/xml-to-json", json={"xml_text": '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>'})
    assert r2_xxe.status_code == 400

    # 3. SQL format & safety lint
    r3_ok = client.post("/v1/tools/sql-format-lint", json={"sql": "select id from orders where status='paid'"})
    assert r3_ok.status_code == 200 and r3_ok.json()["read_only_safe"] and "orders" in r3_ok.json()["tables"]
    r3_bad = client.post("/v1/tools/sql-format-lint", json={"sql": "DELETE FROM users; DROP TABLE logs;"})
    assert r3_bad.status_code == 200 and not r3_bad.json()["read_only_safe"] and r3_bad.json()["warning_count"] >= 3

    # 4. Safe Markdown -> HTML (blocks javascript: XSS)
    r4 = client.post("/v1/tools/markdown-to-html", json={"markdown": "# Docs\n\n[Click](javascript:alert(1)) and **bold**"})
    assert r4.status_code == 200 and "javascript:" not in r4.json()["html"] and "<strong>bold</strong>" in r4.json()["html"]

    # 5. ICS generate & round-trip parse
    r5_gen = client.post("/v1/tools/ics-calendar-parse", json={"events_to_generate": [{"summary": "Demo", "start": "2026-12-26T09:00:00Z", "end": "2026-12-26T10:00:00Z"}]})
    assert r5_gen.status_code == 200 and "BEGIN:VEVENT" in r5_gen.json()["ics_text"]
    r5_parse = client.post("/v1/tools/ics-calendar-parse", json={"ics_text": r5_gen.json()["ics_text"]})
    assert r5_parse.status_code == 200 and r5_parse.json()["event_count"] == 1 and r5_parse.json()["events"][0]["summary"] == "Demo"


def test_tools_6_to_10_fintech_and_business(monkeypatch):
    monkeypatch.delenv("PAY_TO_BASE_ADDRESS", raising=False)
    monkeypatch.delenv("PAY_TO_SOLANA_ADDRESS", raising=False)
    reset_rate_limits()

    # 6. IBAN / BIC
    r6 = client.post("/v1/tools/iban-bic-validate", json={"iban": "DE89 3704 0044 0532 0130 00", "bic": "COBADEFFXXX"})
    assert r6.status_code == 200 and r6.json()["iban"]["valid"] and r6.json()["iban"]["sepa_member"] and r6.json()["bic"]["valid"]

    # 7. VAT & Luhn
    r7 = client.post("/v1/tools/vat-luhn-validate", json={"vat_number": "DE123456789", "luhn_number": "4532015112830366"})
    assert r7.status_code == 200 and r7.json()["vat"]["valid_format"] and r7.json()["luhn"]["valid_checksum"] and r7.json()["luhn"]["network_or_type"] == "Visa"
    assert "453201511283" not in r7.text

    # 8. Penny-exact Decimal Invoice
    r8 = client.post("/v1/tools/invoice-calc", json={"currency": "EUR", "items": [{"description": "Plan", "quantity": 3, "unit_price": 19.99, "tax_rate_pct": 19}], "shipping": 5.0})
    assert r8.status_code == 200 and r8.json()["subtotal_net"] == "59.97" and r8.json()["total_tax"] == "11.39" and r8.json()["grand_total"] == "76.36"

    # 9. Phone parse
    r9 = client.post("/v1/tools/phone-parse", json={"phone": "+40 721 234 567"})
    assert r9.status_code == 200 and r9.json()["valid_e164"] and r9.json()["e164"] == "+40721234567" and r9.json()["region_code"] == "RO"

    # 10. URL canonicalize & strip trackers
    r10 = client.post("/v1/tools/url-canonicalize", json={"url": "https://Example.com/a//b/?utm_source=x&fbclid=1&id=7"})
    assert r10.status_code == 200 and r10.json()["canonical_url"] == "https://example.com/a/b?id=7" and len(r10.json()["stripped_tracking_params"]) == 2


def test_tools_11_to_15_network_and_ssrf(monkeypatch):
    monkeypatch.delenv("PAY_TO_BASE_ADDRESS", raising=False)
    monkeypatch.delenv("PAY_TO_SOLANA_ADDRESS", raising=False)
    reset_rate_limits()

    # 11. DNS lookup (mock DoH)
    class _FakeResp:
        def __init__(self, body):
            self._b = body.encode()
        def read(self):
            return self._b
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    with patch("urllib.request.urlopen", return_value=_FakeResp(json.dumps({"Answer": [{"name": "example.com.", "TTL": 300, "data": "93.184.216.34"}]}))):
        r11 = client.post("/v1/tools/dns-lookup", json={"domain": "example.com", "record_types": ["A"]})
        assert r11.status_code == 200 and r11.json()["records"]["A"][0]["data"] == "93.184.216.34"

    # 12. CIDR subnet calc
    r12 = client.post("/v1/tools/cidr-subnet-calc", json={"cidr": "10.0.0.0/24", "check_ip": "10.0.0.5", "split_prefix": 26})
    assert r12.status_code == 200 and r12.json()["usable_hosts"] == 254 and r12.json()["check_ip"]["in_subnet"] and len(r12.json()["subnets"]) == 4

    # 13. Robots SSRF block
    r13_ssrf = client.post("/v1/tools/robots-sitemap-inspect", json={"domain_or_url": "http://127.0.0.1/"})
    assert r13_ssrf.status_code == 400

    # 14. SemVer audit
    r14 = client.post("/v1/tools/semver-audit", json={"current": "1.2.3", "target": "2.0.0", "constraint": "^1.0.0", "candidates": ["1.1.0", "1.9.4", "2.0.0"]})
    assert r14.status_code == 200 and r14.json()["comparison"]["upgrade_risk"] == "major_breaking" and r14.json()["best_match"] == "1.9.4"

    # 15. User-Agent AI crawler detection
    r15 = client.post("/v1/tools/user-agent-parse", json={"user_agent": "Mozilla/5.0 AppleWebKit/537.36; compatible; ClaudeBot/1.0"})
    assert r15.status_code == 200 and r15.json()["is_ai_crawler"] and r15.json()["bot_name"] == "ClaudeBot"


def test_tools_16_to_20_web3_and_ai_primitives(monkeypatch):
    monkeypatch.delenv("PAY_TO_BASE_ADDRESS", raising=False)
    monkeypatch.delenv("PAY_TO_SOLANA_ADDRESS", raising=False)
    reset_rate_limits()

    # 16. EVM wallet balance (mock RPC batch)
    fake_evm = [
        {"id": 1, "result": hex(1_500_000_000_000_000_000)},
        {"id": 2, "result": hex(12_500_000)},
        {"id": 3, "result": "0x5"},
        {"id": 4, "result": "0x"},
    ]
    with patch("app.tools_web3_ai._rpc_post", return_value=fake_evm):
        r16 = client.post("/v1/tools/evm-wallet-balance", json={"address": "0x314DA6322525A9fD545bA43f06c5e71fC32c061f", "chain": "base"})
        assert r16.status_code == 200 and r16.json()["usdc_balance"] == 12.5 and r16.json()["native_eth"] == 1.5

    # 17. Solana wallet balance (mock RPC)
    with patch("app.tools_web3_ai._rpc_post", side_effect=[
        {"result": {"value": 2_000_000_000}},
        {"result": {"value": [{"account": {"data": {"parsed": {"info": {"tokenAmount": {"uiAmount": 25.0}}}}}}]}},
    ]):
        r17 = client.post("/v1/tools/solana-wallet-balance", json={"address": "Bdtmoydvkpxjf3Prn87YAr9eCWc7b36DpnWWUrSPf2bp"})
        assert r17.status_code == 200 and r17.json()["sol_balance"] == 2.0 and r17.json()["usdc_balance"] == 25.0

    # 18. ABI calldata decode (ERC-20 transfer of 10 USDC)
    cd = "0xa9059cbb" + "314da6322525a9fd545ba43f06c5e71fc32c061f".rjust(64, "0") + hex(10_000_000)[2:].rjust(64, "0")
    r18 = client.post("/v1/tools/abi-calldata-decode", json={"calldata": cd})
    assert r18.status_code == 200 and r18.json()["known_function"] and r18.json()["human_amount_previews"]["amount"]["if_6_decimals_usdc"] == 10.0

    # 19. Regex tester + ReDoS guard
    r19 = client.post("/v1/tools/regex-test-explain", json={"pattern": r"(?P<k>[a-z]+)=(?P<v>\d+)", "text": "a=1 b=22"})
    assert r19.status_code == 200 and r19.json()["match_count"] == 2 and r19.json()["matches"][1]["named_groups"] == {"k": "b", "v": "22"}
    r19_redos = client.post("/v1/tools/regex-test-explain", json={"pattern": r"(a+)+$", "text": "aaaaaaaaaaaaaaaaaaaa!"})
    assert r19_redos.status_code == 200 and r19_redos.json()["redos_risk"] == "high" and not r19_redos.json()["executed"]

    # 20. RAG Chunker
    doc = "# Intro\n\n" + ("word " * 120) + "\n\n## Next\n\n" + ("item " * 120)
    r20 = client.post("/v1/tools/rag-chunker", json={"text": doc, "chunk_tokens": 80, "overlap_tokens": 16})
    assert r20.status_code == 200 and r20.json()["chunk_count"] >= 3


def test_x402_v2_paywall_and_settlement_all_20_routes(monkeypatch):
    monkeypatch.setenv("PAY_TO_BASE_ADDRESS", "0x314DA6322525A9fD545bA43f06c5e71fC32c061f")
    monkeypatch.setenv("PAY_TO_SOLANA_ADDRESS", "Bdtmoydvkpxjf3Prn87YAr9eCWc7b36DpnWWUrSPf2bp")
    monkeypatch.setenv("X402_SOLANA_FEE_PAYER", "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww")
    reset_rate_limits()

    for (_, path) in X402_ROUTES:
        r = client.post(path, json={})
        assert r.status_code == 402
        hdr = r.headers.get("payment-required")
        assert hdr
        offer = json.loads(base64.b64decode(hdr).decode("utf-8"))
        assert offer["x402Version"] == 2 and len(offer["accepts"]) == 2
        assert "bazaar" in offer["extensions"]

    pay_hdr = base64.b64encode(json.dumps({"x402Version": 2, "accepted": {"network": "eip155:8453"}, "payload": {}}).encode()).decode()
    with patch("app.x402._facilitator_post", side_effect=[{"isValid": True, "payer": "0xabc"}, {"success": True, "transaction": "0xtx", "payer": "0xabc"}]):
        r_paid = client.post("/v1/tools/semver-audit", json={"current": "1.0.0", "target": "1.1.0"}, headers={"PAYMENT-SIGNATURE": pay_hdr})
        assert r_paid.status_code == 200 and r_paid.json()["comparison"]["upgrade_risk"] == "minor_feature"
        assert "payment-response" in {k.lower() for k in r_paid.headers}
