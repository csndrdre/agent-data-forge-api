"""Tools 6-10: FinTech, Compliance & Business Validation (IBAN/BIC, VAT/Luhn, Invoice Calc, Phone, URL Clean)."""

from __future__ import annotations

import re
import urllib.parse
from decimal import Decimal, ROUND_HALF_UP
from typing import Any

# ---------------------------------------------------------------------------
# Tool 6: ISO 13616 IBAN Mod-97 & ISO 9362 BIC/SWIFT Validator
# ---------------------------------------------------------------------------
_IBAN_LENGTHS: dict[str, int] = {
    "AL": 28, "AD": 24, "AT": 20, "AZ": 28, "BH": 22, "BY": 28, "BE": 16, "BA": 20,
    "BR": 29, "BG": 22, "CR": 22, "HR": 21, "CY": 28, "CZ": 24, "DK": 18, "DO": 28,
    "EE": 20, "FO": 18, "FI": 18, "FR": 27, "GE": 22, "DE": 22, "GI": 23, "GR": 27,
    "GL": 18, "GT": 28, "HU": 28, "IS": 26, "IQ": 23, "IE": 22, "IL": 23, "IT": 27,
    "JO": 30, "KZ": 20, "XK": 20, "KW": 30, "LV": 21, "LB": 28, "LI": 21, "LT": 20,
    "LU": 20, "MT": 31, "MR": 27, "MU": 30, "MD": 24, "MC": 27, "ME": 22, "NL": 18,
    "MK": 19, "NO": 15, "PK": 24, "PS": 29, "PL": 28, "PT": 25, "QA": 29, "RO": 24,
    "LC": 32, "SM": 27, "ST": 25, "SA": 24, "RS": 22, "SC": 31, "SK": 24, "SI": 19,
    "ES": 24, "SE": 24, "CH": 21, "TN": 24, "TR": 26, "UA": 29, "AE": 23, "GB": 22,
    "VA": 22, "VG": 24,
}
_SEPA_COUNTRIES = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IS",
    "IE", "IT", "LV", "LI", "LT", "LU", "MT", "MC", "NL", "NO", "PL", "PT", "RO", "SM",
    "SK", "SI", "ES", "SE", "CH", "GB", "AD", "VA",
}


def validate_iban_bic(iban: str | None = None, bic: str | None = None) -> dict[str, Any]:
    if not iban and not bic:
        raise ValueError("Provide 'iban' and/or 'bic'.")
    result: dict[str, Any] = {}
    if iban:
        clean = re.sub(r"[\s-]+", "", iban).upper()
        cc = clean[:2]
        expected_len = _IBAN_LENGTHS.get(cc)
        errors: list[str] = []
        if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$", clean):
            errors.append("Invalid IBAN character structure.")
        if expected_len and len(clean) != expected_len:
            errors.append(f"Expected length {expected_len} for {cc}, got {len(clean)}.")
        mod97_ok = False
        if not errors:
            rearranged = clean[4:] + clean[:4]
            numeric = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
            mod97_ok = (int(numeric) % 97) == 1
            if not mod97_ok:
                errors.append("ISO 7064 Mod-97-10 checksum failed.")
        result["iban"] = {
            "valid": len(errors) == 0,
            "country_code": cc,
            "check_digits": clean[2:4],
            "bban": clean[4:],
            "sepa_member": cc in _SEPA_COUNTRIES,
            "formatted": " ".join(clean[i : i + 4] for i in range(0, len(clean), 4)),
            "errors": errors,
        }
    if bic:
        b = re.sub(r"\s+", "", bic).upper()
        ok = bool(re.match(r"^[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$", b))
        result["bic"] = {
            "valid": ok,
            "normalized": b,
            "bank_code": b[:4] if ok else None,
            "country_code": b[4:6] if ok else None,
            "location_code": b[6:8] if ok else None,
            "branch_code": (b[8:11] if len(b) == 11 else "XXX") if ok else None,
        }
    return result


# ---------------------------------------------------------------------------
# Tool 7: EU/UK VAT Format Validator + Luhn Checksum & BIN Network Detector
# ---------------------------------------------------------------------------
_VAT_PATTERNS: dict[str, str] = {
    "AT": r"^ATU\d{8}$", "BE": r"^BE[01]\d{9}$", "BG": r"^BG\d{9,10}$", "CY": r"^CY\d{8}[A-Z]$",
    "CZ": r"^CZ\d{8,10}$", "DE": r"^DE\d{9}$", "DK": r"^DK\d{8}$", "EE": r"^EE\d{9}$",
    "EL": r"^EL\d{9}$", "GR": r"^GR\d{9}$", "ES": r"^ES[A-Z0-9]\d{7}[A-Z0-9]$", "FI": r"^FI\d{8}$",
    "FR": r"^FR[A-HJ-NP-Z0-9]{2}\d{9}$", "HR": r"^HR\d{11}$", "HU": r"^HU\d{8}$",
    "IE": r"^IE(\d{7}[A-W]{1,2}|\d[A-Z+*]\d{5}[A-W])$", "IT": r"^IT\d{11}$", "LT": r"^LT(\d{9}|\d{12})$",
    "LU": r"^LU\d{8}$", "LV": r"^LV\d{11}$", "MT": r"^MT\d{8}$", "NL": r"^NL\d{9}B\d{2}$",
    "PL": r"^PL\d{10}$", "PT": r"^PT\d{9}$", "RO": r"^RO\d{2,10}$", "SE": r"^SE\d{12}$",
    "SI": r"^SI\d{8}$", "SK": r"^SK\d{10}$", "GB": r"^GB(\d{9}|\d{12}|GD\d{3}|HA\d{3})$",
    "CH": r"^CHE\d{9}(MWST|TVA|IVA)?$", "NO": r"^NO\d{9}MVA$",
}


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or len(digits) < 2:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _detect_card_network(digits: str) -> str:
    n = len(digits)
    if digits.startswith("4") and n in (13, 16, 19):
        return "Visa"
    if (re.match(r"^5[1-5]", digits) or (2221 <= int(digits[:4] or 0) <= 2720)) and n == 16:
        return "Mastercard"
    if re.match(r"^3[47]", digits) and n == 15:
        return "American Express"
    if re.match(r"^(6011|65|64[4-9])", digits) and n in (16, 19):
        return "Discover"
    if re.match(r"^35(2[89]|[3-8])", digits) and n in (16, 19):
        return "JCB"
    if n == 15 and digits.isdigit():
        return "IMEI/Identifier"
    return "Unknown"


def validate_vat_or_luhn(vat_number: str | None = None, luhn_number: str | None = None) -> dict[str, Any]:
    if not vat_number and not luhn_number:
        raise ValueError("Provide 'vat_number' and/or 'luhn_number'.")
    out: dict[str, Any] = {}
    if vat_number:
        v = re.sub(r"[\s.-]+", "", vat_number).upper()
        cc = "CH" if v.startswith("CHE") else v[:2]
        pat = _VAT_PATTERNS.get(cc)
        out["vat"] = {
            "normalized": v,
            "country_code": cc,
            "supported_country": pat is not None,
            "valid_format": bool(pat and re.match(pat, v)),
        }
    if luhn_number:
        digits = re.sub(r"[\s-]+", "", luhn_number)
        valid = _luhn_valid(digits)
        masked = ("*" * max(0, len(digits) - 4)) + digits[-4:] if len(digits) >= 4 else "****"
        out["luhn"] = {
            "valid_checksum": valid,
            "digit_count": len(digits),
            "network_or_type": _detect_card_network(digits) if digits.isdigit() else "Invalid",
            "masked": masked,
        }
    return out


# ---------------------------------------------------------------------------
# Tool 8: Penny-Exact Decimal Invoice & Tax Calculator
# ---------------------------------------------------------------------------
def _q2(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def calculate_invoice(
    items: list[dict[str, Any]],
    currency: str = "USD",
    tax_inclusive: bool = False,
    invoice_discount_pct: float = 0.0,
    shipping: float = 0.0,
    shipping_tax_rate_pct: float = 0.0,
) -> dict[str, Any]:
    if not items:
        raise ValueError("Invoice must include at least one line item.")
    if len(items) > 500:
        raise ValueError("Maximum 500 line items per request.")

    d_disc = Decimal(str(invoice_discount_pct)) / Decimal("100")
    if d_disc < 0 or d_disc > 1:
        raise ValueError("invoice_discount_pct must be between 0 and 100.")

    computed_lines: list[dict[str, Any]] = []
    tax_buckets: dict[str, Decimal] = {}
    subtotal_net = Decimal("0.00")
    total_tax = Decimal("0.00")

    for idx, it in enumerate(items, start=1):
        qty = Decimal(str(it.get("quantity", 1)))
        unit = Decimal(str(it.get("unit_price", 0)))
        line_disc_pct = Decimal(str(it.get("discount_pct", 0)))
        tax_pct = Decimal(str(it.get("tax_rate_pct", 0)))
        if qty < 0 or unit < 0 or line_disc_pct < 0 or line_disc_pct > 100 or tax_pct < 0:
            raise ValueError(f"Line item {idx} contains invalid negative or out-of-range numeric value.")

        raw_total = qty * unit * (Decimal("1") - line_disc_pct / Decimal("100"))
        after_inv_disc = raw_total * (Decimal("1") - d_disc)
        rate = tax_pct / Decimal("100")
        if tax_inclusive and rate > 0:
            net = _q2(after_inv_disc / (Decimal("1") + rate))
            tax = _q2(after_inv_disc - net)
            gross = _q2(after_inv_disc)
        else:
            net = _q2(after_inv_disc)
            tax = _q2(net * rate)
            gross = _q2(net + tax)

        subtotal_net += net
        total_tax += tax
        tkey = f"{tax_pct.normalize()}%"
        tax_buckets[tkey] = tax_buckets.get(tkey, Decimal("0.00")) + tax
        computed_lines.append({
            "line": idx,
            "description": str(it.get("description") or f"Item {idx}"),
            "quantity": str(qty),
            "unit_price": str(_q2(unit)),
            "net_amount": str(net),
            "tax_rate_pct": str(tax_pct),
            "tax_amount": str(tax),
            "gross_amount": str(gross),
        })

    ship_net = _q2(Decimal(str(shipping)))
    ship_rate = Decimal(str(shipping_tax_rate_pct)) / Decimal("100")
    ship_tax = _q2(ship_net * ship_rate) if ship_net > 0 else Decimal("0.00")
    if ship_tax > 0:
        sk = f"{Decimal(str(shipping_tax_rate_pct)).normalize()}%"
        tax_buckets[sk] = tax_buckets.get(sk, Decimal("0.00")) + ship_tax

    grand_tax = _q2(total_tax + ship_tax)
    grand_total = _q2(subtotal_net + ship_net + grand_tax)
    return {
        "currency": currency.strip().upper() or "USD",
        "tax_inclusive_input": tax_inclusive,
        "line_count": len(computed_lines),
        "subtotal_net": str(_q2(subtotal_net)),
        "shipping_net": str(ship_net),
        "total_tax": str(grand_tax),
        "grand_total": str(grand_total),
        "tax_breakdown": {k: str(_q2(v)) for k, v in tax_buckets.items()},
        "lines": computed_lines,
    }


# ---------------------------------------------------------------------------
# Tool 9: International E.164 Phone Number Parser & Normalizer
# ---------------------------------------------------------------------------
_CALLING_CODES: dict[str, tuple[str, str]] = {
    "1": ("US/CA", "United States / Canada"), "44": ("GB", "United Kingdom"), "49": ("DE", "Germany"),
    "33": ("FR", "France"), "39": ("IT", "Italy"), "34": ("ES", "Spain"), "31": ("NL", "Netherlands"),
    "40": ("RO", "Romania"), "48": ("PL", "Poland"), "41": ("CH", "Switzerland"), "43": ("AT", "Austria"),
    "32": ("BE", "Belgium"), "46": ("SE", "Sweden"), "47": ("NO", "Norway"), "45": ("DK", "Denmark"),
    "358": ("FI", "Finland"), "353": ("IE", "Ireland"), "351": ("PT", "Portugal"), "30": ("GR", "Greece"),
    "420": ("CZ", "Czechia"), "36": ("HU", "Hungary"), "359": ("BG", "Bulgaria"), "385": ("HR", "Croatia"),
    "380": ("UA", "Ukraine"), "90": ("TR", "Turkey"), "61": ("AU", "Australia"), "64": ("NZ", "New Zealand"),
    "81": ("JP", "Japan"), "82": ("KR", "South Korea"), "65": ("SG", "Singapore"), "91": ("IN", "India"),
    "55": ("BR", "Brazil"), "52": ("MX", "Mexico"), "971": ("AE", "United Arab Emirates"), "972": ("IL", "Israel"),
    "27": ("ZA", "South Africa"), "234": ("NG", "Nigeria"), "62": ("ID", "Indonesia"), "63": ("PH", "Philippines"),
}
_COUNTRY_TO_CC = {v[0].split("/")[0]: k for k, v in _CALLING_CODES.items()}
_COUNTRY_TO_CC["CA"] = "1"


def parse_phone_number(phone: str, default_country: str | None = None) -> dict[str, Any]:
    raw = phone.strip()
    if not raw:
        raise ValueError("Phone number cannot be empty.")
    has_plus = raw.startswith("+") or raw.startswith("00")
    digits = re.sub(r"\D+", "", raw)
    if raw.startswith("00"):
        digits = digits[2:]

    cc = None
    national = digits
    if has_plus:
        for length in (3, 2, 1):
            if digits[:length] in _CALLING_CODES:
                cc = digits[:length]
                national = digits[length:]
                break
    elif default_country:
        hint = default_country.strip().upper()
        cc = _COUNTRY_TO_CC.get(hint)
        if cc:
            if national.startswith("0") and cc != "39":
                national = national.lstrip("0")
            elif national.startswith(cc) and len(national) >= 11:
                national = national[len(cc) :]

    full_digits = (cc or "") + national
    valid_e164 = bool(cc) and 7 <= len(full_digits) <= 15
    e164 = f"+{full_digits}" if valid_e164 else None
    region, country_name = _CALLING_CODES.get(cc or "", (None, None))
    intl_fmt = f"+{cc} {national[:3]} {national[3:6]} {national[6:]}".strip() if valid_e164 else None
    return {
        "valid_e164": valid_e164,
        "calling_code": f"+{cc}" if cc else None,
        "region_code": region,
        "country_name": country_name,
        "national_number": national,
        "e164": e164,
        "international_formatted": intl_fmt,
        "rfc3966_uri": f"tel:{e164}" if e164 else None,
    }


# ---------------------------------------------------------------------------
# Tool 10: URL Canonicalizer, Tracking-Param Stripper & Phishing Auditor
# ---------------------------------------------------------------------------
_TRACKING_PREFIXES = ("utm_", "mtm_", "pk_", "ga_", "hsa_", "mc_")
_TRACKING_EXACT = {
    "fbclid", "gclid", "dclid", "gbraid", "wbraid", "msclkid", "yclid", "twclid", "ttclid",
    "igshid", "si", "ref_src", "ref_url", "spm", "vero_id", "oly_anon_id", "oly_enc_id",
    "_hsenc", "_hsmi", "mkt_tok", "trk", "scid", "s_cid",
}


def canonicalize_url(url: str) -> dict[str, Any]:
    raw = url.strip()
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must be a valid http:// or https:// address.")

    scheme = parsed.scheme.lower()
    host_ascii = parsed.hostname.lower().rstrip(".")
    try:
        host_unicode = host_ascii.encode("ascii").decode("idna")
    except Exception:
        host_unicode = host_ascii

    port_part = ""
    if parsed.port and not ((scheme == "http" and parsed.port == 80) or (scheme == "https" and parsed.port == 443)):
        port_part = f":{parsed.port}"

    orig_params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    kept, stripped = [], []
    for k, v in orig_params:
        kl = k.lower()
        if kl in _TRACKING_EXACT or any(kl.startswith(p) for p in _TRACKING_PREFIXES):
            stripped.append(k)
        else:
            kept.append((k, v))
    kept.sort(key=lambda kv: (kv[0], kv[1]))
    clean_query = urllib.parse.urlencode(kept)
    clean_path = re.sub(r"/{2,}", "/", parsed.path or "/")
    if clean_path != "/" and clean_path.endswith("/"):
        clean_path = clean_path.rstrip("/")

    canonical = urllib.parse.urlunparse((scheme, f"{host_ascii}{port_part}", clean_path, "", clean_query, ""))
    warnings: list[str] = []
    if parsed.username or parsed.password:
        warnings.append("URL contains embedded userinfo (@); common phishing obfuscation signal.")
    if "xn--" in host_ascii:
        warnings.append(f"IDN Punycode host detected ({host_ascii} -> {host_unicode}); inspect for homograph spoofing.")
    if scheme == "http":
        warnings.append("Unencrypted http:// scheme.")

    return {
        "canonical_url": canonical,
        "scheme": scheme,
        "hostname_ascii": host_ascii,
        "hostname_unicode": host_unicode,
        "path": clean_path,
        "query_params": dict(kept),
        "stripped_tracking_params": stripped,
        "security_warnings": warnings,
    }
