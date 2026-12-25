"""Tools 11-15: Network, DNS, Crawlers & Infrastructure (DoH DNS, CIDR, Robots/Sitemap AI-Audit, SemVer, User-Agent)."""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any

from app.security import ensure_public_host, safe_fetch_text

# ---------------------------------------------------------------------------
# Tool 11: Live DNS-over-HTTPS Multi-Record Resolver
# ---------------------------------------------------------------------------
_DNS_TYPES = {"A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA"}


def lookup_dns_records(domain: str, record_types: list[str] | None = None) -> dict[str, Any]:
    dom = domain.strip().lower().rstrip(".")
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", dom):
        raise ValueError("Invalid public domain name.")
    types = [t.strip().upper() for t in (record_types or ["A", "AAAA", "MX", "TXT", "NS"])]
    types = [t for t in types if t in _DNS_TYPES][:8]
    if not types:
        raise ValueError(f"Specify valid record types from {sorted(_DNS_TYPES)}.")

    records: dict[str, list[dict[str, Any]]] = {}
    for rtype in types:
        url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(dom)}&type={rtype}"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "AgentDataForge/1.0"})
        with urllib.request.urlopen(req, timeout=8) as r:
            payload = json.loads(r.read().decode("utf-8"))
        ans = []
        for row in payload.get("Answer") or []:
            ans.append({"name": row.get("name"), "ttl": row.get("TTL"), "data": row.get("data")})
        records[rtype] = ans

    return {
        "domain": dom,
        "resolver": "cloudflare-doh",
        "queried_types": types,
        "records": records,
    }


# ---------------------------------------------------------------------------
# Tool 12: IPv4 & IPv6 CIDR Subnet Calculator & Splitter
# ---------------------------------------------------------------------------
def calculate_cidr_subnet(cidr: str, check_ip: str | None = None, split_prefix: int | None = None) -> dict[str, Any]:
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR block: {exc}") from exc

    total = net.num_addresses
    if net.version == 4 and net.prefixlen <= 30:
        first_usable = str(net.network_address + 1)
        last_usable = str(net.broadcast_address - 1)
        usable_hosts = total - 2
    else:
        first_usable = str(net.network_address)
        last_usable = str(net.broadcast_address)
        usable_hosts = total

    res: dict[str, Any] = {
        "cidr": str(net),
        "ip_version": net.version,
        "network_address": str(net.network_address),
        "broadcast_address": str(net.broadcast_address),
        "netmask": str(net.netmask),
        "hostmask": str(net.hostmask),
        "prefix_length": net.prefixlen,
        "total_addresses": total,
        "usable_hosts": usable_hosts,
        "first_usable": first_usable,
        "last_usable": last_usable,
        "is_private": net.is_private,
        "is_global": net.is_global,
        "is_loopback": net.is_loopback,
        "is_multicast": net.is_multicast,
    }

    if check_ip:
        ip_obj = ipaddress.ip_address(check_ip.strip())
        res["check_ip"] = {"ip": str(ip_obj), "in_subnet": ip_obj in net}

    if split_prefix is not None:
        if split_prefix <= net.prefixlen or split_prefix > net.max_prefixlen:
            raise ValueError(f"split_prefix must be between {net.prefixlen + 1} and {net.max_prefixlen}.")
        if (split_prefix - net.prefixlen) > 6:
            raise ValueError("Subnet split capped at 64 subnets (max +6 prefix bits).")
        res["subnets"] = [str(s) for s in net.subnets(new_prefix=split_prefix)]

    return res


# ---------------------------------------------------------------------------
# Tool 13: Live robots.txt + sitemap.xml & AI-Crawler Policy Inspector
# ---------------------------------------------------------------------------
_AI_BOTS = ["GPTBot", "OAI-SearchBot", "ClaudeBot", "anthropic-ai", "PerplexityBot", "Google-Extended", "CCBot"]


def inspect_robots_and_sitemap(domain_or_url: str, fetch_sitemap: bool = True) -> dict[str, Any]:
    raw = domain_or_url.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    parsed = urllib.parse.urlparse(raw)
    if not parsed.hostname:
        raise ValueError("Invalid domain or URL.")
    ensure_public_host(parsed.hostname)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    robots_url = f"{origin}/robots.txt"
    robots_found = False
    robots_text = ""
    try:
        robots_text, status, _ = safe_fetch_text(robots_url, timeout=8, max_bytes=250_000)
        robots_found = (status == 200)
    except Exception:
        robots_found = False

    groups: dict[str, dict[str, list[str]]] = {}
    sitemaps: list[str] = []
    current_agents: list[str] = []
    for line in robots_text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "user-agent":
            current_agents = [v]
            groups.setdefault(v.lower(), {"allow": [], "disallow": []})
        elif k in ("allow", "disallow") and current_agents:
            for ag in current_agents:
                groups.setdefault(ag.lower(), {"allow": [], "disallow": []})[k].append(v)
        elif k == "sitemap" and v not in sitemaps:
            sitemaps.append(v)

    ai_policy: dict[str, str] = {}
    wild = groups.get("*", {"allow": [], "disallow": []})
    for bot in _AI_BOTS:
        g = groups.get(bot.lower()) or wild
        if "/" in g["disallow"] and "/" not in g["allow"]:
            ai_policy[bot] = "disallowed"
        elif g["disallow"]:
            ai_policy[bot] = "partial"
        else:
            ai_policy[bot] = "allowed"

    sitemap_urls: list[str] = []
    if fetch_sitemap:
        target_sm = sitemaps[0] if sitemaps else f"{origin}/sitemap.xml"
        try:
            sm_xml, sm_st, _ = safe_fetch_text(target_sm, timeout=8, max_bytes=500_000)
            if sm_st == 200 and not re.search(r"<!\s*(DOCTYPE|ENTITY)\b", sm_xml, re.IGNORECASE):
                root = ET.fromstring(sm_xml.strip())
                for elem in root.iter():
                    if elem.tag.split("}", 1)[-1].lower() == "loc" and elem.text:
                        sitemap_urls.append(elem.text.strip())
                        if len(sitemap_urls) >= 100:
                            break
        except Exception:
            pass

    return {
        "origin": origin,
        "robots_found": robots_found,
        "user_agent_group_count": len(groups),
        "ai_crawler_policy": ai_policy,
        "declared_sitemaps": sitemaps,
        "sitemap_sample_count": len(sitemap_urls),
        "sitemap_sample_urls": sitemap_urls[:25],
    }


# ---------------------------------------------------------------------------
# Tool 14: SemVer 2.0 Comparator, Constraint Matcher & Upgrade Risk Auditor
# ---------------------------------------------------------------------------
_SEMVER_RE = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


def _parse_sv(s: str) -> tuple[int, int, int, tuple[str, ...], str | None]:
    m = _SEMVER_RE.match(s.strip())
    if not m:
        raise ValueError(f"Invalid SemVer 2.0 version: '{s}'")
    pre = tuple(m.group(4).split(".")) if m.group(4) else ()
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), pre, m.group(5)


def _cmp_sv(a: str, b: str) -> int:
    ma, na, pa, prea, _ = _parse_sv(a)
    mb, nb, pb, preb, _ = _parse_sv(b)
    if (ma, na, pa) != (mb, nb, pb):
        return -1 if (ma, na, pa) < (mb, nb, pb) else 1
    if not prea and not preb:
        return 0
    if not prea:
        return 1
    if not preb:
        return -1
    for xa, xb in zip(prea, preb):
        if xa == xb:
            continue
        if xa.isdigit() and xb.isdigit():
            return -1 if int(xa) < int(xb) else 1
        if xa.isdigit():
            return -1
        if xb.isdigit():
            return 1
        return -1 if xa < xb else 1
    return -1 if len(prea) < len(preb) else (1 if len(prea) > len(preb) else 0)


def _satisfies_token(ver: str, tok: str) -> bool:
    t = tok.strip()
    if not t or t == "*":
        return True
    if t.startswith("^"):
        base = t[1:]
        maj, min_, pat, _, _ = _parse_sv(base)
        upper = f"{maj + 1}.0.0" if maj > 0 else (f"0.{min_ + 1}.0" if min_ > 0 else f"0.0.{pat + 1}")
        return _cmp_sv(ver, base) >= 0 and _cmp_sv(ver, upper) < 0
    if t.startswith("~"):
        base = t[1:]
        maj, min_, _, _, _ = _parse_sv(base)
        upper = f"{maj}.{min_ + 1}.0"
        return _cmp_sv(ver, base) >= 0 and _cmp_sv(ver, upper) < 0
    for op in (">=", "<=", ">", "<", "==", "="):
        if t.startswith(op):
            target = t[len(op) :].strip()
            c = _cmp_sv(ver, target)
            return {">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0, "==": c == 0, "=": c == 0}[op]
    return _cmp_sv(ver, t) == 0


def audit_semver(current: str, target: str | None = None, constraint: str | None = None, candidates: list[str] | None = None) -> dict[str, Any]:
    maj, min_, pat, pre, build = _parse_sv(current)
    res: dict[str, Any] = {
        "current": current.strip(),
        "parsed": {"major": maj, "minor": min_, "patch": pat, "prerelease": list(pre), "build": build},
    }
    if target:
        c = _cmp_sv(current, target)
        tmaj, tmin, tpat, tpre, _ = _parse_sv(target)
        if c == 0:
            risk = "identical"
        elif c > 0:
            risk = "downgrade"
        elif tmaj > maj:
            risk = "major_breaking"
        elif tmin > min_:
            risk = "minor_feature"
        elif tpat > pat:
            risk = "patch_safe"
        else:
            risk = "prerelease_transition"
        res["comparison"] = {"target": target.strip(), "cmp": c, "upgrade_risk": risk, "target_is_prerelease": bool(tpre)}

    if constraint:
        parts = [p for p in re.split(r"[,\s]+", constraint.strip()) if p]
        res["constraint"] = constraint
        res["current_satisfies"] = all(_satisfies_token(current, p) for p in parts)
        if candidates:
            matching = [v for v in candidates if all(_satisfies_token(v, p) for p in parts)]
            from functools import cmp_to_key
            matching.sort(key=cmp_to_key(_cmp_sv), reverse=True)
            res["matching_candidates"] = matching
            res["best_match"] = matching[0] if matching else None
    elif candidates:
        from functools import cmp_to_key
        ordered = sorted(candidates, key=cmp_to_key(_cmp_sv), reverse=True)
        res["sorted_desc"] = ordered
        res["highest"] = ordered[0] if ordered else None

    return res


# ---------------------------------------------------------------------------
# Tool 15: Deterministic HTTP User-Agent & AI-Bot Parser
# ---------------------------------------------------------------------------
def parse_user_agent(user_agent: str) -> dict[str, Any]:
    ua = user_agent.strip()
    if not ua:
        raise ValueError("user_agent cannot be empty.")

    ai_bots = ["GPTBot", "OAI-SearchBot", "ChatGPT-User", "ClaudeBot", "anthropic-ai", "PerplexityBot", "Google-Extended", "CCBot", "Bytespider"]
    search_bots = ["Googlebot", "Bingbot", "DuckDuckBot", "Baiduspider", "YandexBot", "Applebot"]
    http_clients = ["curl/", "python-requests", "python-urllib", "httpx/", "Go-http-client", "node-fetch", "undici", "Wget/", "PostmanRuntime"]

    is_ai_bot = False
    is_bot = False
    bot_category = None
    bot_name = None

    for b in ai_bots:
        if b.lower() in ua.lower():
            is_ai_bot = is_bot = True
            bot_category, bot_name = "ai_crawler", b
            break
    if not is_bot:
        for b in search_bots:
            if b.lower() in ua.lower():
                is_bot, bot_category, bot_name = True, "search_engine", b
                break
    if not is_bot:
        for c in http_clients:
            if c.lower() in ua.lower():
                is_bot, bot_category, bot_name = True, "http_client", c.rstrip("/")
                break
    if not is_bot and ("headlesschrome" in ua.lower() or "playwright" in ua.lower() or "puppeteer" in ua.lower()):
        is_bot, bot_category, bot_name = True, "headless_browser", "HeadlessBrowser"
    elif not is_bot and re.search(r"\b(bot|spider|crawler|slurp)\b", ua, re.IGNORECASE):
        is_bot, bot_category, bot_name = True, "generic_bot", "UnknownBot"

    browser, browser_ver = "Unknown", None
    for name, pat in [
        ("Edge", r"Edg/([\d.]+)"), ("Opera", r"OPR/([\d.]+)"), ("Chrome", r"Chrome/([\d.]+)"),
        ("Firefox", r"Firefox/([\d.]+)"), ("Safari", r"Version/([\d.]+).*Safari/"),
    ]:
        m = re.search(pat, ua)
        if m:
            browser, browser_ver = name, m.group(1)
            break

    os_name = "Unknown"
    for name, pat in [
        ("iOS", r"iPhone|iPad"), ("Android", r"Android"), ("Windows", r"Windows NT"),
        ("macOS", r"Mac OS X|Macintosh"), ("Linux", r"Linux"),
    ]:
        if re.search(pat, ua, re.IGNORECASE):
            os_name = name
            break

    if is_bot:
        device = "bot"
    elif re.search(r"iPad|Tablet", ua, re.IGNORECASE):
        device = "tablet"
    elif re.search(r"Mobile|iPhone|Android", ua, re.IGNORECASE):
        device = "mobile"
    else:
        device = "desktop"

    return {
        "browser": browser,
        "browser_version": browser_ver,
        "os": os_name,
        "device_type": device,
        "is_bot": is_bot,
        "is_ai_crawler": is_ai_bot,
        "bot_category": bot_category,
        "bot_name": bot_name,
    }
