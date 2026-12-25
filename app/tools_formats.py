"""Tools 1-5: Document, Markup & Data Formats (YAML/TOML/ENV/INI, XML/RSS, SQL Lint, Markdown->HTML, ICS)."""

from __future__ import annotations

import configparser
import html
import io
import json
import re
import tomllib
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any
import yaml

from app.security import safe_fetch_text


# ---------------------------------------------------------------------------
# Tool 1: YAML / TOML / JSON / ENV / INI Bidirectional Converter & Linter
# ---------------------------------------------------------------------------
def _parse_env(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        out[k] = v
    return out


def _dump_env(data: Any, prefix: str = "") -> str:
    if not isinstance(data, dict):
        raise ValueError("ENV output requires a top-level key/value object.")
    lines: list[str] = []
    for k, v in data.items():
        key = f"{prefix}_{k}" if prefix else str(k)
        key = re.sub(r"[^A-Za-z0-9_]", "_", key).upper()
        if isinstance(v, dict):
            lines.append(_dump_env(v, key))
        elif isinstance(v, (list, tuple)):
            lines.append(f'{key}={json.dumps(v)}')
        else:
            s = "" if v is None else str(v)
            if any(c in s for c in (" ", "#", "=", '"', "'", "\n")):
                s = json.dumps(s)
            lines.append(f"{key}={s}")
    return "\n".join(x for x in lines if x)


def _dump_toml_val(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, list):
        return "[" + ", ".join(_dump_toml_val(x) for x in v) + "]"
    if isinstance(v, dict):
        items = ", ".join(f"{k} = {_dump_toml_val(val)}" for k, val in v.items())
        return "{ " + items + " }"
    return json.dumps("" if v is None else str(v))


def _dump_toml(data: Any) -> str:
    if not isinstance(data, dict):
        raise ValueError("TOML output requires a top-level table/object.")
    scalars, tables = [], []
    for k, v in data.items():
        key = k if re.match(r"^[A-Za-z0-9_-]+$", str(k)) else json.dumps(str(k))
        if isinstance(v, dict):
            tables.append((key, v))
        else:
            scalars.append(f"{key} = {_dump_toml_val(v)}")
    out = list(scalars)
    for tname, tdict in tables:
        if out:
            out.append("")
        out.append(f"[{tname}]")
        for tk, tv in tdict.items():
            tkey = tk if re.match(r"^[A-Za-z0-9_-]+$", str(tk)) else json.dumps(str(tk))
            out.append(f"{tkey} = {_dump_toml_val(tv)}")
    return "\n".join(out) + "\n"


def _dump_ini(data: Any) -> str:
    if not isinstance(data, dict):
        raise ValueError("INI output requires a top-level object.")
    cp = configparser.ConfigParser()
    for k, v in data.items():
        if isinstance(v, dict):
            cp[str(k)] = {str(sk): str(sv) for sk, sv in v.items()}
        else:
            if "default" not in cp:
                cp["default"] = {}
            cp["default"][str(k)] = str(v)
    buf = io.StringIO()
    cp.write(buf)
    return buf.getvalue()


def convert_config_format(content: str, source_format: str, target_format: str) -> dict[str, Any]:
    src = source_format.strip().lower()
    dst = target_format.strip().lower()
    valid = {"json", "yaml", "toml", "env", "ini"}
    if src not in valid or dst not in valid:
        raise ValueError(f"Unsupported format. Choose from: {sorted(valid)}")
    if len(content) > 500_000:
        raise ValueError("Input exceeds 500 KB limit.")

    if src == "json":
        parsed = json.loads(content)
    elif src == "yaml":
        parsed = yaml.safe_load(content)
    elif src == "toml":
        parsed = tomllib.loads(content)
    elif src == "env":
        parsed = _parse_env(content)
    else:
        cp = configparser.ConfigParser()
        cp.read_string(content)
        parsed = {sec: dict(cp[sec]) for sec in cp.sections()}

    if dst == "json":
        output = json.dumps(parsed, indent=2, ensure_ascii=False)
    elif dst == "yaml":
        output = yaml.safe_dump(parsed, sort_keys=False, allow_unicode=True)
    elif dst == "toml":
        output = _dump_toml(parsed)
    elif dst == "env":
        output = _dump_env(parsed)
    else:
        output = _dump_ini(parsed)

    key_count = len(parsed) if isinstance(parsed, (dict, list)) else 1
    return {
        "source_format": src,
        "target_format": dst,
        "valid": True,
        "top_level_count": key_count,
        "data": parsed,
        "output": output,
    }


# ---------------------------------------------------------------------------
# Tool 2: XML / RSS / Atom to Structured JSON (XXE-hardened)
# ---------------------------------------------------------------------------
def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _elem_to_obj(elem: ET.Element, depth: int = 0) -> Any:
    if depth > 40:
        return "[max_depth]"
    children = list(elem)
    attrs = {f"@{_strip_ns(k)}": v for k, v in elem.attrib.items()}
    text = (elem.text or "").strip()
    if not children and not attrs:
        return text
    obj: dict[str, Any] = dict(attrs)
    if text:
        obj["#text"] = text
    for ch in children:
        key = _strip_ns(ch.tag)
        val = _elem_to_obj(ch, depth + 1)
        if key in obj:
            if not isinstance(obj[key], list):
                obj[key] = [obj[key]]
            obj[key].append(val)
        else:
            obj[key] = val
    return obj


def _extract_feed_items(root: ET.Element) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    root_tag = _strip_ns(root.tag).lower()
    if root_tag == "rss":
        for it in root.iter():
            if _strip_ns(it.tag).lower() == "item":
                row: dict[str, str] = {}
                for ch in it:
                    k = _strip_ns(ch.tag).lower()
                    if k in ("title", "link", "pubdate", "description", "guid", "author"):
                        row[k] = (ch.text or "").strip()
                if row:
                    items.append(row)
    elif root_tag == "feed":
        for ent in root.iter():
            if _strip_ns(ent.tag).lower() == "entry":
                row = {}
                for ch in ent:
                    k = _strip_ns(ch.tag).lower()
                    if k == "link" and ch.attrib.get("href"):
                        row["link"] = ch.attrib["href"]
                    elif k in ("title", "published", "updated", "summary", "id"):
                        row[k] = (ch.text or "").strip()
                if row:
                    items.append(row)
    return items[:100]


def parse_xml_or_feed(xml_text: str | None = None, url: str | None = None) -> dict[str, Any]:
    fetched_url = None
    if not xml_text and url:
        xml_text, _, fetched_url = safe_fetch_text(url)
    if not xml_text or not xml_text.strip():
        raise ValueError("Provide either 'xml_text' or 'url'.")
    if len(xml_text) > 1_000_000:
        raise ValueError("XML payload exceeds 1 MB limit.")
    # XXE & billion-laughs protection: block DOCTYPE / ENTITY declarations
    if re.search(r"<!\s*(DOCTYPE|ENTITY)\b", xml_text, re.IGNORECASE):
        raise ValueError("XML DOCTYPE/ENTITY declarations are blocked for XXE security.")
    try:
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError as exc:
        raise ValueError(f"Invalid XML: {exc}") from exc

    root_tag = _strip_ns(root.tag)
    feed_items = _extract_feed_items(root)
    return {
        "root_tag": root_tag,
        "source_url": fetched_url,
        "is_feed": root_tag.lower() in ("rss", "feed"),
        "feed_item_count": len(feed_items),
        "feed_items": feed_items,
        "data": {root_tag: _elem_to_obj(root)},
    }


# ---------------------------------------------------------------------------
# Tool 3: Deterministic SQL Formatter, Dependency Extractor & Safety Linter
# ---------------------------------------------------------------------------
_SQL_KEYWORDS = [
    "SELECT", "FROM", "WHERE", "INNER JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL JOIN",
    "CROSS JOIN", "JOIN", "ON", "GROUP BY", "HAVING", "ORDER BY", "LIMIT", "OFFSET",
    "INSERT INTO", "VALUES", "UPDATE", "SET", "DELETE FROM", "CREATE TABLE", "ALTER TABLE",
    "DROP TABLE", "TRUNCATE", "UNION ALL", "UNION", "WITH", "AS", "AND", "OR", "CASE", "WHEN", "THEN", "ELSE", "END",
]


def format_and_lint_sql(sql: str) -> dict[str, Any]:
    if not sql or not sql.strip():
        raise ValueError("SQL string cannot be empty.")
    if len(sql) > 200_000:
        raise ValueError("SQL exceeds 200 KB limit.")

    cleaned = re.sub(r"--[^\n]*", "", sql)
    cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.DOTALL).strip()
    stmts = [s.strip() for s in cleaned.split(";") if s.strip()]
    upper = cleaned.upper()

    warnings: list[dict[str, str]] = []
    if len(stmts) > 1:
        warnings.append({"code": "multi_statement", "severity": "high", "message": f"Multiple SQL statements detected ({len(stmts)}); potential stacked-query injection risk."})
    if re.search(r"\b(DROP|TRUNCATE|ALTER|GRANT|REVOKE)\b", upper):
        warnings.append({"code": "destructive_ddl", "severity": "critical", "message": "Destructive DDL/privilege statement (DROP/TRUNCATE/ALTER/GRANT) detected."})
    if re.search(r"\bDELETE\s+FROM\b", upper) and not re.search(r"\bWHERE\b", upper):
        warnings.append({"code": "unscoped_delete", "severity": "critical", "message": "DELETE statement without a WHERE clause will wipe the entire table."})
    if re.search(r"\bUPDATE\b", upper) and not re.search(r"\bWHERE\b", upper):
        warnings.append({"code": "unscoped_update", "severity": "critical", "message": "UPDATE statement without a WHERE clause will mutate every row."})
    if re.search(r"\bSELECT\s+\*\b", upper):
        warnings.append({"code": "select_star", "severity": "medium", "message": "Avoid SELECT *; enumerate columns explicitly for schema stability."})
    if re.search(r"(\bOR\s+1\s*=\s*1\b|\bOR\s+'1'\s*=\s*'1'|UNION\s+SELECT)", upper):
        warnings.append({"code": "sqli_pattern", "severity": "critical", "message": "Classic SQL injection tautology or UNION SELECT signature detected."})

    # Extract operation types & referenced tables
    ops = sorted(set(re.findall(r"\b(SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|TRUNCATE|WITH)\b", upper)))
    tables = sorted(set(m.group(2) for m in re.finditer(r"\b(FROM|JOIN|INTO|UPDATE|TABLE)\s+([`\"\[\w.\]]+)", cleaned, re.IGNORECASE)))
    read_only = bool(ops) and all(op in ("SELECT", "WITH") for op in ops) and len(stmts) == 1

    # Format cleanly
    formatted = re.sub(r"\s+", " ", cleaned)
    for kw in sorted(_SQL_KEYWORDS, key=len, reverse=True):
        formatted = re.sub(rf"\b{re.escape(kw)}\b", kw, formatted, flags=re.IGNORECASE)
    for clause in ("FROM", "WHERE", "INNER JOIN", "LEFT JOIN", "RIGHT JOIN", "JOIN", "GROUP BY", "HAVING", "ORDER BY", "LIMIT", "SET", "VALUES"):
        formatted = re.sub(rf"\s+\b{clause}\b", f"\n{clause}", formatted)

    return {
        "statement_count": len(stmts),
        "operations": ops,
        "tables": tables,
        "read_only_safe": read_only and not any(w["severity"] in ("high", "critical") for w in warnings),
        "warning_count": len(warnings),
        "warnings": warnings,
        "formatted_sql": formatted.strip(),
    }


# ---------------------------------------------------------------------------
# Tool 4: Safe Sanitized GitHub-Flavored Markdown -> HTML + TOC + Stats
# ---------------------------------------------------------------------------
def _inline_md(text: str) -> str:
    s = html.escape(text, quote=True)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"__([^_]+)__", r"<strong>\1</strong>", s)
    s = re.sub(r"\*([^*]+)\*", r"<em>\1</em>", s)

    def _safe_link(m: re.Match[str]) -> str:
        label, href = m.group(1), m.group(2).strip()
        if not re.match(r"^(https?://|mailto:|#|/)", href, re.IGNORECASE):
            return label
        return f'<a href="{href}" rel="noopener noreferrer">{label}</a>'

    s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", _safe_link, s)
    return s


def markdown_to_html(markdown: str) -> dict[str, Any]:
    if len(markdown) > 500_000:
        raise ValueError("Markdown exceeds 500 KB limit.")
    lines = markdown.splitlines()
    out: list[str] = []
    toc: list[dict[str, Any]] = []
    in_code = False
    code_lang = ""
    code_buf: list[str] = []
    in_ul = False

    def close_ul() -> None:
        nonlocal in_ul
        if in_ul:
            out.append("</ul>")
            in_ul = False

    for line in lines:
        if line.strip().startswith("```"):
            close_ul()
            if not in_code:
                in_code = True
                code_lang = re.sub(r"[^a-zA-Z0-9_-]", "", line.strip()[3:].strip())
                code_buf = []
            else:
                cls = f' class="language-{code_lang}"' if code_lang else ""
                out.append(f"<pre><code{cls}>{html.escape(chr(10).join(code_buf))}</code></pre>")
                in_code = False
            continue
        if in_code:
            code_buf.append(line)
            continue

        stripped = line.strip()
        if not stripped:
            close_ul()
            continue

        hm = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if hm:
            close_ul()
            lvl = len(hm.group(1))
            title = hm.group(2).strip()
            slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-") or f"h{lvl}"
            toc.append({"level": lvl, "text": title, "id": slug})
            out.append(f'<h{lvl} id="{slug}">{_inline_md(title)}</h{lvl}>')
            continue

        if re.match(r"^[-*+]\s+", stripped):
            if not in_ul:
                out.append("<ul>")
                in_ul = True
            item_txt = re.sub(r"^[-*+]\s+", "", stripped)
            out.append(f"<li>{_inline_md(item_txt)}</li>")
            continue

        close_ul()
        if stripped.startswith(">"):
            out.append(f"<blockquote>{_inline_md(stripped.lstrip('>').strip())}</blockquote>")
        elif re.match(r"^(-{3,}|\*{3,})$", stripped):
            out.append("<hr />")
        else:
            out.append(f"<p>{_inline_md(stripped)}</p>")

    close_ul()
    if in_code:
        out.append(f"<pre><code>{html.escape(chr(10).join(code_buf))}</code></pre>")

    words = len(re.findall(r"\b\w+\b", markdown))
    return {
        "html": "\n".join(out),
        "toc": toc,
        "heading_count": len(toc),
        "word_count": words,
        "reading_time_minutes": round(max(0.1, words / 220.0), 2),
    }


# ---------------------------------------------------------------------------
# Tool 5: RFC-5545 iCalendar (.ics) Parser & Generator
# ---------------------------------------------------------------------------
def _ics_dt_to_iso(val: str) -> str:
    v = val.strip()
    m = re.match(r"^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(Z?)$", v)
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}T{m.group(4)}:{m.group(5)}:{m.group(6)}{m.group(7)}"
    m2 = re.match(r"^(\d{4})(\d{2})(\d{2})$", v)
    if m2:
        return f"{m2.group(1)}-{m2.group(2)}-{m2.group(3)}"
    return v


def parse_or_build_ics(ics_text: str | None = None, events_to_generate: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if ics_text and ics_text.strip():
        # Unfold RFC-5545 folded lines
        unfolded = re.sub(r"\r?\n[ \t]", "", ics_text)
        events: list[dict[str, Any]] = []
        cur: dict[str, Any] | None = None
        for line in unfolded.splitlines():
            s = line.strip()
            if s == "BEGIN:VEVENT":
                cur = {}
            elif s == "END:VEVENT" and cur is not None:
                events.append(cur)
                cur = None
            elif cur is not None and ":" in s:
                kpart, val = s.split(":", 1)
                k = kpart.split(";", 1)[0].upper()
                if k in ("DTSTART", "DTEND"):
                    cur[k.lower()] = _ics_dt_to_iso(val)
                elif k in ("UID", "SUMMARY", "DESCRIPTION", "LOCATION", "STATUS", "RRULE", "ORGANIZER"):
                    cur[k.lower()] = val.replace("\\n", "\n").replace("\\,", ",")
        return {"mode": "parse", "event_count": len(events), "events": events}

    if events_to_generate:
        now_stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//AgentDataForge//ICS//EN"]
        for i, ev in enumerate(events_to_generate[:50], start=1):
            summary = str(ev.get("summary") or f"Event {i}").replace("\n", " ")
            start = re.sub(r"[-:]", "", str(ev.get("start") or now_stamp))
            end = re.sub(r"[-:]", "", str(ev.get("end") or start))
            uid = str(ev.get("uid") or f"adf-{i}-{now_stamp}@agent-data-forge")
            lines.extend(["BEGIN:VEVENT", f"UID:{uid}", f"DTSTAMP:{now_stamp}", f"DTSTART:{start}", f"DTEND:{end}", f"SUMMARY:{summary}"])
            if ev.get("location"):
                lines.append(f"LOCATION:{str(ev['location']).replace(chr(10), ' ')}")
            if ev.get("description"):
                desc_clean = str(ev["description"]).replace("\n", "\\n")
                lines.append(f"DESCRIPTION:{desc_clean}")
            lines.append("END:VEVENT")
        lines.append("END:VCALENDAR")
        return {"mode": "generate", "event_count": len(events_to_generate[:50]), "ics_text": "\r\n".join(lines) + "\r\n"}

    raise ValueError("Provide either 'ics_text' to parse or 'events_to_generate' to generate .ics output.")
