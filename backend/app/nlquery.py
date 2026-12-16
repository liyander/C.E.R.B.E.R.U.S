"""Ask in plain English, see the query before it runs.

``translate`` turns a question such as "critical ssh events from 45.9.1.2 in the last 6 hours" into
the exact event filter (and, when Loki is connected, a LogQL query). The analyst sees and can edit
the filter before anything runs. The AI is used when available; a deterministic parser covers the
common phrasing and is the fallback. Whatever the AI returns is validated against an allow-list of
fields and known values, so it can only ever produce a read-only filter.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone

from .db import iso

FIELDS = ("q", "source", "min_severity", "source_ip", "asset", "hours")
SEVERITY_WORDS = {"critical": 9, "high": 7, "medium": 4, "low": 1}
SOURCE_WORDS = {"wazuh": "wazuh", "snort": "snort", "ids": "snort", "waf": "openappsec", "open-appsec": "openappsec", "openappsec": "openappsec",
                "aegis": "aegis", "sigma": "sigma", "ueba": "ueba", "threat intel": "threatintel", "threatintel": "threatintel", "watch": "watch"}
TOPIC_WORDS = {"ssh": "ssh", "brute": "brute", "login": "login", "failed login": "authentication", "authentication": "authentication",
               "sql injection": "sql injection", "sqli": "sql injection", "xss": "xss", "scan": "scan", "port scan": "scan",
               "traversal": "traversal", "malware": "malware", "rootkit": "rootkit", "file integrity": "integrity", "sudo": "sudo"}


def _hours(text: str) -> int | None:
    m = re.search(r"(?:last|past|previous)\s+(\d+)\s*(minute|min|hour|hr|h|day|d|week|w)s?\b", text)
    if m:
        n, u = int(m.group(1)), m.group(2)[0]
        return max(1, {"m": max(1, n // 60), "h": n, "d": n * 24, "w": n * 168}[u])
    for word, h in (("today", 24), ("yesterday", 48), ("this week", 168), ("last week", 336), ("last hour", 1), ("past hour", 1),
                    ("last day", 24), ("overnight", 12), ("this shift", 12)):
        if word in text:
            return h
    return None


def heuristic(question: str, sources: list[str], assets: list[str]) -> dict:
    t = question.lower()
    f: dict = {}
    ip = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", question)
    if ip:
        f["source_ip"] = ip.group(0)
    for w, sev in SEVERITY_WORDS.items():
        if re.search(rf"\b{w}\b", t):
            f["min_severity"] = sev
            break
    for w, src in SOURCE_WORDS.items():
        if re.search(rf"\b{re.escape(w)}\b", t) and src in sources:
            f["source"] = src
            break
    for a in sorted(assets, key=len, reverse=True):
        if a and re.search(rf"\b{re.escape(a.lower())}\b", t):
            f["asset"] = a
            break
    for w, kw in TOPIC_WORDS.items():
        if w in t:
            f["q"] = kw
            break
    h = _hours(t)
    if h:
        f["hours"] = h
    return f


def validate(raw: dict, sources: list[str], assets: list[str]) -> dict:
    out: dict = {}
    if not isinstance(raw, dict):
        return out
    q = str(raw.get("q") or "").strip()
    if q:
        out["q"] = re.sub(r"[%_]", " ", q)[:100]
    if raw.get("source") in sources:
        out["source"] = raw["source"]
    try:
        sev = int(raw.get("min_severity") or 0)
        if 1 < sev <= 10:
            out["min_severity"] = sev
    except (TypeError, ValueError):
        pass
    ip = str(raw.get("source_ip") or "").strip()
    try:
        if ip:
            ipaddress.ip_address(ip)
            out["source_ip"] = ip
    except ValueError:
        pass
    a = str(raw.get("asset") or "").strip()
    match = next((x for x in assets if x.lower() == a.lower()), None)
    if match:
        out["asset"] = match
    try:
        h = int(raw.get("hours") or 0)
        if 0 < h <= 24 * 90:
            out["hours"] = h
    except (TypeError, ValueError):
        pass
    return out


def describe(f: dict) -> str:
    parts = []
    if f.get("min_severity"):
        parts.append(f"severity ≥ {f['min_severity']}")
    if f.get("source"):
        parts.append(f"source = {f['source']}")
    if f.get("source_ip"):
        parts.append(f"source IP = {f['source_ip']}")
    if f.get("asset"):
        parts.append(f"asset = {f['asset']}")
    if f.get("q"):
        parts.append(f"text contains “{f['q']}”")
    parts.append(f"in the last {f['hours']} h" if f.get("hours") else "any time")
    return "Events where " + " AND ".join(parts)


def logql(f: dict) -> str:
    sel = '{host=~".+"}'
    pipe = []
    if f.get("source_ip"):
        pipe.append(f'|= "{f["source_ip"]}"')
    if f.get("q"):
        pipe.append(f'|~ "(?i){re.escape(f["q"])}"')
    return f"{sel} {' '.join(pipe)}".strip()


def translate(conn, question: str, actor: str, use_ai: bool = True) -> dict:
    from . import store
    question = (question or "").strip()[:500]
    if not question:
        raise ValueError("Ask a question")
    sources = [r["source"] for r in conn.execute("SELECT DISTINCT source FROM events").fetchall()]
    assets = [r["name"] for r in conn.execute("SELECT name FROM assets WHERE name != '' ORDER BY name LIMIT 300").fetchall()]
    method, note = "rules", ""
    f = heuristic(question, sources, assets)
    if use_ai:
        from . import ai, council
        prov = ai.active_provider(conn)
        if prov:
            prompt = ("Translate the analyst's question into a JSON filter for a security event store. Reply with JSON only, using only these keys: "
                      '{"q": "one short keyword or phrase to match in title/message/user/type", "source": one of ' + json.dumps(sources)
                      + ', "min_severity": 1-10 (critical=9, high=7, medium=4), "source_ip": "IPv4", "asset": one of the asset names, '
                      '"hours": look-back window in hours, "explain": "one sentence"}. Omit keys that the question does not ask for.\n'
                      f"Asset names: {json.dumps(assets[:120])}\nQuestion: {question}")
            try:
                with ai.usage("nl-query", actor):
                    msg = ai.chat_completion(prov, [{"role": "user", "content": prompt}], None, max_tokens=400)
                obj = council._extract_json(str(msg.get("content") or "")) or {}
                cand = validate(obj, sources, assets)
                if cand:
                    f, method, note = cand, "ai", str(obj.get("explain") or "")[:300]
            except Exception as exc:  # noqa: BLE001 - fall back to the rule parser
                note = f"AI unavailable ({str(exc)[:80]}); used the built-in parser."
    f = validate(f, sources, assets) if method == "rules" else f
    start = iso(datetime.now(timezone.utc) - timedelta(hours=f["hours"])) if f.get("hours") else ""
    filters = {"q": f.get("q", ""), "source": f.get("source", ""), "min_severity": f.get("min_severity", 1),
               "source_ip": f.get("source_ip", ""), "asset": f.get("asset", ""), "start": start}
    count = len(store.query_events(conn, limit=500, **filters))
    return {"question": question, "filters": f, "start": start, "description": describe(f), "logql": logql(f), "method": method,
            "note": note, "preview_count": count, "preview_capped": count >= 500}
