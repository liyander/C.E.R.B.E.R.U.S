"""CERBERUS SOC Studio — Detection Engineering, MITRE Heatmap, IOC Watchlist, Attack Graph,
GeoIP Threat Map, War Room, ChatOps, Ticketing, Scheduled Council, LLM Ops & Compliance Posture.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any

import httpx

from . import ai, council, harness, mailer, store
from .db import audit, now

SCHEMA = """
CREATE TABLE IF NOT EXISTS ioc_watchlist (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'ip',
    value TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'manual',
    confidence INTEGER NOT NULL DEFAULT 85,
    tags TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_hit_at TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(kind, value)
);

CREATE TABLE IF NOT EXISTS detection_rules (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'sigma',
    mitre_technique TEXT NOT NULL DEFAULT '',
    severity INTEGER NOT NULL DEFAULT 7,
    rule_body TEXT NOT NULL,
    source_incident_id INTEGER DEFAULT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chatops_webhooks (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'slack',
    url TEXT NOT NULL,
    events_json TEXT NOT NULL DEFAULT '["critical_incident","council_verdict","approval_needed"]',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_sent_at TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ticket_links (
    id INTEGER PRIMARY KEY,
    incident_id INTEGER NOT NULL,
    provider TEXT NOT NULL DEFAULT 'github',
    external_key TEXT NOT NULL DEFAULT '',
    external_url TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS council_schedules (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    trigger_kind TEXT NOT NULL DEFAULT 'daily',
    hour_utc INTEGER NOT NULL DEFAULT 8,
    task_template TEXT NOT NULL,
    email_admins INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 0,
    last_run_at TEXT NOT NULL DEFAULT '',
    last_session_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
"""

# ── 1. Provider Health & 60s Rate-Limit Cooldowns ──

_PROVIDER_COOLDOWNS: dict[int, dict[str, Any]] = {}
COOLDOWN_SECONDS = 60


def record_provider_error(provider_id: int, provider_name: str, error: str) -> None:
    """Put a rate-limited or failing provider on a 60s cooldown so Harness & Council route around it."""
    entry = _PROVIDER_COOLDOWNS.get(provider_id) or {"name": provider_name, "failures": 0, "last_error": "", "until": 0.0}
    entry["name"] = provider_name
    entry["failures"] = int(entry.get("failures", 0)) + 1
    entry["last_error"] = str(error)[:200]
    entry["last_error_at"] = now()
    low = str(error).lower()
    if any(k in low for k in ("429", "rate", "quota", "timeout", "502", "503", "504", "overloaded")):
        entry["until"] = time.monotonic() + COOLDOWN_SECONDS
    _PROVIDER_COOLDOWNS[provider_id] = entry


def record_provider_success(provider_id: int) -> None:
    entry = _PROVIDER_COOLDOWNS.get(provider_id)
    if entry:
        entry["until"] = 0.0


def is_provider_cooled_down(provider_id: int) -> bool:
    entry = _PROVIDER_COOLDOWNS.get(provider_id)
    return bool(entry and entry.get("until", 0.0) > time.monotonic())


def deprioritize_cooled_providers(providers: list[dict]) -> list[dict]:
    """Keep healthy providers ahead of rate-limited/cooled-down ones without dropping fallbacks."""
    if len(providers) <= 1:
        return providers
    healthy = [p for p in providers if not is_provider_cooled_down(p["id"])]
    cooled = [p for p in providers if is_provider_cooled_down(p["id"])]
    return healthy + cooled


def provider_health_report(conn) -> list[dict]:
    now_mono = time.monotonic()
    out = []
    for r in conn.execute("SELECT id, name, kind, model, is_active FROM ai_providers ORDER BY is_active DESC, id ASC").fetchall():
        d = dict(r)
        st = _PROVIDER_COOLDOWNS.get(d["id"], {})
        rem = max(0, int(st.get("until", 0.0) - now_mono))
        out.append({
            **d,
            "is_active": bool(d["is_active"]),
            "status": "cooldown" if rem > 0 else "healthy",
            "cooldown_remaining_s": rem,
            "recent_failures": int(st.get("failures", 0)),
            "last_error": st.get("last_error", ""),
        })
    return out


def model_leaderboard(conn) -> list[dict]:
    """Compare configured models by calls, grounding score, latency, fallback rate, tokens, and est. cost."""
    stats: dict[str, dict[str, Any]] = {}

    def _slot(model: str, provider: str = "") -> dict[str, Any]:
        key = model or "unknown"
        if key not in stats:
            stats[key] = {
                "model": key, "provider": provider or "—", "calls": 0, "errors": 0,
                "total_tokens": 0, "latency_sum": 0, "latency_n": 0,
                "grounding_sum": 0, "grounding_n": 0, "fallbacks": 0,
            }
        if provider and stats[key]["provider"] == "—":
            stats[key]["provider"] = provider
        return stats[key]

    try:
        for r in conn.execute(
            "SELECT model, provider, COUNT(*) AS c, SUM(CASE WHEN ok=0 THEN 1 ELSE 0 END) AS errs, "
            "COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS toks, COALESCE(AVG(ms), 0) AS avg_ms "
            "FROM ai_usage WHERE model != '' GROUP BY model, provider"
        ).fetchall():
            s = _slot(r["model"], r["provider"] or "")
            s["calls"] += int(r["c"] or 0)
            s["errors"] += int(r["errs"] or 0)
            s["total_tokens"] += int(r["toks"] or 0)
            if r["avg_ms"]:
                s["latency_sum"] += float(r["avg_ms"]) * int(r["c"] or 1)
                s["latency_n"] += int(r["c"] or 1)
    except Exception:
        pass

    try:
        for r in conn.execute(
            "SELECT model, COUNT(*) AS c, COALESCE(AVG(grounding_score), 100) AS avg_g, COALESCE(AVG(ms), 0) AS avg_ms "
            "FROM harness_runs WHERE model != '' AND status='completed' GROUP BY model"
        ).fetchall():
            s = _slot(r["model"])
            s["grounding_sum"] += float(r["avg_g"] or 100) * int(r["c"] or 1)
            s["grounding_n"] += int(r["c"] or 1)
            if not s["latency_n"] and r["avg_ms"]:
                s["latency_sum"] += float(r["avg_ms"]) * int(r["c"] or 1)
                s["latency_n"] += int(r["c"] or 1)
    except Exception:
        pass

    try:
        for r in conn.execute(
            "SELECT model_used, provider_name, COUNT(*) AS c, SUM(fallback_used) AS fbs "
            "FROM council_messages WHERE model_used != '' GROUP BY model_used, provider_name"
        ).fetchall():
            s = _slot(r["model_used"], r["provider_name"] or "")
            s["fallbacks"] += int(r["fbs"] or 0)
    except Exception:
        pass

    out = []
    for s in stats.values():
        avg_ms = round(s["latency_sum"] / s["latency_n"]) if s["latency_n"] else 0
        avg_g = round(s["grounding_sum"] / s["grounding_n"]) if s["grounding_n"] else None
        # Rough blended cost estimate ($0.60 / 1M tokens for mid-tier API models; $0 for free/local)
        low_m = s["model"].lower()
        rate = 0.0 if (":free" in low_m or "ollama" in s["provider"].lower() or "local" in s["provider"].lower()) else (
            2.50 if any(k in low_m for k in ("120b", "pro", "sonnet", "gpt-4o", "opus")) else 0.40
        )
        est_cost = round((s["total_tokens"] / 1_000_000.0) * rate, 4)
        out.append({
            "model": s["model"],
            "provider": s["provider"],
            "calls": s["calls"],
            "errors": s["errors"],
            "total_tokens": s["total_tokens"],
            "avg_ms": avg_ms,
            "avg_grounding": avg_g,
            "fallbacks": s["fallbacks"],
            "est_cost_usd": est_cost,
        })
    out.sort(key=lambda x: (x["calls"], x["total_tokens"]), reverse=True)
    return out


# ── 2. MITRE ATT&CK Heatmap, AI Detection Rule Generator & IOC Watchlist ──

MITRE_TACTICS: list[tuple[str, str, list[tuple[str, str]]]] = [
    ("TA0043", "Reconnaissance", [("T1595", "Active Scanning"), ("T1592", "Gather Victim Host Info")]),
    ("TA0001", "Initial Access", [("T1190", "Exploit Public-Facing App"), ("T1133", "External Remote Services"), ("T1078", "Valid Accounts")]),
    ("TA0002", "Execution", [("T1059", "Command & Scripting"), ("T1203", "Exploitation for Client Exec")]),
    ("TA0003", "Persistence", [("T1053", "Scheduled Task/Job"), ("T1098", "Account Manipulation"), ("T1136", "Create Account")]),
    ("TA0004", "Privilege Escalation", [("T1548", "Abuse Elevation Control"), ("T1068", "Exploitation for PrivEsc")]),
    ("TA0005", "Defense Evasion", [("T1070", "Indicator Removal"), ("T1562", "Impair Defenses")]),
    ("TA0006", "Credential Access", [("T1110", "Brute Force"), ("T1003", "OS Credential Dumping")]),
    ("TA0007", "Discovery", [("T1046", "Network Service Discovery"), ("T1082", "System Info Discovery")]),
    ("TA0008", "Lateral Movement", [("T1021", "Remote Services (SSH/RDP)"), ("T1570", "Lateral Tool Transfer")]),
    ("TA0011", "Command & Control", [("T1071", "Application Layer Protocol"), ("T1105", "Ingress Tool Transfer")]),
    ("TA0010", "Exfiltration", [("T1041", "Exfiltration Over C2"), ("T1048", "Exfiltration Over Alt Protocol")]),
    ("TA0040", "Impact", [("T1498", "Network DoS"), ("T1486", "Data Encrypted for Impact")]),
]


def _classify_technique(text: str, explicit: str = "") -> str:
    if explicit:
        m = re.search(r"T1\d{3}", explicit.upper())
        if m:
            return m.group(0)
    low = (text or "").lower()
    if any(k in low for k in ("brute", "sshd", "failed password", "authentication fail", "credential")):
        return "T1110"
    if any(k in low for k in ("sqli", "xss", "waf", "open-appsec", "path traversal", "rce", "exploit")):
        return "T1190"
    if any(k in low for k in ("scan", "nmap", "portscan", "recon", "probe")):
        return "T1595"
    if any(k in low for k in ("sudo", "root", "privilege", "suid")):
        return "T1548"
    if any(k in low for k in ("ssh", "login", "remote")):
        return "T1021"
    if any(k in low for k in ("dos", "flood", "ddos")):
        return "T1498"
    if any(k in low for k in ("fim", "syscheck", "file modif", "tamper", "rootkit")):
        return "T1070"
    return ""


def mitre_heatmap(conn) -> dict:
    hits: dict[str, dict[str, Any]] = {}
    for r in conn.execute("SELECT id, title, severity, ai_technique, summary FROM incidents ORDER BY id DESC LIMIT 400").fetchall():
        t = _classify_technique(f"{r['title']} {r['summary']}", r["ai_technique"] or "")
        if not t:
            continue
        h = hits.setdefault(t, {"count": 0, "max_sev": 0, "incidents": []})
        h["count"] += 1
        h["max_sev"] = max(h["max_sev"], int(r["severity"] or 5))
        if len(h["incidents"]) < 5:
            h["incidents"].append({"id": r["id"], "title": r["title"]})

    rule_cov: dict[str, int] = {}
    for r in conn.execute("SELECT mitre_technique FROM detection_rules WHERE enabled = 1").fetchall():
        m = re.search(r"T1\d{3}", (r["mitre_technique"] or "").upper())
        if m:
            rule_cov[m.group(0)] = rule_cov.get(m.group(0), 0) + 1

    tactics = []
    active_techs = 0
    total_techs = 0
    for tid, tname, techs in MITRE_TACTICS:
        cells = []
        for code, name in techs:
            total_techs += 1
            h = hits.get(code, {"count": 0, "max_sev": 0, "incidents": []})
            if h["count"] > 0:
                active_techs += 1
            cells.append({
                "id": code, "name": name, "hits": h["count"], "max_sev": h["max_sev"],
                "incidents": h["incidents"], "rules": rule_cov.get(code, 0),
            })
        tactics.append({"id": tid, "name": tname, "techniques": cells})
    return {
        "tactics": tactics,
        "summary": {
            "active_techniques": active_techs,
            "total_techniques": total_techs,
            "custom_rules": sum(rule_cov.values()),
        },
    }


def list_detection_rules(conn) -> list[dict]:
    return [{**dict(r), "enabled": bool(r["enabled"])} for r in conn.execute("SELECT * FROM detection_rules ORDER BY id DESC").fetchall()]


def generate_detection_rule(conn, *, prompt: str, fmt: str = "sigma", incident_id: int | None = None, actor: str = "") -> dict:
    fmt = fmt if fmt in ("sigma", "wazuh", "loki", "snort") else "sigma"
    inc_ctx = ""
    if incident_id:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if row:
            inc_ctx = f"\nINCIDENT #{row['id']}: {row['title']} (sev {row['severity']}, IP {row['source_ip']}, MITRE {row['ai_technique']})\n{row['summary']}"
    prov = ai.active_provider(conn)
    if not prov:
        raise ai.AIError("No active AI provider configured.")
    with ai.usage(f"studio:rule:{fmt}", actor):
        msg = ai.chat_completion(prov, [
            {
                "role": "system",
                "content": (
                    f"You are a senior SOC Detection Engineer. Generate a clean, production-ready {fmt.upper()} detection rule.\n"
                    "Return ONLY valid JSON: "
                    '{"name": "Concise rule title", "mitre_technique": "T1xxx", "severity": 7, "rule_body": "full rule text"}'
                ),
            },
            {"role": "user", "content": f"DETECTION REQUIREMENT:\n{prompt}{inc_ctx}"},
        ], None)
    raw = (msg.get("content") or "").strip()
    obj = council._extract_json(raw) or {}
    return {
        "name": store.text(obj.get("name") or f"AI {fmt.upper()} Rule", 140),
        "format": fmt,
        "mitre_technique": store.text(obj.get("mitre_technique") or _classify_technique(prompt + inc_ctx), 24),
        "severity": max(1, min(10, int(obj.get("severity") or 7))),
        "rule_body": store.text(obj.get("rule_body") or raw, 8000),
        "source_incident_id": incident_id,
    }


def save_detection_rule(conn, data: dict, actor: str) -> dict:
    name = store.text(data.get("name"), 140)
    body = store.text(data.get("rule_body"), 8000)
    if not name or not body:
        raise ValueError("Rule name and body are required")
    fmt = data.get("format") if data.get("format") in ("sigma", "wazuh", "loki", "snort") else "sigma"
    cur = conn.execute(
        """INSERT INTO detection_rules (name, format, mitre_technique, severity, rule_body, source_incident_id, enabled, created_by, created_at)
           VALUES (?,?,?,?,?,?,?,?,?)""",
        (name, fmt, store.text(data.get("mitre_technique"), 24), max(1, min(10, int(data.get("severity") or 7))),
         body, data.get("source_incident_id") or None, 1, actor, now()),
    )
    conn.commit()
    audit(conn, actor, "detection_rule.created", {"id": cur.lastrowid, "format": fmt, "name": name})
    return {**dict(conn.execute("SELECT * FROM detection_rules WHERE id = ?", (cur.lastrowid,)).fetchone()), "enabled": True}


def test_detection_rule(conn, rule_body: str) -> dict:
    """Quick dry-run test of keywords from a detection rule against the last 500 stored events."""
    tokens = [t.lower() for t in re.findall(r"[A-Za-z0-9_./:-]{4,}", rule_body) if t.lower() not in (
        "title", "status", "description", "logsource", "detection", "selection", "condition",
        "level", "high", "medium", "critical", "alert", "rule", "group", "match", "sigma", "falsepositives"
    )][:8]
    if not tokens:
        return {"tested_events": 0, "matches": 0, "sample": []}
    rows = conn.execute("SELECT id, ts, source, title, message, source_ip FROM events ORDER BY id DESC LIMIT 500").fetchall()
    matched = []
    for r in rows:
        blob = f"{r['source']} {r['title']} {r['message']} {r['source_ip']}".lower()
        if any(tok in blob for tok in tokens):
            matched.append(dict(r))
            if len(matched) >= 12:
                break
    return {"tested_events": len(rows), "keywords": tokens, "matches": len(matched), "sample": matched}


def list_iocs(conn) -> list[dict]:
    return [{**dict(r), "enabled": bool(r["enabled"])} for r in conn.execute("SELECT * FROM ioc_watchlist ORDER BY hit_count DESC, id DESC LIMIT 200").fetchall()]


def save_ioc(conn, data: dict, actor: str) -> dict:
    kind = data.get("kind") if data.get("kind") in ("ip", "domain", "hash", "cve") else "ip"
    val = store.text(data.get("value"), 180)
    if not val:
        raise ValueError("IOC value is required")
    conn.execute(
        """INSERT INTO ioc_watchlist (kind, value, source, confidence, tags, notes, enabled, created_by, created_at)
           VALUES (?,?,?,?,?,?,1,?,?)
           ON CONFLICT(kind, value) DO UPDATE SET confidence=excluded.confidence, tags=excluded.tags, notes=excluded.notes, enabled=1""",
        (kind, val, store.text(data.get("source") or "manual", 60), max(1, min(100, int(data.get("confidence") or 85))),
         store.text(data.get("tags"), 120), store.text(data.get("notes"), 400), actor, now()),
    )
    conn.commit()
    scan_watchlist_hits(conn)
    row = conn.execute("SELECT * FROM ioc_watchlist WHERE kind = ? AND value = ?", (kind, val)).fetchone()
    return {**dict(row), "enabled": bool(row["enabled"])}


def scan_watchlist_hits(conn) -> int:
    """Match active IOC watchlist entries against stored events/incidents and update hit counts."""
    iocs = conn.execute("SELECT id, kind, value FROM ioc_watchlist WHERE enabled = 1").fetchall()
    total_hits = 0
    ts = now()
    for ioc in iocs:
        if ioc["kind"] == "ip":
            c = conn.execute("SELECT COUNT(*) FROM events WHERE source_ip = ?", (ioc["value"],)).fetchone()[0]
        else:
            c = conn.execute("SELECT COUNT(*) FROM events WHERE title LIKE ? OR message LIKE ?", (f"%{ioc['value']}%", f"%{ioc['value']}%")).fetchone()[0]
        if c > 0:
            total_hits += c
            conn.execute("UPDATE ioc_watchlist SET hit_count = ?, last_hit_at = ? WHERE id = ?", (c, ts, ioc["id"]))
    conn.commit()
    return total_hits


def sync_public_threat_feeds(conn, actor: str) -> dict:
    """Pull recent C2 IPs from abuse.ch Feodo Tracker (no API key needed) into the IOC Watchlist."""
    added = 0
    err = ""
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.get("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt")
            if resp.status_code == 200:
                ips = [ln.strip() for ln in resp.text.splitlines() if ln.strip() and not ln.startswith("#")]
                ts = now()
                for ip in ips[:40]:
                    if harness._RE_IPV4.fullmatch(ip):
                        conn.execute(
                            """INSERT OR IGNORE INTO ioc_watchlist (kind, value, source, confidence, tags, notes, enabled, created_by, created_at)
                               VALUES ('ip', ?, 'feodo-tracker', 95, 'c2,botnet', 'abuse.ch Feodo Tracker recommended C2 IP', 1, ?, ?)""",
                            (ip, actor, ts),
                        )
                        added += 1
                conn.commit()
    except Exception as exc:
        err = str(exc)[:200]
    hits = scan_watchlist_hits(conn)
    audit(conn, actor, "ioc_watchlist.feed_sync", {"added": added, "hits": hits, "error": err})
    return {"added": added, "hits": hits, "error": err}


# ── 3. Interactive Attack Path Graph, GeoIP Threat Map & Incident War Room ──

def attack_graph(conn, incident_id: int | None = None) -> dict:
    """Build node-link graph: Attacker IP -> Engine -> Target Host/Asset -> Incident -> AI Trace."""
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_node(nid: str, label: str, kind: str, tone: str = "", href: str = "") -> None:
        if nid not in nodes:
            nodes[nid] = {"id": nid, "label": label[:36], "kind": kind, "tone": tone, "href": href}

    def add_edge(src: str, dst: str, label: str = "") -> None:
        key = (src, dst, label)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append({"from": src, "to": dst, "label": label})

    if incident_id:
        incs = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchall()
    else:
        incs = conn.execute("SELECT * FROM incidents WHERE status != 'false_positive' ORDER BY severity DESC, id DESC LIMIT 12").fetchall()

    for inc in incs:
        iid = f"inc-{inc['id']}"
        sev = int(inc["severity"] or 5)
        tone = "critical" if sev >= 8 else ("high" if sev >= 6 else "medium")
        add_node(iid, f"INC-{inc['id']}: {inc['title'][:22]}", "incident", tone, f"#/war-room/{inc['id']}")
        ip = inc["source_ip"] or ""
        if ip:
            ip_id = f"ip-{ip}"
            add_node(ip_id, ip, "attacker", "critical", f"#/ip?q={ip}")
            add_edge(ip_id, iid, inc["ai_technique"] or "attacks")
        if inc["asset_id"]:
            arow = conn.execute("SELECT id, name FROM assets WHERE id = ?", (inc["asset_id"],)).fetchone()
            if arow:
                aid = f"asset-{arow['id']}"
                add_node(aid, arow["name"], "asset", "info", "#/assets")
                add_edge(iid, aid, "targets")
        ents = harness.extract_entities(inc["summary"] or "")
        for cve in ents.get("cves", [])[:2]:
            cid = f"cve-{cve}"
            add_node(cid, cve, "cve", "high", "#/vulns")
            add_edge(iid, cid, "exploits")

    # Link recent Council sessions
    for s in conn.execute("SELECT id, task, status FROM council_sessions ORDER BY created_at DESC LIMIT 4").fetchall():
        sid = f"cnc-{s['id']}"
        add_node(sid, s["id"], "council", "ok", f"#/council/{s['id']}")
        for ip in harness.extract_entities(s["task"] or "").get("ips", [])[:2]:
            if f"ip-{ip}" in nodes:
                add_edge(sid, f"ip-{ip}", "investigated")

    return {"nodes": list(nodes.values()), "edges": edges}


_GEO_CACHE: dict[str, dict] = {}


def _is_private_ip(ip: str) -> bool:
    return ip.startswith(("10.", "127.", "192.168.", "169.254.", "0.")) or bool(re.match(r"^172\.(1[6-9]|2\d|3[01])\.", ip))


def geoip_attacks(conn) -> dict:
    """Aggregate public attacker IPs and resolve country + lat/lon (cached) for the GeoIP Threat Map."""
    rows = conn.execute(
        "SELECT source_ip, COUNT(*) AS cnt, MAX(severity) AS max_sev, GROUP_CONCAT(DISTINCT source) AS srcs "
        "FROM events WHERE source_ip != '' GROUP BY source_ip ORDER BY cnt DESC LIMIT 40"
    ).fetchall()
    public = [dict(r) for r in rows if harness._RE_IPV4.fullmatch(r["source_ip"] or "") and not _is_private_ip(r["source_ip"])]
    to_lookup = [r["source_ip"] for r in public if r["source_ip"] not in _GEO_CACHE][:25]
    if to_lookup:
        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.post("http://ip-api.com/batch?fields=query,status,country,countryCode,city,lat,lon,isp", json=to_lookup)
                if resp.status_code == 200:
                    for item in resp.json():
                        if item.get("status") == "success":
                            _GEO_CACHE[item["query"]] = item
        except Exception:
            pass

    markers = []
    countries: dict[str, int] = {}
    for r in public:
        g = _GEO_CACHE.get(r["source_ip"])
        if not g:
            continue
        cc = g.get("country") or "Unknown"
        countries[cc] = countries.get(cc, 0) + int(r["cnt"] or 1)
        markers.append({
            "ip": r["source_ip"], "count": int(r["cnt"] or 1), "max_sev": int(r["max_sev"] or 5),
            "sources": r["srcs"] or "", "country": cc, "code": g.get("countryCode", ""),
            "city": g.get("city", ""), "isp": g.get("isp", ""),
            "lat": float(g.get("lat", 0.0)), "lon": float(g.get("lon", 0.0)),
        })
    top_countries = sorted(countries.items(), key=lambda kv: kv[1], reverse=True)[:10]
    return {"markers": markers, "top_countries": [{"country": k, "count": v} for k, v in top_countries], "total_public_ips": len(public)}


def war_room(conn, incident_id: int) -> dict:
    row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not row:
        raise ValueError("Incident not found")
    inc = dict(row)
    notes = [dict(n) for n in conn.execute("SELECT * FROM incident_notes WHERE incident_id = ? ORDER BY id DESC LIMIT 40", (incident_id,)).fetchall()]
    tickets = [dict(t) for t in conn.execute("SELECT * FROM ticket_links WHERE incident_id = ? ORDER BY id DESC", (incident_id,)).fetchall()]
    events = [dict(e) for e in conn.execute(
        "SELECT id, ts, source, severity, source_ip, title, message FROM events WHERE source_ip = ? ORDER BY id DESC LIMIT 25",
        (inc.get("source_ip") or "__none__",),
    ).fetchall()]
    related_council = [
        {"id": s["id"], "status": s["status"], "task": s["task"][:120], "grounding_score": s["grounding_score"]}
        for s in conn.execute("SELECT id, status, task, grounding_score FROM council_sessions ORDER BY created_at DESC LIMIT 15").fetchall()
        if (inc.get("source_ip") and inc["source_ip"] in (s["task"] or "")) or f"INC-{incident_id}" in (s["task"] or "")
    ]
    ents = harness.extract_entities(f"{inc['title']} {inc['summary']} {inc['source_ip']} " + " ".join(n["body"] for n in notes))
    return {
        "incident": inc,
        "notes": notes,
        "tickets": tickets,
        "events": events,
        "related_council": related_council,
        "entities": ents,
        "graph": attack_graph(conn, incident_id),
    }


# ── 4. ChatOps (Slack / Discord / Teams), Ticketing & Scheduled Council Briefings ──

def list_chatops(conn) -> list[dict]:
    out = []
    for r in conn.execute("SELECT * FROM chatops_webhooks ORDER BY id DESC").fetchall():
        d = dict(r)
        d["enabled"] = bool(d["enabled"])
        try:
            d["events"] = json.loads(d.pop("events_json", "[]") or "[]")
        except Exception:
            d["events"] = []
        out.append(d)
    return out


def save_chatops(conn, data: dict) -> dict:
    name = store.text(data.get("name"), 80)
    url = store.text(data.get("url"), 400)
    kind = data.get("kind") if data.get("kind") in ("slack", "discord", "teams", "webhook") else "slack"
    if not name or not url.startswith(("http://", "https://")):
        raise ValueError("Valid name and webhook URL are required")
    events = data.get("events") if isinstance(data.get("events"), list) else ["critical_incident", "council_verdict", "approval_needed"]
    cur = conn.execute(
        "INSERT INTO chatops_webhooks (name, kind, url, events_json, enabled, created_at) VALUES (?,?,?,?,1,?)",
        (name, kind, url, json.dumps(events), now()),
    )
    conn.commit()
    return next(x for x in list_chatops(conn) if x["id"] == cur.lastrowid)


def send_chatops_notification(conn, *, event_type: str, title: str, body: str, severity: int = 7, webhook_id: int | None = None,
                              links: list | None = None) -> dict:
    hooks = [h for h in list_chatops(conn) if h["enabled"] and (webhook_id is None or h["id"] == webhook_id)]
    sent, errors = 0, []
    for h in hooks:
        if webhook_id is None and event_type not in (h.get("events") or []):
            continue
        links = [(str(a), str(b)) for a, b in (links or []) if b][:4]
        if h["kind"] == "discord":
            color = 0xEF4444 if severity >= 8 else (0xF59E0B if severity >= 6 else 0x10B981)
            desc = body[:1700] + ("\n\n" + " · ".join(f"[{a}]({b})" for a, b in links) if links else "")
            payload = {"embeds": [{"title": f"CERBERUS · {title}", "description": desc, "color": color}]}
        elif h["kind"] == "teams":
            payload = {"@type": "MessageCard", "summary": title, "themeColor": "EF4444" if severity >= 8 else "10B981", "title": f"CERBERUS · {title}", "text": body[:1800]}
            if links:
                payload["potentialAction"] = [{"@type": "OpenUri", "name": a, "targets": [{"os": "default", "uri": b}]} for a, b in links]
        elif h["kind"] == "slack":
            payload = {"text": f"CERBERUS · {title}", "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": f"*CERBERUS · {title}*\n{body[:2800]}"}}]}
            if links:
                payload["blocks"].append({"type": "actions", "elements": [
                    {"type": "button", "text": {"type": "plain_text", "text": a[:70]}, "url": b, **({"style": "primary"} if i == 0 else {})}
                    for i, (a, b) in enumerate(links)]})
        else:
            payload = {"text": f"*CERBERUS · {title}*\n{body[:1800]}", "title": title, "body": body[:4000], "severity": severity,
                       "event": event_type, "links": [{"label": a, "url": b} for a, b in links]}
        try:
            with httpx.Client(timeout=8.0) as client:
                r = client.post(h["url"], json=payload)
                r.raise_for_status()
            conn.execute("UPDATE chatops_webhooks SET last_sent_at=?, last_error='' WHERE id=?", (now(), h["id"]))
            sent += 1
        except Exception as exc:
            err_s = str(exc)[:200]
            conn.execute("UPDATE chatops_webhooks SET last_error=? WHERE id=?", (err_s, h["id"]))
            errors.append(f"{h['name']}: {err_s}")
    conn.commit()
    return {"sent": sent, "errors": errors}


def create_external_ticket(conn, *, incident_id: int, provider: str, target: str, token: str = "", actor: str = "") -> dict:
    row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not row:
        raise ValueError("Incident not found")
    title = f"[CERBERUS INC-{incident_id}] {row['title']}"
    body = f"**Severity:** {row['severity']}/10\n**Source IP:** `{row['source_ip'] or '—'}`\n**MITRE:** `{row['ai_technique'] or '—'}`\n\n{row['summary']}"
    ext_key, ext_url = f"LOCAL-{incident_id}", ""
    if provider == "github" and "/" in target and token:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(
                f"https://api.github.com/repos/{target.strip()}/issues",
                headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
                json={"title": title, "body": body, "labels": ["security", "cerberus"]},
            )
            resp.raise_for_status()
            j = resp.json()
            ext_key = f"#{j.get('number')}"
            ext_url = j.get("html_url", "")
    elif provider == "webhook" and target.startswith(("http://", "https://")):
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(target, json={"incident_id": incident_id, "title": title, "body": body, "severity": row["severity"]})
            resp.raise_for_status()
            ext_key = f"WH-{incident_id}"
            ext_url = target
    else:
        ext_key = f"{provider.upper()}-{incident_id}"
        ext_url = target
    cur = conn.execute(
        "INSERT INTO ticket_links (incident_id, provider, external_key, external_url, status, created_by, created_at) VALUES (?,?,?,?,?,?,?)",
        (incident_id, provider, ext_key, ext_url, "open", actor, now()),
    )
    conn.commit()
    audit(conn, actor, "ticket.created", {"incident_id": incident_id, "provider": provider, "external_key": ext_key})
    return dict(conn.execute("SELECT * FROM ticket_links WHERE id = ?", (cur.lastrowid,)).fetchone())


def list_council_schedules(conn) -> list[dict]:
    return [{**dict(r), "enabled": bool(r["enabled"]), "email_admins": bool(r["email_admins"])}
            for r in conn.execute("SELECT * FROM council_schedules ORDER BY id ASC").fetchall()]


def save_council_schedule(conn, data: dict) -> dict:
    name = store.text(data.get("name"), 100)
    task = store.text(data.get("task_template"), 1000)
    if not name or not task:
        raise ValueError("Schedule name and task are required")
    tk = data.get("trigger_kind") if data.get("trigger_kind") in ("daily", "critical_incident") else "daily"
    hr = max(0, min(23, int(data.get("hour_utc") or 8)))
    cur = conn.execute(
        "INSERT INTO council_schedules (name, trigger_kind, hour_utc, task_template, email_admins, enabled, created_at) VALUES (?,?,?,?,?,1,?)",
        (name, tk, hr, task, 1 if data.get("email_admins", True) else 0, now()),
    )
    conn.commit()
    return next(x for x in list_council_schedules(conn) if x["id"] == cur.lastrowid)


# ── 5. Compliance & Hardening Posture Scorecard (CIS / NIST CSF / ISO 27001) ──

def compliance_posture(conn) -> dict:
    total_users = conn.execute("SELECT COUNT(*) FROM users WHERE disabled = 0").fetchone()[0]
    mfa_users = conn.execute("SELECT COUNT(*) FROM users WHERE disabled = 0 AND mfa_secret != ''").fetchone()[0]
    mfa_pct = round(100 * mfa_users / total_users) if total_users else 100

    total_srvs = conn.execute("SELECT COUNT(*) FROM ssh_servers").fetchone()[0] if _table_exists(conn, "ssh_servers") else 0
    pinned_srvs = conn.execute("SELECT COUNT(*) FROM ssh_servers WHERE host_key != ''").fetchone()[0] if total_srvs else 0
    ssh_pct = round(100 * pinned_srvs / total_srvs) if total_srvs else 100

    audit_count = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0] if _table_exists(conn, "audit_logs") else 0
    open_crit = conn.execute("SELECT COUNT(*) FROM incidents WHERE status = 'open' AND severity >= 8").fetchone()[0]
    ai_runs = conn.execute("SELECT COUNT(*) FROM harness_runs").fetchone()[0]
    avg_ground = conn.execute("SELECT COALESCE(AVG(grounding_score), 100) FROM harness_runs WHERE status='completed'").fetchone()[0]
    ioc_count = conn.execute("SELECT COUNT(*) FROM ioc_watchlist WHERE enabled = 1").fetchone()[0]
    rule_count = conn.execute("SELECT COUNT(*) FROM detection_rules WHERE enabled = 1").fetchone()[0]

    controls = [
        {"framework": "CIS / ISO 27001 A.9", "control": "Multi-Factor Authentication (MFA) Adoption", "score": mfa_pct, "status": "pass" if mfa_pct >= 80 else "warn", "detail": f"{mfa_users}/{total_users} active users enrolled in TOTP MFA"},
        {"framework": "CIS / NIST PR.AC", "control": "SSH Host-Key Pinning & Least-Privilege Access", "score": ssh_pct, "status": "pass" if ssh_pct == 100 else "warn", "detail": f"{pinned_srvs}/{total_srvs} registered servers host-key pinned"},
        {"framework": "NIST DE.CM / ISO A.12", "control": "Continuous Audit Logging & Traceability", "score": 100 if audit_count > 0 else 50, "status": "pass" if audit_count > 0 else "warn", "detail": f"{audit_count:,} immutable audit entries · {ai_runs} durable AI traces"},
        {"framework": "NIST RS.AN / AI RMF", "control": "AI Citation Grounding & Guardrail Integrity", "score": round(avg_ground), "status": "pass" if avg_ground >= 85 else "warn", "detail": f"{round(avg_ground)}% avg grounding across Harness runs"},
        {"framework": "NIST DE.AE", "control": "Detection Engineering & IOC Watchlist Coverage", "score": min(100, 60 + rule_count * 10 + min(30, ioc_count)), "status": "pass" if (rule_count + ioc_count) > 0 else "warn", "detail": f"{rule_count} custom detection rules · {ioc_count} active watchlist IOCs"},
        {"framework": "NIST RS.MI", "control": "Critical Open Incident SLA Hygiene", "score": max(20, 100 - open_crit * 15), "status": "pass" if open_crit == 0 else "fail", "detail": f"{open_crit} open critical (sev ≥ 8) incident(s)"},
    ]
    overall = round(sum(c["score"] for c in controls) / len(controls))
    md_lines = [
        "# CERBERUS Compliance & Hardening Posture Report",
        f"- **Generated:** `{now()}`",
        f"- **Overall Readiness Score:** `{overall}%`",
        "",
        "| Framework | Control | Score | Status | Evidence |",
        "| :--- | :--- | :---: | :---: | :--- |",
    ] + [f"| {c['framework']} | {c['control']} | {c['score']}% | {c['status'].upper()} | {c['detail']} |" for c in controls]
    return {"overall_score": overall, "controls": controls, "markdown": "\n".join(md_lines)}


def _table_exists(conn, name: str) -> bool:
    return bool(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())
