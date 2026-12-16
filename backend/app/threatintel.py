"""Threat-intelligence feeds: pull, store, match.

Built-in public feeds need no key (abuse.ch Feodo / SSLBL / URLhaus / ThreatFox, Spamhaus DROP,
Emerging Threats compromised hosts, CINS Army, blocklist.de). AlienVault OTX and MISP are added
with an API key. Indicators land in the existing IOC watchlist with their feed, confidence and an
expiry; feeds refresh on their own schedule and indicators that drop out of a feed age out.

Matching happens on ingest: an event whose source address (or a domain / URL in its text) is a known
indicator produces one ``threatintel`` event per indicator per day, which correlates into the same
incident and raises its severity. The IP lookup page lists every feed that knows an address.
"""
from __future__ import annotations

import bisect
import ipaddress
import json
import re
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx

from .db import DATA_DIR, audit, db, iso, now
from .secrets_store import decrypt, encrypt

SCHEMA = """
CREATE TABLE IF NOT EXISTS intel_feeds (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    url TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'ip',
    format TEXT NOT NULL DEFAULT 'plain',
    confidence INTEGER NOT NULL DEFAULT 80,
    tags TEXT NOT NULL DEFAULT '',
    api_key TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 0,
    builtin INTEGER NOT NULL DEFAULT 0,
    interval_hours INTEGER NOT NULL DEFAULT 6,
    last_sync TEXT NOT NULL DEFAULT '',
    last_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
"""
IOC_MIGRATIONS = {"feed_id": "INTEGER", "expires_at": "TEXT NOT NULL DEFAULT ''", "last_seen_at": "TEXT NOT NULL DEFAULT ''"}

BUILTIN = [
    ("abuse.ch Feodo Tracker (botnet C2)", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", "ip", "plain", 95, "c2,botnet", 1),
    ("abuse.ch SSL Blacklist (C2 IPs)", "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt", "ip", "plain", 90, "c2,malware", 0),
    ("abuse.ch URLhaus (malware URLs)", "https://urlhaus.abuse.ch/downloads/text_recent/", "url", "plain", 85, "malware-distribution", 0),
    ("abuse.ch ThreatFox (recent IOCs)", "https://threatfox.abuse.ch/export/json/recent/", "mixed", "threatfox", 85, "threatfox", 0),
    ("Spamhaus DROP (hijacked networks)", "https://www.spamhaus.org/drop/drop.txt", "cidr", "plain", 95, "drop,hijacked", 1),
    ("Emerging Threats compromised IPs", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "ip", "plain", 80, "compromised", 1),
    ("CINS Army bad actors", "https://cinsscore.com/list/ci-badguys.txt", "ip", "plain", 70, "scanner,attacker", 0),
    ("blocklist.de attackers", "https://lists.blocklist.de/lists/all.txt", "ip", "plain", 65, "attacker,bruteforce", 0),
]
MAX_PER_FEED = 60000
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,24})\b", re.I)


def migrate(conn) -> None:
    conn.executescript(SCHEMA)
    have = {r["name"] for r in conn.execute("PRAGMA table_info(ioc_watchlist)")}
    for col, decl in IOC_MIGRATIONS.items():
        if col not in have:
            conn.execute(f"ALTER TABLE ioc_watchlist ADD COLUMN {col} {decl}")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ioc_value ON ioc_watchlist(value)")
    for name, url, kind, fmt, conf, tags, on in BUILTIN:
        conn.execute("INSERT OR IGNORE INTO intel_feeds (name, url, kind, format, confidence, tags, enabled, builtin, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)",
                     (name, url, kind, fmt, conf, tags, on, now()))


def list_feeds(conn) -> list[dict]:
    out = []
    for r in conn.execute("SELECT * FROM intel_feeds ORDER BY builtin DESC, name").fetchall():
        d = dict(r)
        d["has_key"] = bool(d.pop("api_key"))
        d["indicators"] = conn.execute("SELECT COUNT(*) FROM ioc_watchlist WHERE feed_id = ?", (d["id"],)).fetchone()[0]
        out.append(d)
    return out


def save_feed(conn, data: dict, actor: str) -> dict:
    fmt = data.get("format") if data.get("format") in ("plain", "csv", "threatfox", "otx", "misp") else "plain"
    kind = data.get("kind") if data.get("kind") in ("ip", "cidr", "domain", "url", "hash", "mixed") else "ip"
    name = str(data.get("name") or "").strip()[:80]
    url = str(data.get("url") or "").strip()[:400]
    if fmt == "otx" and not url:
        url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
    if not name or not url.startswith("https://"):
        raise ValueError("A name and an https:// URL are required")
    key = encrypt(str(data["api_key"]).strip(), DATA_DIR) if data.get("api_key") else ""
    if data.get("id"):
        conn.execute("UPDATE intel_feeds SET name=?, url=?, kind=?, format=?, confidence=?, tags=?, interval_hours=?, enabled=? "
                     + (", api_key=?" if key else "") + " WHERE id=? AND builtin=0",
                     (name, url, kind, fmt, int(data.get("confidence") or 80), str(data.get("tags") or "")[:120],
                      max(1, int(data.get("interval_hours") or 6)), 1 if data.get("enabled", True) else 0, *([key] if key else []), int(data["id"])))
        fid = int(data["id"])
    else:
        cur = conn.execute("INSERT INTO intel_feeds (name, url, kind, format, confidence, tags, api_key, enabled, interval_hours, created_at) "
                           "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)", (name, url, kind, fmt, int(data.get("confidence") or 80),
                                                                    str(data.get("tags") or "")[:120], key, max(1, int(data.get("interval_hours") or 6)), now()))
        fid = cur.lastrowid
    audit(conn, actor, "intel.feed.save", {"id": fid, "name": name, "format": fmt})
    return next(f for f in list_feeds(conn) if f["id"] == fid)


def toggle_feed(conn, fid: int, enabled: bool, actor: str) -> None:
    conn.execute("UPDATE intel_feeds SET enabled = ? WHERE id = ?", (1 if enabled else 0, fid))
    if not enabled:
        conn.execute("DELETE FROM ioc_watchlist WHERE feed_id = ?", (fid,))
        _INDEX.clear()
    audit(conn, actor, "intel.feed.toggle", {"id": fid, "enabled": enabled})


def delete_feed(conn, fid: int, actor: str) -> bool:
    conn.execute("DELETE FROM ioc_watchlist WHERE feed_id = ?", (fid,))
    cur = conn.execute("DELETE FROM intel_feeds WHERE id = ? AND builtin = 0", (fid,))
    _INDEX.clear()
    audit(conn, actor, "intel.feed.delete", {"id": fid})
    return cur.rowcount > 0


def _classify(v: str) -> str | None:
    v = v.strip()
    if not v:
        return None
    try:
        if "/" in v:
            ipaddress.ip_network(v, strict=False)
            return "cidr"
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if re.match(r"^https?://", v, re.I):
        return "url"
    if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", v):
        return "hash"
    if re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,24}", v, re.I):
        return "domain"
    return None


def _parse(feed: dict, text: str) -> list[tuple[str, str, str]]:
    """Return (kind, value, note) tuples."""
    out = []
    fmt = feed["format"]
    if fmt == "threatfox":
        data = json.loads(text)
        for _id, items in (data.items() if isinstance(data, dict) else []):
            for it in items if isinstance(items, list) else []:
                val = str(it.get("ioc_value") or "")
                if it.get("ioc_type") == "ip:port":
                    val = val.rsplit(":", 1)[0]
                k = _classify(val)
                if k:
                    out.append((k, val, f"{it.get('malware_printable') or ''} {it.get('threat_type') or ''}".strip()))
        return out
    if fmt == "otx":
        data = json.loads(text)
        for pulse in data.get("results", []):
            for ind in pulse.get("indicators", []):
                k = _classify(str(ind.get("indicator") or ""))
                if k:
                    out.append((k, ind["indicator"], pulse.get("name", "")[:80]))
        return out
    if fmt == "misp":
        data = json.loads(text)
        attrs = (data.get("response") or {}).get("Attribute", []) if isinstance(data.get("response"), dict) else data.get("response", [])
        for a in attrs or []:
            val = str(a.get("value") or "").split("|")[0]
            k = _classify(val)
            if k:
                out.append((k, val, str(a.get("comment") or a.get("category") or "")[:80]))
        return out
    for line in text.splitlines():
        line = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        val = line.split(",")[0].split()[0].strip().strip('"') if fmt == "csv" or " " in line or "," in line else line
        k = _classify(val)
        if k:
            out.append((k, val, ""))
    return out


def sync_feed(conn, fid: int, actor: str = "intel-sync") -> dict:
    row = conn.execute("SELECT * FROM intel_feeds WHERE id = ?", (fid,)).fetchone()
    if not row:
        raise ValueError("Feed not found")
    feed = dict(row)
    key = decrypt(feed["api_key"], DATA_DIR) if feed["api_key"] else ""
    try:
        with httpx.Client(timeout=30.0, follow_redirects=True, headers={"User-Agent": "CERBERUS-SOC/1.0"}) as c:
            if feed["format"] == "otx":
                since = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S")
                r = c.get(feed["url"], params={"modified_since": since, "limit": 50}, headers={"X-OTX-API-KEY": key})
            elif feed["format"] == "misp":
                r = c.post(feed["url"].rstrip("/") + ("" if feed["url"].rstrip("/").endswith("restSearch") else "/attributes/restSearch"),
                           headers={"Authorization": key, "Accept": "application/json", "Content-Type": "application/json"},
                           json={"returnFormat": "json", "last": "14d", "to_ids": 1, "limit": 20000,
                                 "type": ["ip-src", "ip-dst", "domain", "hostname", "url", "sha256", "md5"]})
            else:
                r = c.get(feed["url"])
            r.raise_for_status()
            items = _parse(feed, r.text)[:MAX_PER_FEED]
    except (httpx.HTTPError, ValueError) as exc:
        conn.execute("UPDATE intel_feeds SET last_sync = ?, last_error = ? WHERE id = ?", (now(), str(exc)[:300], fid))
        return {"id": fid, "error": str(exc)[:300], "count": 0}
    ts = now()
    expires = iso(datetime.now(timezone.utc) + timedelta(days=7))
    conn.execute("BEGIN")
    try:
        for kind, val, note in items:
            conn.execute(
                "INSERT INTO ioc_watchlist (kind, value, source, confidence, tags, notes, enabled, created_by, created_at, feed_id, expires_at, last_seen_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?) ON CONFLICT(kind, value) DO UPDATE SET last_seen_at = excluded.last_seen_at, "
                "expires_at = excluded.expires_at, confidence = MAX(confidence, excluded.confidence), "
                "feed_id = COALESCE(ioc_watchlist.feed_id, excluded.feed_id)",
                (kind, val[:500], feed["name"][:60], feed["confidence"], feed["tags"], note[:200], actor, ts, fid, expires, ts))
        conn.execute("DELETE FROM ioc_watchlist WHERE feed_id = ? AND expires_at != '' AND expires_at < ?", (fid, ts))
        conn.execute("UPDATE intel_feeds SET last_sync = ?, last_count = ?, last_error = '' WHERE id = ?", (ts, len(items), fid))
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    _INDEX.clear()
    return {"id": fid, "count": len(items)}


def sync_due(conn, force: bool = False) -> list[dict]:
    out = []
    for f in conn.execute("SELECT id, last_sync, interval_hours FROM intel_feeds WHERE enabled = 1").fetchall():
        due = force or not f["last_sync"] or f["last_sync"] < iso(datetime.now(timezone.utc) - timedelta(hours=f["interval_hours"]))
        if due:
            out.append(sync_feed(conn, f["id"]))
    return out


# ───────────────────────── matching ─────────────────────────

_INDEX: dict = {}
_LOCK = threading.Lock()


def _index() -> dict:
    with _LOCK:
        hit = _INDEX.get("i")
        if hit and time.monotonic() - hit[0] < 300:
            return hit[1]
        with db() as conn:
            rows = conn.execute("SELECT kind, value, source, confidence, tags FROM ioc_watchlist WHERE enabled = 1 AND kind IN ('ip','cidr','domain','url')").fetchall()
        idx = {"ip": {}, "domain": {}, "url": {}, "nets": [], "starts": []}
        nets = []
        for r in rows:
            meta = {"feed": r["source"], "confidence": r["confidence"], "tags": r["tags"]}
            if r["kind"] == "ip":
                idx["ip"][r["value"]] = meta
            elif r["kind"] == "domain":
                idx["domain"][r["value"].lower()] = meta
            elif r["kind"] == "url":
                idx["url"][r["value"].lower()] = meta
                d = _DOMAIN_RE.search(r["value"])
                if d:
                    idx["domain"].setdefault(d.group(1).lower(), {**meta, "via_url": True})
            else:
                try:
                    n = ipaddress.ip_network(r["value"], strict=False)
                    if n.version == 4:
                        nets.append((int(n.network_address), int(n.broadcast_address), r["value"], meta))
                except ValueError:
                    pass
        nets.sort()
        idx["nets"] = nets
        idx["starts"] = [n[0] for n in nets]
        run, maxhi = 0, []
        for n in nets:
            run = max(run, n[1])
            maxhi.append(run)
        idx["maxhi"] = maxhi
        _INDEX["i"] = (time.monotonic(), idx)
        return idx


def lookup_ip(ip: str) -> dict | None:
    if not ip:
        return None
    idx = _index()
    if ip in idx["ip"]:
        return {"indicator": ip, **idx["ip"][ip]}
    try:
        n = int(ipaddress.IPv4Address(ip))
    except ValueError:
        return None
    i = bisect.bisect_right(idx["starts"], n) - 1
    while i >= 0 and idx["maxhi"][i] >= n:
        lo, hi, val, meta = idx["nets"][i]
        if lo <= n <= hi:
            return {"indicator": val, **meta}
        i -= 1
    return None


def match_text(text: str) -> list[dict]:
    idx = _index()
    out = []
    low = (text or "").lower()
    for m in _DOMAIN_RE.finditer(low):
        d = m.group(1)
        meta = idx["domain"].get(d)
        if meta:
            out.append({"indicator": d, "kind": "domain", **meta})
    for ip in set(_IP_RE.findall(text or "")):
        hit = lookup_ip(ip)
        if hit:
            out.append({**hit, "kind": "ip"})
    return out[:5]


def on_event(conn, ev: dict, asset_id=None, ts: str = "") -> None:
    """Called from ingest: raise one threatintel event per indicator per day."""
    if ev.get("source") in ("threatintel", "aegis", "sigma", "ueba"):
        return
    hits = []
    ip = str(ev.get("source_ip") or "")
    h = lookup_ip(ip)
    if h:
        hits.append({**h, "kind": "ip", "seen": ip})
    for t in match_text(f"{ev.get('title') or ''} {ev.get('message') or ''}"):
        if t["indicator"] != ip:
            hits.append({**t, "seen": t["indicator"]})
    if not hits:
        return
    from . import store
    day = (ts or now())[:10]
    for hit in hits[:3]:
        conf = int(hit.get("confidence") or 70)
        store.ingest_event(conn, {
            "source": "threatintel", "source_event_id": f"{hit['indicator']}:{day}", "event_type": "threat_intel_match",
            "severity": 9 if conf >= 90 else 8 if conf >= 75 else 6, "timestamp": ts or now(),
            "source_ip": ip if hit["kind"] == "ip" else "", "asset_id": asset_id, "rule_id": f"intel:{hit['feed']}"[:120],
            "title": f"Known malicious {hit['kind']} {hit['seen']} ({hit['feed']})"[:200],
            "message": f"{hit['seen']} matches {hit['indicator']} on {hit['feed']} (confidence {conf}%, tags: {hit.get('tags') or '-'}).",
            "evidence_ref": {"backend": "threatintel", "feed": hit["feed"], "indicator": hit["indicator"], "confidence": conf},
        })


def ip_report(conn, ip: str) -> list[dict]:
    rows = [dict(r) for r in conn.execute(
        "SELECT kind, value, source, confidence, tags, notes, last_seen_at, hit_count FROM ioc_watchlist WHERE value = ? AND enabled = 1", (ip,)).fetchall()]
    h = lookup_ip(ip)
    if h and h["indicator"] != ip:
        rows.append({"kind": "cidr", "value": h["indicator"], "source": h["feed"], "confidence": h["confidence"], "tags": h["tags"], "notes": "address is inside this network"})
    return rows


def summary(conn) -> dict:
    return {"feeds": list_feeds(conn),
            "indicators": {r["kind"]: r["n"] for r in conn.execute("SELECT kind, COUNT(*) n FROM ioc_watchlist WHERE enabled = 1 GROUP BY kind").fetchall()},
            "matches": [dict(r) for r in conn.execute(
                "SELECT id, ts, title, source_ip, incident_id, severity FROM events WHERE source = 'threatintel' ORDER BY id DESC LIMIT 50").fetchall()]}


_LAST = {"t": 0.0}


def tick() -> None:
    if time.monotonic() - _LAST["t"] < 600:
        return
    _LAST["t"] = time.monotonic()
    with db() as conn:
        sync_due(conn)
