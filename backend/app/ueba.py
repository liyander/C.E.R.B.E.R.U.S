"""Behaviour baselines (UEBA): learn what is normal per user and per host, flag what is not.

Every 15 minutes, from stored telemetry:

* **Login hours**: each account's successful logins build an hour-of-day profile (30 days). A login
  in an hour that holds under 3 % of that account's history raises ``ueba_unusual_hour``.
* **New country / impossible travel**: successful login IPs are geolocated (ip-api.com, cached; can be
  turned off). A first login from a new country raises ``ueba_new_country``; two countries too far
  apart for the time between them raises ``ueba_impossible_travel``.
* **Brute force that worked**: repeated failures from an address followed by a success for the same
  account from that address within an hour raises ``ueba_bruteforce_success`` (critical).
* **Volume spikes**: each host's hourly event count is compared with its own 14-day profile; a jump of
  more than ``spike_z`` standard deviations (and at least 3× normal) raises ``ueba_volume_spike``.
* **New behaviour**: an event type a host has never produced in its baseline raises ``ueba_new_behavior``.

Findings are ingested as ``ueba`` events, so they correlate into incidents.
"""
from __future__ import annotations

import json
import math
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

import httpx

from .db import ago, db, get_setting, now, set_setting

SCHEMA = """
CREATE TABLE IF NOT EXISTS ueba_geo (
    ip TEXT PRIMARY KEY, country TEXT NOT NULL DEFAULT '', code TEXT NOT NULL DEFAULT '',
    lat REAL, lon REAL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ueba_findings (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL, entity TEXT NOT NULL,
    score INTEGER NOT NULL DEFAULT 50, detail_json TEXT NOT NULL DEFAULT '{}', event_ts TEXT NOT NULL DEFAULT '',
    UNIQUE(kind, entity, event_ts)
);
"""
DEFAULTS = {"enabled": True, "geo_lookup": True, "baseline_days": 30, "min_logins": 15, "rare_hour_pct": 3,
            "spike_z": 4.0, "travel_kmh": 900, "bruteforce_failures": 5}
SUCCESS_TYPES = ("unusual_login", "login_success", "authentication_success", "logon", "login")
SUCCESS_TITLES = ("accepted password", "accepted publickey", "session opened", "login success", "successful login", "logged in")


def config(conn) -> dict:
    try:
        saved = json.loads(get_setting(conn, "ueba_config", "{}") or "{}")
    except ValueError:
        saved = {}
    return {**DEFAULTS, **{k: v for k, v in saved.items() if k in DEFAULTS}}


def save_config(conn, data: dict) -> dict:
    cfg = config(conn)
    for k, d in DEFAULTS.items():
        if k in data:
            try:
                cfg[k] = bool(data[k]) if isinstance(d, bool) else type(d)(data[k])
            except (TypeError, ValueError):
                pass
    set_setting(conn, "ueba_config", json.dumps(cfg))
    return cfg


def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _successes(conn, since: str) -> list:
    title_clause = " OR ".join("LOWER(title) LIKE ?" for _ in SUCCESS_TITLES)
    return conn.execute(
        f"SELECT id, ts, username, source_ip, asset_id, title FROM events WHERE ts >= ? AND demo = 0 AND username != '' "
        f"AND (event_type IN ({','.join('?' * len(SUCCESS_TYPES))}) OR {title_clause}) ORDER BY ts",
        (since, *SUCCESS_TYPES, *[f"%{t}%" for t in SUCCESS_TITLES])).fetchall()


def _geo(conn, ips: list[str], allow_lookup: bool) -> dict:
    from .insights import is_public
    out = {r["ip"]: dict(r) for r in conn.execute(
        f"SELECT * FROM ueba_geo WHERE ip IN ({','.join('?' * len(ips))})", ips).fetchall()} if ips else {}
    missing = [ip for ip in ips if ip not in out and is_public(ip)][:90]
    if missing and allow_lookup:
        try:
            with httpx.Client(timeout=6.0) as c:
                r = c.post("http://ip-api.com/batch?fields=query,status,country,countryCode,lat,lon", json=missing)
                for item in r.json() if r.status_code == 200 else []:
                    if item.get("status") == "success":
                        row = {"ip": item["query"], "country": item.get("country", ""), "code": item.get("countryCode", ""),
                               "lat": item.get("lat"), "lon": item.get("lon"), "updated_at": now()}
                        conn.execute("INSERT OR REPLACE INTO ueba_geo (ip, country, code, lat, lon, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                                     tuple(row.values()))
                        out[row["ip"]] = row
        except (httpx.HTTPError, ValueError):
            pass
    return out


def _km(a: dict, b: dict) -> float:
    la1, lo1, la2, lo2 = map(math.radians, (a["lat"], a["lon"], b["lat"], b["lon"]))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 6371 * 2 * math.asin(math.sqrt(h))


def _raise(conn, kind: str, entity: str, score: int, title: str, detail: dict, event_ts: str, source_ip: str = "",
           username: str = "", asset_id=None) -> bool:
    cur = conn.execute("INSERT OR IGNORE INTO ueba_findings (ts, kind, entity, score, detail_json, event_ts) VALUES (?, ?, ?, ?, ?, ?)",
                       (now(), kind, entity, score, json.dumps(detail, default=str), event_ts))
    if not cur.rowcount:
        return False
    from . import store
    store.ingest_event(conn, {"source": "ueba", "source_event_id": f"{kind}:{entity}:{event_ts}", "event_type": kind,
                              "severity": max(3, min(10, round(score / 10))), "timestamp": event_ts, "source_ip": source_ip,
                              "username": username, "asset_id": asset_id, "rule_id": f"ueba:{kind}", "title": title[:200],
                              "message": json.dumps(detail, default=str)[:2000], "evidence_ref": {"backend": "ueba", **{k: v for k, v in detail.items() if isinstance(v, (str, int, float))}}})
    return True


def analyse(conn) -> dict:
    cfg = config(conn)
    if not cfg["enabled"]:
        return {"enabled": False}
    found = Counter()
    last = get_setting(conn, "ueba_last_ts", "") or ago(hours=2)
    base_since = ago(days=int(cfg["baseline_days"]))
    succ = _successes(conn, base_since)
    by_user = defaultdict(list)
    for r in succ:
        by_user[r["username"]].append(r)
    geo = _geo(conn, sorted({r["source_ip"] for r in succ if r["source_ip"]}), cfg["geo_lookup"])

    for user, rows in by_user.items():
        hist = [r for r in rows if r["ts"] < last]
        new = [r for r in rows if r["ts"] >= last]
        if not new:
            continue
        hours = Counter(_ts(r["ts"]).hour for r in hist)
        for r in new:
            h = _ts(r["ts"]).hour
            if len(hist) >= int(cfg["min_logins"]):
                share = 100 * hours.get(h, 0) / len(hist)
                if share < float(cfg["rare_hour_pct"]):
                    found["unusual_hour"] += _raise(conn, "ueba_unusual_hour", user, 60, f"Login by {user} at an unusual hour ({h:02d}:00 UTC)",
                                                    {"hour_utc": h, "share_pct": round(share, 1), "baseline_logins": len(hist)},
                                                    r["ts"], r["source_ip"], user, r["asset_id"])
            g = geo.get(r["source_ip"])
            if g and g.get("country") and hist:
                seen = {geo[x["source_ip"]]["country"] for x in hist if x["source_ip"] in geo and geo[x["source_ip"]].get("country")}
                if seen and g["country"] not in seen:
                    found["new_country"] += _raise(conn, "ueba_new_country", user, 70, f"First login by {user} from {g['country']}",
                                                   {"country": g["country"], "known_countries": ", ".join(sorted(seen))[:200]},
                                                   r["ts"], r["source_ip"], user, r["asset_id"])
            prev = next((x for x in reversed(rows) if x["ts"] < r["ts"] and x["source_ip"] in geo and x["source_ip"] != r["source_ip"]), None)
            if g and prev and g.get("lat") is not None and geo[prev["source_ip"]].get("lat") is not None:
                km = _km(g, geo[prev["source_ip"]])
                hrs = max(1 / 60, (_ts(r["ts"]) - _ts(prev["ts"])).total_seconds() / 3600)
                if km > 500 and km / hrs > float(cfg["travel_kmh"]):
                    found["travel"] += _raise(conn, "ueba_impossible_travel", user, 85,
                                              f"Impossible travel for {user}: {geo[prev['source_ip']].get('country')} → {g.get('country')} in {hrs:.1f} h",
                                              {"km": round(km), "hours": round(hrs, 2), "kmh": round(km / hrs), "from_ip": prev["source_ip"], "to_ip": r["source_ip"]},
                                              r["ts"], r["source_ip"], user, r["asset_id"])
            fails = conn.execute("SELECT COUNT(*) FROM events WHERE source_ip = ? AND event_type = 'authentication_failure' AND ts BETWEEN ? AND ?",
                                 (r["source_ip"], (_ts(r["ts"]) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"), r["ts"])).fetchone()[0] if r["source_ip"] else 0
            if fails >= int(cfg["bruteforce_failures"]):
                found["bruteforce"] += _raise(conn, "ueba_bruteforce_success", user, 95,
                                              f"Brute force succeeded: {user} logged in from {r['source_ip']} after {fails} failures",
                                              {"failures_1h": fails}, r["ts"], r["source_ip"], user, r["asset_id"])

    # Hosts: hourly volume spikes and never-seen event types.
    hour_start = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:00:00Z")
    cur_counts = {r["asset_id"]: r["n"] for r in conn.execute(
        "SELECT asset_id, COUNT(*) n FROM events WHERE ts >= ? AND asset_id IS NOT NULL AND demo = 0 AND source NOT IN ('ueba','sigma','aegis') GROUP BY asset_id",
        (hour_start,)).fetchall()}
    since14 = ago(days=14)
    for asset_id, n in cur_counts.items():
        rows = conn.execute("SELECT substr(ts, 1, 13) h, COUNT(*) n FROM events WHERE asset_id = ? AND ts >= ? AND ts < ? AND demo = 0 "
                            "AND source NOT IN ('ueba','sigma','aegis') GROUP BY h", (asset_id, since14, hour_start)).fetchall()
        if len(rows) < 24:
            continue
        counts = [r["n"] for r in rows] + [0] * max(0, 14 * 24 - len(rows))
        mean = sum(counts) / len(counts)
        sd = math.sqrt(sum((c - mean) ** 2 for c in counts) / len(counts)) or 1.0
        z = (n - mean) / sd
        if z >= float(cfg["spike_z"]) and n >= 3 * max(mean, 1) and n >= 20:
            name = (conn.execute("SELECT name FROM assets WHERE id = ?", (asset_id,)).fetchone() or {"name": str(asset_id)})["name"]
            found["spike"] += _raise(conn, "ueba_volume_spike", f"asset:{asset_id}", min(90, 50 + int(z * 4)),
                                     f"Event volume spike on {name}: {n} events this hour (normal ≈ {mean:.0f})",
                                     {"count": n, "mean": round(mean, 1), "stdev": round(sd, 1), "z": round(z, 1)}, hour_start, asset_id=asset_id)
        known = {r["event_type"] for r in conn.execute("SELECT DISTINCT event_type FROM events WHERE asset_id = ? AND ts >= ? AND ts < ?",
                                                        (asset_id, since14, last)).fetchall()}
        if len(known) >= 2:
            for r in conn.execute("SELECT event_type, MIN(ts) t FROM events WHERE asset_id = ? AND ts >= ? AND demo = 0 AND source NOT IN ('ueba','sigma','aegis') GROUP BY event_type",
                                  (asset_id, last)).fetchall():
                if r["event_type"] not in known:
                    name = (conn.execute("SELECT name FROM assets WHERE id = ?", (asset_id,)).fetchone() or {"name": str(asset_id)})["name"]
                    found["new_behavior"] += _raise(conn, "ueba_new_behavior", f"asset:{asset_id}:{r['event_type']}", 40,
                                                    f"New behaviour on {name}: first '{r['event_type']}' event in 14 days",
                                                    {"event_type": r["event_type"]}, r["t"], asset_id=asset_id)
    set_setting(conn, "ueba_last_ts", now())
    return {"enabled": True, "users": len(by_user), "findings": dict(found)}


def profile(conn, username: str) -> dict:
    cfg = config(conn)
    rows = [r for r in _successes(conn, ago(days=int(cfg["baseline_days"]))) if r["username"] == username]
    geo = {r["ip"]: dict(r) for r in conn.execute("SELECT * FROM ueba_geo").fetchall()}
    hours = Counter(_ts(r["ts"]).hour for r in rows)
    return {"username": username, "logins": len(rows), "hours": [hours.get(h, 0) for h in range(24)],
            "countries": Counter(geo[r["source_ip"]]["country"] for r in rows if r["source_ip"] in geo).most_common(8),
            "addresses": Counter(r["source_ip"] for r in rows).most_common(10)}


def summary(conn) -> dict:
    findings = [dict(r) | {"detail": json.loads(r["detail_json"] or "{}")} for r in conn.execute(
        "SELECT * FROM ueba_findings ORDER BY id DESC LIMIT 100").fetchall()]
    for f in findings:
        f.pop("detail_json", None)
    users = conn.execute("SELECT username, COUNT(*) n, MAX(ts) last FROM events WHERE username != '' AND demo = 0 AND (event_type IN "
                         f"({','.join('?' * len(SUCCESS_TYPES))})) GROUP BY username ORDER BY n DESC LIMIT 30", SUCCESS_TYPES).fetchall()
    return {"config": config(conn), "findings": findings, "users": [dict(u) for u in users], "last_run": get_setting(conn, "ueba_last_ts", "")}


_LAST = {"t": 0.0}


def tick() -> None:
    if time.monotonic() - _LAST["t"] < 900:
        return
    _LAST["t"] = time.monotonic()
    with db() as conn:
        analyse(conn)
