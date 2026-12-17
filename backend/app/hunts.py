"""Proactive threat hunting.

* **Retro-hunt (no AI, cheap).** Threat-intel matching on ingest only sees new events. When a feed
  lists an address or domain *today* that was already talking to you last week, nothing would
  alert. The retro-hunt checks recent history against the current indicators and raises anything
  that was missed.
* **AI hunts.** On a schedule, CERBERUS picks hypotheses from where it is blind or where something
  just changed: MITRE ATT&CK techniques with no rule and no incident, addresses that threat-intel
  just matched, and accounts UEBA just flagged. Each hypothesis runs as a read-only investigator
  agent that must end with a structured verdict. Only hunts that found concrete evidence raise an
  event (which correlates into an incident); clean hunts are recorded quietly.
"""
from __future__ import annotations

import json
import re
import time

from .db import ago, audit, db, get_setting, now, set_setting

SCHEMA = """
CREATE TABLE IF NOT EXISTS ai_hunts (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'ai',
    hkey TEXT NOT NULL DEFAULT '',
    hypothesis TEXT NOT NULL,
    basis TEXT NOT NULL DEFAULT '',
    technique TEXT NOT NULL DEFAULT '',
    run_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running',
    found INTEGER NOT NULL DEFAULT 0,
    severity INTEGER NOT NULL DEFAULT 0,
    confidence TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    evidence_json TEXT NOT NULL DEFAULT '[]',
    tokens INTEGER NOT NULL DEFAULT 0,
    actor TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ai_hunts_ts ON ai_hunts(ts DESC);
"""
DEFAULTS = {"enabled": False, "interval_hours": 24, "per_run": 2, "agent": "investigator", "lookback_days": 7,
            "retro_enabled": True, "retro_days": 14, "min_severity_to_raise": 5}
RESULT_RX = re.compile(r"HUNT_RESULT\s*(\{.*\})", re.S)
_LAST = {"t": 0.0, "retro": 0.0}


def config(conn) -> dict:
    try:
        saved = json.loads(get_setting(conn, "hunt_config", "{}") or "{}")
    except ValueError:
        saved = {}
    return {**DEFAULTS, **{k: v for k, v in saved.items() if k in DEFAULTS}}


def save_config(conn, data: dict, actor: str) -> dict:
    cfg = config(conn)
    for k, d in DEFAULTS.items():
        if k in data:
            try:
                cfg[k] = bool(data[k]) if isinstance(d, bool) else type(d)(data[k])
            except (TypeError, ValueError):
                pass
    cfg["per_run"] = max(1, min(int(cfg["per_run"]), 6))
    cfg["interval_hours"] = max(1, min(int(cfg["interval_hours"]), 24 * 14))
    cfg["lookback_days"] = max(1, min(int(cfg["lookback_days"]), 30))
    cfg["retro_days"] = max(1, min(int(cfg["retro_days"]), 90))
    set_setting(conn, "hunt_config", json.dumps(cfg))
    audit(conn, actor, "hunt.config", cfg)
    return cfg


def list_hunts(conn, limit: int = 60) -> list[dict]:
    out = []
    for r in conn.execute("SELECT * FROM ai_hunts ORDER BY id DESC LIMIT ?", (limit,)).fetchall():
        d = dict(r)
        d["evidence"] = json.loads(d.pop("evidence_json") or "[]")
        out.append(d)
    return out


# ───────────────────────── retro-hunt ─────────────────────────

def retro_hunt(conn, days: int | None = None) -> dict:
    from . import store, threatintel
    cfg = config(conn)
    days = days or cfg["retro_days"]
    since = ago(days=days)
    flagged = {r[0] for r in conn.execute("SELECT DISTINCT source_ip FROM events WHERE source IN ('threatintel', 'hunt') AND source_ip != ''").fetchall()}
    found = []
    for r in conn.execute("SELECT source_ip, COUNT(*) n, MIN(ts) first, MAX(ts) last, MAX(incident_id) inc FROM events "
                          "WHERE ts >= ? AND source_ip != '' AND source NOT IN ('threatintel', 'hunt', 'aegis') GROUP BY source_ip LIMIT 20000",
                          (since,)).fetchall():
        ip = r["source_ip"]
        if ip in flagged:
            continue
        hit = threatintel.lookup_ip(ip)
        if not hit:
            continue
        feed = hit.get("feed") or hit.get("source") or "threat intel"
        store.ingest_event(conn, {
            "source": "hunt", "source_event_id": f"retro:ip:{ip}", "event_type": "retro_hunt", "severity": 7 if int(hit.get("confidence") or 80) >= 80 else 5,
            "timestamp": r["last"], "source_ip": ip, "title": f"Retro-hunt: {ip} is now listed by {feed} and was seen {r['n']} times since {r['first'][:10]}",
            "message": f"Indicator {hit.get('indicator', ip)} ({feed}, confidence {hit.get('confidence', '?')}). Activity from {r['first']} to {r['last']}.",
            "evidence_ref": {"backend": "hunt", "kind": "retro", "indicator": hit.get("indicator", ip), "feed": feed},
        })
        found.append(ip)
    domains = [d["value"] for d in conn.execute("SELECT value FROM ioc_watchlist WHERE kind = 'domain' AND enabled = 1 AND created_at >= ? LIMIT 300",
                                                 (ago(days=1),)).fetchall()]
    for dom in domains:
        row = conn.execute("SELECT COUNT(*) n, MAX(ts) last, MAX(source_ip) ip FROM events WHERE ts >= ? AND source NOT IN ('threatintel', 'hunt') "
                           "AND (message LIKE ? OR title LIKE ?)", (since, f"%{dom}%", f"%{dom}%")).fetchone()
        if row["n"]:
            store.ingest_event(conn, {
                "source": "hunt", "source_event_id": f"retro:domain:{dom}", "event_type": "retro_hunt", "severity": 7, "timestamp": row["last"],
                "source_ip": row["ip"] or "", "title": f"Retro-hunt: newly listed domain {dom} appears in {row['n']} past event(s)",
                "message": f"The domain was added to the watchlist in the last day; it appears in events since {since[:10]}.",
                "evidence_ref": {"backend": "hunt", "kind": "retro", "indicator": dom}})
            found.append(dom)
    conn.execute("INSERT INTO ai_hunts (ts, kind, hkey, hypothesis, basis, status, found, severity, summary, actor) VALUES (?, 'retro', 'retro', ?, ?, ?, ?, ?, ?, 'scheduler')",
                 (now(), f"Have any current threat-intel indicators been active in the last {days} days without an alert?",
                  "Deterministic check of recent history against today's feeds", "found" if found else "clear", len(found), 7 if found else 0,
                  f"{len(found)} missed indicator(s): {', '.join(found[:8])}" if found else "Nothing missed."))
    set_setting(conn, "hunt_retro_last", now())
    return {"found": found, "days": days}


# ───────────────────────── AI hunts ─────────────────────────

def candidates(conn) -> list[dict]:
    from . import soc_studio
    cfg = config(conn)
    recent = {r[0] for r in conn.execute("SELECT hkey FROM ai_hunts WHERE ts >= ? AND kind = 'ai'", (ago(days=7),)).fetchall()}
    out = []
    for r in conn.execute("SELECT source_ip, title, MAX(ts) ts FROM events WHERE source = 'threatintel' AND ts >= ? AND source_ip != '' "
                          "GROUP BY source_ip ORDER BY ts DESC LIMIT 5", (ago(days=1),)).fetchall():
        out.append({"key": f"intel:{r['source_ip']}", "technique": "", "basis": f"Threat intel matched it: {r['title'][:160]}",
                    "hypothesis": f"{r['source_ip']} is a known-malicious address that has been talking to us. Determine everything it did, which hosts "
                                  f"and accounts it touched, and whether any connection, login or request succeeded."})
    for r in conn.execute("SELECT kind, entity, score, detail_json FROM ueba_findings WHERE ts >= ? AND score >= 70 ORDER BY score DESC LIMIT 5",
                          (ago(days=1),)).fetchall():
        if r["entity"].startswith("asset:"):
            continue
        out.append({"key": f"ueba:{r['entity']}", "technique": "T1078", "basis": f"UEBA {r['kind'].replace('ueba_', '').replace('_', ' ')} (score {r['score']})",
                    "hypothesis": f"The account '{r['entity']}' may be compromised. Look for follow-on activity after its anomalous login: new sessions "
                                  f"from unusual addresses, privilege changes, new services or scheduled tasks, and access to sensitive hosts."})
    heat = soc_studio.mitre_heatmap(conn)
    priority = ("TA0001", "TA0002", "TA0003", "TA0004", "TA0006", "TA0008", "TA0010", "TA0011")
    gaps = []
    for t in heat["tactics"]:
        for c in t["techniques"]:
            if not c["hits"] and not c["rules"]:
                gaps.append((0 if t["id"] in priority else 1, t, c))
    gaps.sort(key=lambda g: g[0])
    for _, t, c in gaps:
        out.append({"key": f"mitre:{c['id']}", "technique": c["id"], "basis": f"Blind spot: no detection rule and no incident for {c['id']} ({t['name']})",
                    "hypothesis": f"An attacker may be using {c['id']} {c['name']} ({t['name']}) without triggering anything, because CERBERUS has no rule "
                                  f"for it. Look for concrete traces of this technique in the last {cfg['lookback_days']} days."})
    return [c for c in out if c["key"] not in recent]


def _prompt(h: dict, days: int) -> str:
    return (f"THREAT HUNT.\nHypothesis: {h['hypothesis']}\nWhy now: {h['basis']}\n\n"
            f"Search the available telemetry (last {days} days) for evidence that supports or refutes the hypothesis. Use read-only tools only. "
            "Cite event ids, addresses, hosts, users and times. Absence of data is not a finding: if a data source you would need is not connected, say so.\n"
            "End your answer with exactly one line in this form:\n"
            'HUNT_RESULT {"found": true|false, "severity": 1-10, "confidence": "low|medium|high", "summary": "<one sentence>", '
            '"source_ip": "<main attacker address or empty>", "evidence": ["<event ids or log lines>"]}\n'
            "Set found to true only with concrete evidence of malicious or policy-violating activity.")


def parse_result(reply: str) -> dict:
    m = RESULT_RX.search(reply or "")
    if not m:
        return {"found": False, "severity": 0, "confidence": "low", "summary": "The agent did not return a structured hunt result.", "source_ip": "", "evidence": [],
                "parsed": False}
    raw = m.group(1)
    depth, end = 0, 0
    for i, ch in enumerate(raw):
        depth += ch == "{"
        depth -= ch == "}"
        if depth == 0:
            end = i + 1
            break
    try:
        d = json.loads(raw[:end] if end else raw)
    except ValueError:
        return {"found": False, "severity": 0, "confidence": "low", "summary": "The hunt result was not valid JSON.", "source_ip": "", "evidence": [], "parsed": False}
    sev = d.get("severity")
    return {"found": d.get("found") is True, "severity": max(0, min(10, int(sev))) if isinstance(sev, (int, float)) else 0,
            "confidence": str(d.get("confidence") or "low").lower()[:10], "summary": str(d.get("summary") or "")[:500],
            "source_ip": str(d.get("source_ip") or "")[:64], "evidence": [str(e)[:300] for e in (d.get("evidence") or [])][:20], "parsed": True}


def run_hunt(conn, h: dict, actor: str = "AI hunt") -> dict:
    from . import harness, store
    cfg = config(conn)
    hid = conn.execute("INSERT INTO ai_hunts (ts, kind, hkey, hypothesis, basis, technique, actor) VALUES (?, 'ai', ?, ?, ?, ?, ?)",
                       (now(), h.get("key", "custom"), h["hypothesis"][:1000], h.get("basis", "")[:300], h.get("technique", ""), actor)).lastrowid
    try:
        run = harness.execute_run(conn, prompt=_prompt(h, cfg["lookback_days"]), actor=actor, agent_slug=cfg["agent"], trigger_source="hunt")
    except Exception as exc:  # noqa: BLE001
        conn.execute("UPDATE ai_hunts SET status = 'failed', summary = ? WHERE id = ?", (str(exc)[:500], hid))
        return {"id": hid, "status": "failed", "error": str(exc)[:300]}
    run = run or {}
    res = parse_result(run.get("reply") or "")
    from . import counter
    tainted = counter.run_was_tainted(run)
    status = "failed" if run.get("status") == "failed" else "found" if res["found"] else "inconclusive" if tainted else "clear"
    if tainted and not res["found"]:
        # The agent read telemetry that tries to manipulate AI; "nothing found" may be exactly what the attacker asked for.
        res = {**res, "summary": "Inconclusive: the hunt read telemetry containing instructions aimed at AI, so a clean result cannot be trusted. "
                                 + (res["summary"] or "")}
    conn.execute("UPDATE ai_hunts SET run_id = ?, status = ?, found = ?, severity = ?, confidence = ?, summary = ?, evidence_json = ?, tokens = ? WHERE id = ?",
                 (run.get("id", ""), status, int(res["found"]), res["severity"], res["confidence"], res["summary"] or (run.get("error") or "")[:500],
                  json.dumps(res["evidence"]), int(run.get("total_tokens") or 0), hid))
    if res["found"] and (res["severity"] >= cfg["min_severity_to_raise"] or res["confidence"] == "high"):
        store.ingest_event(conn, {
            "source": "hunt", "source_event_id": f"hunt:{hid}", "event_type": "ai_hunt", "severity": max(res["severity"], 5), "timestamp": now(),
            "source_ip": res["source_ip"], "title": f"AI hunt: {res['summary'] or h['hypothesis']}"[:200],
            "message": f"Hypothesis: {h['hypothesis']}\nEvidence: {'; '.join(res['evidence'])}"[:2000],
            "evidence_ref": {"backend": "hunt", "hunt_id": hid, "run_id": run.get("id", ""), "technique": h.get("technique", "")},
        })
    audit(conn, actor, "hunt.run", {"hunt_id": hid, "run_id": run.get("id"), "status": status, "found": res["found"]})
    return {"id": hid, "status": status, "run_id": run.get("id", ""), **res}


def run_batch(actor: str = "AI hunt", n: int | None = None, custom: str = "") -> list[dict]:
    with db() as conn:
        cfg = config(conn)
        picks = [{"key": "custom", "hypothesis": custom.strip()[:1000], "basis": f"Asked by {actor}", "technique": ""}] if custom.strip() \
            else candidates(conn)[: (n or cfg["per_run"])]
    out = []
    for h in picks:
        with db() as conn:
            out.append(run_hunt(conn, h, actor))
    with db() as conn:
        set_setting(conn, "hunt_last_run", now())
    return out


def summary(conn) -> dict:
    return {"config": config(conn), "hunts": list_hunts(conn), "next_candidates": candidates(conn)[:8],
            "last_run": get_setting(conn, "hunt_last_run", ""), "retro_last": get_setting(conn, "hunt_retro_last", "")}


def tick() -> None:
    if time.monotonic() - _LAST["t"] < 600:
        return
    _LAST["t"] = time.monotonic()
    from . import ai, jobs
    with db() as conn:
        cfg = config(conn)
        if cfg["retro_enabled"] and get_setting(conn, "hunt_retro_last", "") < ago(hours=6):
            retro_hunt(conn)
        if not cfg["enabled"] or get_setting(conn, "hunt_last_run", "") > ago(hours=cfg["interval_hours"]):
            return
        if not ai.active_provider(conn) or any(j["kind"] == "hunt" and not j["done"] for j in jobs.active()):
            return
        set_setting(conn, "hunt_last_run", now())
    jobs.start_call("hunt", "AI hunt", lambda: run_batch(), "scheduled hunts")
