"""Timeline: everything the connected tools saw in one time window, on one chart and one list.

Like a SIEM search: pick a range (a preset, "last N minutes/hours/days", or an exact from-to), see the
volume over time per source, and the individual alerts behind it, newest first. Each source is asked
in parallel; one that fails or is not connected is reported and the others still show. Read-only.
"""
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from . import grafana, openappsec, snort, store, wazuh
from .db import get_integration

SOURCES = {"wazuh": "Wazuh", "snort": "Snort", "waf": "Web firewall", "cerberus": "CERBERUS detections"}
STEPS = (60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400)
LONGEST = 30 * 86400
PER_SOURCE = 150
SHOWN = 300
UNITS = {"m": 60, "h": 3600, "d": 86400}
SNORT_SEVERITY = {"1": 8, "2": 6, "3": 4, "4": 2}
WAF_SEVERITY = {"Critical": 9, "High": 7, "Medium": 5, "Low": 3, "Info": 2}


def _stamp(seconds: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(seconds))


def _when(value) -> int | None:
    try:
        return int(datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp())
    except (TypeError, ValueError):
        return None


def window(q: dict) -> dict:
    """The range asked for: start/end (ISO), or range = 15m / 4h / 7d (the last N minutes, hours or days). Default: last 24 hours."""
    now = int(time.time())
    start, end = _when(q.get("start")), _when(q.get("end"))
    if start is not None and end is not None and start < end and start < now:
        end = min(end, now)
        start = max(start, end - LONGEST)
        label = ""
    else:
        found = re.fullmatch(r"(\d{1,4})([mhd])", str(q.get("range") or "24h"))
        seconds = int(found.group(1)) * UNITS[found.group(2)] if found else 86400
        seconds = min(max(seconds, 60), LONGEST)
        end, start = now, now - seconds
        label = found.group(0) if found else "24h"
    span = max(60, end - start)
    step = next((s for s in STEPS if span / s <= 100), STEPS[-1])
    return {"start": start, "end": end, "span": span, "step": step, "relative": label}


def _buckets(counts: dict[int, int], w: dict) -> dict[int, int]:
    """Counts keyed by any time -> counts keyed by this window's bucket start."""
    out: dict[int, int] = {}
    for t, n in counts.items():
        key = int(t) // w["step"] * w["step"]
        out[key] = out.get(key, 0) + int(n)
    return out


def _item(source, ts, severity, title, *, host="", ip="", user="", ref="", detail="", href="") -> dict:
    ts = re.sub(r"(\.\d{3})\d+", r"\1", str(ts)).replace("+0000", "Z").replace("+00:00", "Z") if ts else None
    return {"time": ts, "source": source, "severity": int(severity), "title": str(title)[:300], "host": host or "", "ip": ip or "",
            "user": user or "", "ref": ref, "detail": str(detail or "")[:1500], "href": href}


def _wazuh(cfg: dict, w: dict, words: str) -> dict:
    must = [{"bool": {"minimum_should_match": 1, "should": [
        {"wildcard": {"rule.description": {"value": f"*{words}*", "case_insensitive": True}}},
        {"match_phrase": {"full_log": words}}]}}] if words else []
    client = wazuh._Client(cfg)
    try:
        data = client.search({
            "size": PER_SOURCE, "sort": [{"timestamp": "desc"}], "track_total_hits": True,
            "_source": ["timestamp", "agent.name", "rule.id", "rule.level", "rule.description", "data.srcip", "data.dstuser", "data.srcuser", "full_log"],
            "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": _stamp(w["start"]), "lt": _stamp(w["end"])}}}], "must": must}},
            "aggs": {"time": {"date_histogram": {"field": "timestamp", "fixed_interval": f"{w['step']}s", "min_doc_count": 0,
                                                 "extended_bounds": {"min": w["start"] // w["step"] * w["step"] * 1000, "max": (w["end"] - 1) * 1000}}}}})
    finally:
        client.close()
    window_q = f"start={_stamp(w['start'])}&end={_stamp(w['end'])}"
    items = []
    for hit in data.get("hits", {}).get("hits", []):
        s = hit.get("_source", {})
        rule, d = s.get("rule") or {}, s.get("data") or {}
        items.append(_item("wazuh", s.get("timestamp"), wazuh.severity(rule.get("level")), rule.get("description") or f"Rule {rule.get('id')}",
                           host=(s.get("agent") or {}).get("name", ""), ip=d.get("srcip", ""), user=d.get("dstuser") or d.get("srcuser") or "",
                           ref=f"rule {rule.get('id', '')} · level {rule.get('level', '')}", detail=s.get("full_log", ""),
                           href=f"#/app/wazuh/discover?rule={rule.get('id', '')}&{window_q}"))
    counts = {b["key"] // 1000: b["doc_count"] for b in data.get("aggregations", {}).get("time", {}).get("buckets", [])}
    return {"counts": _buckets(counts, w), "total": data.get("hits", {}).get("total", {}).get("value", 0), "items": items}


def _snort(cfg: dict, w: dict, words: str) -> dict:
    minutes = max(1, w["span"] // 60)
    found = snort.gather({"time": lambda: snort.over_time(cfg, minutes, w["step"], end=w["end"], text=words),
                          "latest": lambda: snort.latest(cfg, minutes, PER_SOURCE, text=words, end=w["end"])})
    first, lines = found["time"]
    counts: dict[int, int] = {}
    for values in lines.values():
        for k, n in enumerate(values):
            if n:
                counts[first + k * w["step"]] = counts.get(first + k * w["step"], 0) + n
    counts = {t: n for t, n in counts.items() if w["start"] - w["step"] < t < w["end"]}
    items = [_item("snort", a["time"], SNORT_SEVERITY.get(a["priority"], 4), a["message"], host=a["sensor"],
                   ip=a["source"] + (f" → {a['target']}" if a["target"] else ""), ref=f"sig {a['sig']} · priority {a['priority']}",
                   detail=f"{a['protocol']} {a['source']}{':' + a['source_port'] if a['source_port'] else ''} → {a['target']}"
                          f"{':' + a['target_port'] if a['target_port'] else ''}\nClassification: {a['kind'] or 'none'}",
                   href=f"#/app/snort/alerts?text={a['source']}") for a in found["latest"]]
    return {"counts": _buckets(counts, w), "total": sum(counts.values()), "items": items}


def _waf(cfg: dict, inventory: dict, w: dict, words: str) -> dict:
    back = max(1, min(720, -(-(int(time.time()) - w["start"]) // 3600)))
    lo, hi = w["start"] * 10**9, w["end"] * 10**9
    events = openappsec.pick([e for e in openappsec.all_requests(cfg, back, inventory) if lo <= e["ns"] < hi], text=words)
    first, lines = openappsec.over_time(events, w["start"], w["end"], w["step"])
    counts = {first + k * w["step"]: sum(v[k] for v in lines.values()) for k in range(len(next(iter(lines.values()), [])))}
    items = []
    for e in events[:PER_SOURCE]:
        verb = "Blocked" if e["action"] == "Prevent" else "Detected" if e["action"] == "Detect" else e["action"]
        items.append(_item("waf", e["time"], WAF_SEVERITY.get(e["severity"], 5), f"{verb}: {e['type'] or 'web request'} · {e['method']} {e['path']}".strip(),
                           host=e["asset"] or e["site"] or e["host"], ip=e["source"], ref=e["severity"] or "",
                           detail="\n".join(f"{k}: {v}" for k, v in (("Site", e["site"]), ("Query", e["query"][:500]), ("Matched", e["matched"][:500]),
                                                                       ("Found in", e["found_in"]), ("Agent host", e["host"])) if v),
                           href=f"#/app/openappsec/events?text={e['source']}"))
    return {"counts": _buckets({t: n for t, n in counts.items() if n}, w), "total": len(events), "items": items}


def _cerberus(conn, w: dict, words: str) -> dict:
    span = {"start": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(w["start"])), "end": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(w["end"]))}
    where, params = store._event_filters(q=words, **span)
    counts: dict[int, int] = {}
    for (ts,) in conn.execute(f"SELECT e.ts {store.EVENT_FROM} WHERE {' AND '.join(where)} LIMIT 200000", params):
        seconds = _when(ts)
        if seconds is not None:
            counts[seconds] = counts.get(seconds, 0) + 1
    items = [_item("cerberus", e["ts"], e["severity"], e["title"], host=e.get("asset_name") or "", ip=e.get("source_ip") or "",
                   user=e.get("username") or "", ref=" · ".join(filter(None, [e.get("ref"), e.get("source"), f"INC-{e['incident_id']:04d}" if e.get("incident_id") else ""])),
                   detail=e.get("message") or "", href=f"#/incidents/{e['incident_id']}" if e.get("incident_id") else "")
             for e in store.query_events(conn, q=words, limit=PER_SOURCE, **span)]
    return {"counts": _buckets(counts, w), "total": sum(counts.values()), "items": items}


def build(conn, q: dict) -> dict:
    w = window(q)
    words = store.text(q.get("q"), 200).replace("*", " ").replace("?", " ").strip()
    wanted = [s for s in str(q.get("sources") or "").split(",") if s in SOURCES] or list(SOURCES)
    min_severity = store.clamp(q.get("min"), 1, 10, 1)
    g = get_integration(conn, "grafana")
    wz = wazuh.settings(conn)
    ready = {"wazuh": wazuh.is_ready(wz), "snort": snort.is_ready(g), "waf": openappsec.is_ready(g), "cerberus": True}
    jobs = {}
    if "wazuh" in wanted and ready["wazuh"]:
        jobs["wazuh"] = lambda: _wazuh(wz, w, words)
    if "snort" in wanted and ready["snort"]:
        jobs["snort"] = lambda: _snort(g, w, words)
    if "waf" in wanted and ready["waf"]:
        inventory = openappsec.inventory(conn)
        jobs["waf"] = lambda: _waf(g, inventory, w, words)
    results, errors = {}, []
    if "cerberus" in wanted:
        results["cerberus"] = _cerberus(conn, w, words)
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {name: pool.submit(job) for name, job in jobs.items()}
        for name, future in futures.items():
            try:
                results[name] = future.result(timeout=90)
            except (grafana.GrafanaError, wazuh.WazuhError) as exc:
                errors.append({"source": SOURCES[name], "error": str(exc)[:300]})
            except Exception as exc:
                errors.append({"source": SOURCES[name], "error": f"{type(exc).__name__}: {str(exc)[:250]}"})
    first = w["start"] // w["step"] * w["step"]
    histogram = [{"t": t * 1000, **{name: r["counts"].get(t, 0) for name, r in results.items()}} for t in range(first, w["end"], w["step"])]
    merged = sorted((i for r in results.values() for i in r["items"] if i["severity"] >= min_severity),
                    key=lambda i: str(i["time"] or "")[:19], reverse=True)
    return {
        "window": {"start": _stamp(w["start"]), "end": _stamp(w["end"]), "step": w["step"], "relative": w["relative"]},
        "sources": [{"id": s, "name": n, "connected": ready[s], "selected": s in wanted, "total": results[s]["total"] if s in results else None}
                    for s, n in SOURCES.items()],
        "histogram": histogram, "items": merged[:SHOWN], "matching_items": len(merged), "errors": errors,
        "filters": {"q": words, "min": min_severity},
        "note": f"Each source contributes its newest {PER_SOURCE} matching events to the list; the chart and totals count everything in the window.",
    }
