"""Similar past cases: retrieval over incidents your analysts already closed.

A small TF-IDF index over closed incidents (title, AI reason, close reason, notes, rule, technique)
is rebuilt every few minutes. Given a new incident it returns the closest past cases with how they
ended (the analyst disposition), so triage and agents can learn from your own history instead of
starting cold. Shared rule ids, source IPs and assets add a bonus on top of text similarity.
"""
from __future__ import annotations

import math
import re
import threading
import time
from collections import Counter

from .db import db

REBUILD_S = 300
MAX_DOCS = 20000
_STOP = {"the", "and", "for", "from", "with", "this", "that", "was", "were", "has", "have", "are", "not", "but", "into", "via", "on", "in",
         "of", "to", "a", "an", "is", "by", "at", "or", "as", "be", "it", "its", "after", "detected", "multiple", "alert", "event", "events"}
_IDX: dict = {"t": 0.0, "docs": [], "df": Counter(), "n": 0}
_LOCK = threading.Lock()


def _tokens(text: str) -> list[str]:
    words = re.findall(r"[a-z][a-z0-9_\-]{2,}|\d{1,3}(?:\.\d{1,3}){3}|t\d{4}(?:\.\d{3})?", (text or "").lower())
    return [w for w in words if w not in _STOP]


def _doc_text(r) -> str:
    return " ".join(str(r[k] or "") for k in ("title", "ai_reason", "close_reason", "ai_technique", "rule_id", "notes"))


def _build(conn) -> None:
    rows = conn.execute(
        "SELECT i.id, i.title, i.ai_reason, i.close_reason, i.ai_technique, i.rule_id, i.source_ip, i.asset_id, i.status, i.disposition, "
        "i.disposition_by, i.ai_verdict, i.severity, i.resolved_at, "
        "(SELECT GROUP_CONCAT(substr(body, 1, 300), ' ') FROM incident_notes n WHERE n.incident_id = i.id AND n.kind IN ('note', 'report', 'action')) AS notes "
        "FROM incidents i WHERE i.status IN ('resolved', 'false_positive') AND i.demo = 0 ORDER BY i.id DESC LIMIT ?", (MAX_DOCS,)).fetchall()
    docs, df = [], Counter()
    for r in rows:
        tf = Counter(_tokens(_doc_text(r)))
        if not tf:
            continue
        df.update(tf.keys())
        docs.append({"id": r["id"], "tf": tf, "title": r["title"], "rule_id": r["rule_id"] or "", "source_ip": r["source_ip"] or "",
                     "asset_id": r["asset_id"], "status": r["status"], "disposition": r["disposition"] or ("false_positive" if r["status"] == "false_positive" else ""),
                     "disposition_by": r["disposition_by"] or "", "ai_verdict": r["ai_verdict"] or "", "close_reason": r["close_reason"] or "",
                     "severity": r["severity"], "resolved_at": r["resolved_at"] or ""})
    n = len(docs)
    for d in docs:
        vec = {w: (1 + math.log(c)) * math.log((n + 1) / (df[w] + 0.5)) for w, c in d["tf"].items()}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        d["vec"] = {w: v / norm for w, v in vec.items()}
        del d["tf"]
    with _LOCK:
        _IDX.update(t=time.monotonic(), docs=docs, df=df, n=n)


def refresh(conn=None, force: bool = False) -> None:
    if not force and time.monotonic() - _IDX["t"] < REBUILD_S and _IDX["docs"]:
        return
    if conn is not None:
        _build(conn)
    else:
        with db() as c:
            _build(c)


def similar(conn, *, incident: dict | None = None, text: str = "", k: int = 3, exclude_id: int | None = None,
            before: str = "", human_only: bool = False) -> list[dict]:
    """Closest closed incidents. ``before`` restricts to cases resolved before that time (used by benchmarks to avoid hindsight)."""
    refresh(conn)
    q_text = text or " ".join(str((incident or {}).get(f) or "") for f in ("title", "ai_reason", "ai_technique", "rule_id"))
    tf = Counter(_tokens(q_text))
    if not tf:
        return []
    with _LOCK:
        docs, df, n = _IDX["docs"], _IDX["df"], _IDX["n"]
    qv = {w: (1 + math.log(c)) * math.log((n + 1) / (df.get(w, 0) + 0.5)) for w, c in tf.items()}
    qn = math.sqrt(sum(v * v for v in qv.values())) or 1.0
    inc = incident or {}
    scored = []
    for d in docs:
        if d["id"] == exclude_id or (before and d["resolved_at"] and d["resolved_at"] >= before):
            continue
        if human_only and (not d["disposition"] or d["disposition_by"] == "system"):
            continue
        s = sum(v * d["vec"].get(w, 0.0) for w, v in qv.items()) / qn
        if inc.get("rule_id") and inc["rule_id"] == d["rule_id"]:
            s += 0.15
        if inc.get("source_ip") and inc["source_ip"] == d["source_ip"]:
            s += 0.10
        if inc.get("asset_id") and inc["asset_id"] == d["asset_id"]:
            s += 0.05
        if s >= 0.12:
            scored.append((s, d))
    scored.sort(key=lambda x: -x[0])
    return [{"id": d["id"], "ref": f"INC-{d['id']:04d}", "title": d["title"], "score": round(s, 3), "disposition": d["disposition"],
             "status": d["status"], "ai_verdict": d["ai_verdict"], "close_reason": d["close_reason"][:300], "severity": d["severity"],
             "resolved_at": d["resolved_at"]} for s, d in scored[:k]]


def prompt_block(cases: list[dict]) -> str:
    """Text for an AI prompt. Past cases are evidence about how *similar* things ended, not proof about this one."""
    if not cases:
        return ""
    lines = []
    for c in cases:
        how = c["disposition"].replace("_", " ") if c["disposition"] else c["status"].replace("_", " ")
        lines.append(f"- {c['ref']} (similarity {c['score']:.2f}): \"{c['title'][:140]}\" → closed as {how}"
                     + (f"; reason: {c['close_reason'][:200]}" if c["close_reason"] else ""))
    return ("\n\nSIMILAR PAST CASES closed by this SOC's analysts (use as a prior; this incident may differ — weigh its own evidence first):\n"
            + "\n".join(lines))
