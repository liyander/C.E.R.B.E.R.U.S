"""Making the AI measurably better.

* **Ground truth.** When analysts close an incident they record a *disposition* (true positive,
  benign, false positive, noise, duplicate). Closes made by machines (auto-close, suppression) are
  labelled ``system`` and left out of accuracy by default, so the AI is not graded on its own echo.
* **Verdict log.** Every AI verdict is stored with the provider, model, prompt version and the skill
  and past cases that informed it, so accuracy can be broken down by each of them.
* **Metrics.** Accuracy, precision and recall on "is this a real threat?", exact agreement, a
  confusion matrix, calibration by confidence, a weekly trend, and the misses that matter most (the
  AI said benign or noise and an analyst confirmed an attack).
* **Drift.** Once a day the last 7 days are compared with the 30 days before; a clear drop raises a
  notification.
* **Benchmarks.** Replay triage on labelled incidents with any provider/model to compare them on
  your own data. Past-case retrieval during a benchmark only sees cases closed *before* each
  incident, so there is no hindsight.
* **Context for triage.** The best-matching trusted skill and the closest past cases are added to the
  triage prompt; both are recorded on the verdict so their effect is measurable.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from .db import audit, db, get_setting, iso, now, set_setting

SCHEMA = """
CREATE TABLE IF NOT EXISTS ai_verdicts (
    id INTEGER PRIMARY KEY,
    incident_id INTEGER NOT NULL,
    ts TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'triage',
    verdict TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT '',
    technique TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    prompt_version TEXT NOT NULL DEFAULT '',
    skill TEXT NOT NULL DEFAULT '',
    similar_ids TEXT NOT NULL DEFAULT '',
    tainted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ai_verdicts_incident ON ai_verdicts(incident_id, id DESC);
CREATE TABLE IF NOT EXISTS ai_bench_runs (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    prompt_version TEXT NOT NULL DEFAULT '',
    n INTEGER NOT NULL DEFAULT 0,
    done INTEGER NOT NULL DEFAULT 0,
    correct INTEGER NOT NULL DEFAULT 0,
    exact INTEGER NOT NULL DEFAULT 0,
    tp INTEGER NOT NULL DEFAULT 0,
    fp INTEGER NOT NULL DEFAULT 0,
    fn INTEGER NOT NULL DEFAULT 0,
    tn INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    tokens INTEGER NOT NULL DEFAULT 0,
    ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'running'
);
CREATE TABLE IF NOT EXISTS ai_bench_results (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL,
    incident_id INTEGER NOT NULL,
    verdict TEXT NOT NULL DEFAULT '',
    confidence TEXT NOT NULL DEFAULT '',
    disposition TEXT NOT NULL DEFAULT '',
    correct INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    ms INTEGER NOT NULL DEFAULT 0
);
"""
DISPOSITIONS = {
    "true_positive": "True positive (real attack or policy violation)",
    "benign": "Benign (expected or authorised activity)",
    "false_positive": "False positive (the detection was wrong)",
    "noise": "Noise (background scanning, no impact)",
    "duplicate": "Duplicate of another incident",
}
THREAT_VERDICTS = ("malicious", "suspicious")
PROMPT_BASE = "triage-v2"
DEFAULTS = {"use_skills": True, "use_cases": True, "cases_k": 3, "drift_alert": True, "drift_drop_pts": 15, "drift_min_samples": 10}


def migrate(conn) -> None:
    conn.executescript(SCHEMA)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(incidents)")}
    for col in ("disposition", "disposition_by"):
        if col not in cols:
            conn.execute(f"ALTER TABLE incidents ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
    # Give the read-only built-in agents the past-cases tool (agents are seeded once, so existing installs need this).
    for r in conn.execute("SELECT slug, allowed_tools FROM harness_agents WHERE slug IN ('triage', 'investigator')").fetchall():
        try:
            tools = json.loads(r["allowed_tools"] or "[]")
        except ValueError:
            continue
        if isinstance(tools, list) and "*" not in tools and "similar_incidents" not in tools:
            conn.execute("UPDATE harness_agents SET allowed_tools = ? WHERE slug = ?", (json.dumps(tools + ["similar_incidents"]), r["slug"]))


def config(conn) -> dict:
    try:
        saved = json.loads(get_setting(conn, "ai_quality_config", "{}") or "{}")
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
    cfg["cases_k"] = max(0, min(int(cfg["cases_k"]), 8))
    set_setting(conn, "ai_quality_config", json.dumps(cfg))
    audit(conn, actor, "ai_quality.config", cfg)
    return cfg


# ───────────────────────── ground truth ─────────────────────────

def set_disposition(conn, incident_id: int, disposition: str, by: str) -> None:
    if disposition and disposition not in DISPOSITIONS:
        raise ValueError("Unknown disposition")
    conn.execute("UPDATE incidents SET disposition = ?, disposition_by = ? WHERE id = ?", (disposition, by if disposition else "", incident_id))


def is_threat(disposition: str) -> bool | None:
    if disposition == "true_positive":
        return True
    if disposition in ("benign", "false_positive", "noise"):
        return False
    return None


def exact_match(verdict: str, disposition: str) -> bool:
    """Strict agreement: a confirmed attack must have been called malicious (suspicious only counts in the binary score)."""
    return {"true_positive": verdict == "malicious", "benign": verdict == "benign", "noise": verdict == "noise",
            "false_positive": verdict in ("benign", "noise")}.get(disposition, False)


# ───────────────────────── triage context and verdict log ─────────────────────────

def triage_context(conn, incident: dict, *, before: str = "", exclude_id: int | None = None) -> tuple[str, str, dict]:
    """(extra data for the user message, guidance for the system prompt, metadata to log)."""
    from . import casebase, harness
    cfg = config(conn)
    extra, guidance, meta = "", "", {"skill": "", "similar_ids": [], "prompt_version": PROMPT_BASE}
    if cfg["use_skills"]:
        skills = harness.match_skills(conn, f"{incident.get('title', '')} {incident.get('rule_id', '')}", limit=1)
        if skills:
            sk = skills[0]
            guidance = f"\n\nANALYST PLAYBOOK for this kind of incident ({sk['name']}):\n{str(sk.get('instructions') or '')[:1500]}"
            meta["skill"] = sk["slug"]
            meta["prompt_version"] += "+skill"
    if cfg["use_cases"] and cfg["cases_k"]:
        cases = casebase.similar(conn, incident=incident, k=cfg["cases_k"], exclude_id=exclude_id or incident.get("id"), before=before, human_only=True)
        from . import counter
        cases = counter.safe_cases(conn, cases, incident.get("id"))
        if cases:
            extra = casebase.prompt_block(cases)
            meta["similar_ids"] = [c["id"] for c in cases]
        meta["prompt_version"] += "+cases"
    return extra, guidance, meta


def record_verdict(conn, incident_id: int, verdict: dict, provider: dict, meta: dict, source: str = "triage", tainted: bool = False) -> None:
    conn.execute("INSERT INTO ai_verdicts (incident_id, ts, source, verdict, confidence, technique, provider, model, prompt_version, skill, similar_ids, tainted) "
                 "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (incident_id, now(), source, verdict["verdict"], verdict.get("confidence", ""), verdict.get("technique", "")[:80],
                  str(provider.get("name", ""))[:80], str(provider.get("model", ""))[:120], meta.get("prompt_version", ""), meta.get("skill", ""),
                  ",".join(str(i) for i in meta.get("similar_ids", [])), int(tainted)))


# ───────────────────────── metrics ─────────────────────────

def _labelled(conn, days: int, include_system: bool) -> list[dict]:
    since = iso(datetime.now(timezone.utc) - timedelta(days=days))
    rows = conn.execute(
        "SELECT v.*, i.disposition, i.disposition_by, i.title, i.resolved_at, i.severity FROM ai_verdicts v "
        "JOIN incidents i ON i.id = v.incident_id "
        "WHERE v.id = (SELECT MAX(id) FROM ai_verdicts v2 WHERE v2.incident_id = v.incident_id AND v2.source = 'triage') "
        "AND i.disposition NOT IN ('', 'duplicate') AND v.ts >= ? AND i.demo = 0" + ("" if include_system else " AND i.disposition_by != 'system'"),
        (since,)).fetchall()
    return [dict(r) for r in rows]


def _score(rows: list[dict]) -> dict:
    tp = fp = fn = tn = exact = 0
    for r in rows:
        actual = is_threat(r["disposition"])
        if actual is None:
            continue
        pred = r["verdict"] in THREAT_VERDICTS
        tp += pred and actual
        fp += pred and not actual
        fn += (not pred) and actual
        tn += (not pred) and (not actual)
        exact += exact_match(r["verdict"], r["disposition"])
    n = tp + fp + fn + tn
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    pct = lambda x: None if x is None else round(100 * x, 1)  # noqa: E731
    return {"n": n, "accuracy": pct((tp + tn) / n) if n else None, "precision": pct(prec), "recall": pct(rec),
            "f1": pct(2 * prec * rec / (prec + rec)) if prec and rec else None, "exact": pct(exact / n) if n else None,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def metrics(conn, days: int = 90, include_system: bool = False) -> dict:
    rows = _labelled(conn, days, include_system)
    overall = _score(rows)

    def by(key):
        groups: dict[str, list] = {}
        for r in rows:
            groups.setdefault(r[key] or "—", []).append(r)
        return sorted(({"key": k, **_score(v)} for k, v in groups.items()), key=lambda x: -x["n"])

    confusion: dict[str, dict] = {}
    for r in rows:
        confusion.setdefault(r["verdict"], {}).setdefault(r["disposition"], 0)
        confusion[r["verdict"]][r["disposition"]] += 1
    weeks = []
    today = datetime.now(timezone.utc)
    for w in range(11, -1, -1):
        a = iso(today - timedelta(days=7 * (w + 1)))
        b = iso(today - timedelta(days=7 * w))
        sc = _score([r for r in rows if a <= r["ts"] < b])
        weeks.append({"week_start": a[:10], **{k: sc[k] for k in ("n", "accuracy", "recall", "precision")}})
    misses = [{"incident_id": r["incident_id"], "title": r["title"], "verdict": r["verdict"], "confidence": r["confidence"], "model": r["model"],
               "ts": r["ts"], "severity": r["severity"]}
              for r in sorted(rows, key=lambda x: x["ts"], reverse=True) if r["verdict"] not in THREAT_VERDICTS and r["disposition"] == "true_positive"][:25]
    total = conn.execute("SELECT COUNT(DISTINCT incident_id) FROM ai_verdicts WHERE ts >= ?", (iso(today - timedelta(days=days)),)).fetchone()[0]
    unlabelled = conn.execute("SELECT COUNT(*) FROM incidents WHERE status IN ('resolved', 'false_positive') AND disposition = '' AND triaged_at != '' "
                              "AND demo = 0 AND resolved_at >= ?", (iso(today - timedelta(days=days)),)).fetchone()[0]
    return {"days": days, "include_system": include_system, "overall": overall, "by_model": by("model"), "by_prompt": by("prompt_version"),
            "by_skill": by("skill"), "by_confidence": by("confidence"), "confusion": confusion, "weeks": weeks, "misses": misses,
            "verdicts_logged": total, "closed_unlabelled": unlabelled, "drift": drift(conn, rows=rows), "config": config(conn),
            "benchmarks": benchmarks(conn), "dispositions": DISPOSITIONS}


def drift(conn, rows: list[dict] | None = None) -> dict:
    cfg = config(conn)
    rows = rows if rows is not None else _labelled(conn, 40, False)
    now_dt = datetime.now(timezone.utc)
    cut7, cut37 = iso(now_dt - timedelta(days=7)), iso(now_dt - timedelta(days=37))
    recent = _score([r for r in rows if r["ts"] >= cut7])
    base = _score([r for r in rows if cut37 <= r["ts"] < cut7])
    enough = recent["n"] >= cfg["drift_min_samples"] and base["n"] >= cfg["drift_min_samples"]
    drop = round(base["accuracy"] - recent["accuracy"], 1) if enough else None
    return {"recent": recent, "baseline": base, "enough_data": enough, "drop_pts": drop,
            "alert": bool(enough and drop is not None and drop >= cfg["drift_drop_pts"])}


# ───────────────────────── benchmarks ─────────────────────────

def benchmarks(conn, limit: int = 20) -> list[dict]:
    out = []
    for r in conn.execute("SELECT * FROM ai_bench_runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall():
        d = dict(r)
        scored = d["tp"] + d["fp"] + d["fn"] + d["tn"]
        d["accuracy"] = round(100 * (d["tp"] + d["tn"]) / scored, 1) if scored else None
        d["recall"] = round(100 * d["tp"] / (d["tp"] + d["fn"]), 1) if d["tp"] + d["fn"] else None
        d["precision"] = round(100 * d["tp"] / (d["tp"] + d["fp"]), 1) if d["tp"] + d["fp"] else None
        d["exact_pct"] = round(100 * d["exact"] / scored, 1) if scored else None
        out.append(d)
    return out


def bench_results(conn, run_id: int) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT b.*, i.title FROM ai_bench_results b LEFT JOIN incidents i ON i.id = b.incident_id WHERE b.run_id = ? ORDER BY b.id", (run_id,)).fetchall()]


def run_benchmark(provider: dict, n: int, actor: str):
    """Generator of progress events (runs as a background job). Never changes incidents."""
    from . import ai, triage, store
    n = max(1, min(int(n or 20), 200))
    with db() as conn:
        cases = [dict(r) for r in conn.execute(
            "SELECT id, disposition, resolved_at FROM incidents WHERE disposition IN ('true_positive', 'benign', 'false_positive', 'noise') "
            "AND disposition_by != 'system' AND demo = 0 ORDER BY resolved_at DESC LIMIT ?", (n,)).fetchall()]
        if not cases:
            raise ValueError("No incidents have an analyst disposition yet. Close a few incidents with a disposition first.")
        version = PROMPT_BASE + ("+skill" if config(conn)["use_skills"] else "") + ("+cases" if config(conn)["use_cases"] else "")
        rid = conn.execute("INSERT INTO ai_bench_runs (ts, actor, provider, model, prompt_version, n) VALUES (?, ?, ?, ?, ?, ?)",
                           (now(), actor, str(provider.get("name", ""))[:80], str(provider.get("model", ""))[:120], version, len(cases))).lastrowid
        audit(conn, actor, "ai_quality.benchmark", {"run": rid, "provider": provider.get("name"), "model": provider.get("model"), "n": len(cases)})
    yield {"type": "bench", "run_id": rid, "n": len(cases)}
    started = time.monotonic()
    tok_before = _tokens_for(f"bench-{rid}")
    for k, case in enumerate(cases, 1):
        t0 = time.monotonic()
        verdict, err = None, ""
        try:
            with db() as conn:
                inc = store.get_incident(conn, case["id"])
                data = triage._facts(conn, case["id"])
                extra, guidance, _ = triage_context(conn, inc, before=case["resolved_at"] or "", exclude_id=case["id"])
            with ai.usage("eval", actor, f"bench-{rid}"):
                verdict = ai.triage_incident(provider, data + extra, guidance=guidance)
        except Exception as exc:  # noqa: BLE001 - one bad case must not stop the benchmark
            err = str(exc)[:300]
        actual = is_threat(case["disposition"])
        pred = bool(verdict) and verdict["verdict"] in THREAT_VERDICTS
        correct = bool(verdict) and pred == actual
        col = None if not verdict else ("tp" if pred and actual else "fp" if pred else "fn" if actual else "tn")
        with db() as conn:
            conn.execute("INSERT INTO ai_bench_results (run_id, incident_id, verdict, confidence, disposition, correct, error, ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                         (rid, case["id"], verdict["verdict"] if verdict else "", verdict.get("confidence", "") if verdict else "", case["disposition"],
                          int(correct), err, int((time.monotonic() - t0) * 1000)))
            conn.execute(f"UPDATE ai_bench_runs SET done = done + 1, correct = correct + ?, exact = exact + ?, errors = errors + ?"
                         + (f", {col} = {col} + 1" if col else "") + " WHERE id = ?",
                         (int(correct), int(bool(verdict) and exact_match(verdict["verdict"], case["disposition"])), int(bool(err)), rid))
        yield {"type": "bench_progress", "run_id": rid, "done": k, "n": len(cases), "incident_id": case["id"],
               "verdict": verdict["verdict"] if verdict else "", "disposition": case["disposition"], "correct": correct, "error": err}
    with db() as conn:
        conn.execute("UPDATE ai_bench_runs SET status = 'completed', ms = ?, tokens = ? WHERE id = ?",
                     (int((time.monotonic() - started) * 1000), _tokens_for(f"bench-{rid}") - tok_before, rid))
        result = next(b for b in benchmarks(conn) if b["id"] == rid)
    yield {"type": "final", "result": result}


def _tokens_for(run_tag: str) -> int:
    with db() as conn:
        return int(conn.execute("SELECT COALESCE(SUM(total_tokens), 0) FROM ai_usage WHERE run_id = ?", (run_tag,)).fetchone()[0])


# ───────────────────────── scheduler ─────────────────────────

_LAST = {"t": 0.0}


def tick() -> None:
    if time.monotonic() - _LAST["t"] < 3600:
        return
    _LAST["t"] = time.monotonic()
    with db() as conn:
        cfg = config(conn)
        if not cfg["drift_alert"]:
            return
        today = now()[:10]
        if get_setting(conn, "ai_drift_checked", "") == today:
            return
        set_setting(conn, "ai_drift_checked", today)
        d = drift(conn)
        if d["alert"]:
            conn.execute("INSERT INTO notifications (title, body, level, audience, in_app, emailed, created_by, created_at) VALUES (?, ?, 'warning', 'admins', 1, 0, 'AI quality', ?)",
                         (f"AI triage accuracy dropped {d['drop_pts']} points",
                          f"Last 7 days: {d['recent']['accuracy']}% on {d['recent']['n']} labelled incidents; the 30 days before: {d['baseline']['accuracy']}% "
                          f"on {d['baseline']['n']}. Check AI quality for misses by model and prompt, and consider running a benchmark.", now()))
            audit(conn, "ai-quality", "ai_quality.drift_alert", d)
