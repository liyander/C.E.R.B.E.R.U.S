"""Dispositions, the verdict log, accuracy metrics, drift, benchmarks, similar past cases and the token budget."""
import os
from datetime import datetime, timedelta, timezone

import pytest

from app import ai, aiquality, casebase, triage
from app.db import iso, now


def _incident(ingest, title, **kw):
    ip = f"203.0.113.{int.from_bytes(os.urandom(1), 'big') % 250 + 1}"
    return ingest(source_ip=kw.pop("source_ip", ip), title=title, severity=kw.pop("severity", 6), rule_id=kw.pop("rule_id", f"ci-{os.urandom(3).hex()}"), **kw)["incident_id"]


def _verdict(conn, inc, verdict, days_ago=0, model="ci-model", prompt="triage-v2"):
    aiquality.record_verdict(conn, inc, {"verdict": verdict, "confidence": "high", "technique": ""}, {"name": "ci", "model": model},
                             {"prompt_version": prompt})
    if days_ago:
        conn.execute("UPDATE ai_verdicts SET ts = ? WHERE id = (SELECT MAX(id) FROM ai_verdicts)", (iso(datetime.now(timezone.utc) - timedelta(days=days_ago)),))


@pytest.fixture()
def fresh_verdicts(conn):
    conn.execute("DELETE FROM ai_verdicts")
    yield
    conn.execute("DELETE FROM ai_verdicts")


def test_disposition_set_on_close_and_cleared_on_reopen(conn, ingest):
    inc = _incident(ingest, "ci disposition check")
    with pytest.raises(ValueError):
        triage.set_status(conn, inc, "resolved", "", "ci", disposition="maybe")
    triage.set_status(conn, inc, "resolved", "confirmed", "ci-analyst", disposition="true_positive")
    row = conn.execute("SELECT disposition, disposition_by FROM incidents WHERE id = ?", (inc,)).fetchone()
    assert tuple(row) == ("true_positive", "ci-analyst")
    triage.set_status(conn, inc, "open", "", "ci-analyst")
    assert conn.execute("SELECT disposition FROM incidents WHERE id = ?", (inc,)).fetchone()[0] == ""
    triage.set_status(conn, inc, "false_positive", "scanner", "ci-analyst")
    assert conn.execute("SELECT disposition FROM incidents WHERE id = ?", (inc,)).fetchone()[0] == "false_positive"


def test_metrics_confusion_and_system_closes_excluded(conn, ingest, fresh_verdicts):
    cases = [("malicious", "true_positive"), ("malicious", "true_positive"), ("suspicious", "true_positive"), ("benign", "true_positive"),
             ("malicious", "false_positive"), ("benign", "benign"), ("noise", "noise"), ("benign", "noise")]
    for k, (v, d) in enumerate(cases):
        inc = _incident(ingest, f"ci metric case {k}")
        _verdict(conn, inc, v, model="model-a" if k % 2 else "model-b")
        triage.set_status(conn, inc, "resolved", "", "ci-analyst", disposition=d)
    sys_inc = _incident(ingest, "ci machine closed")
    _verdict(conn, sys_inc, "malicious")
    conn.execute("UPDATE incidents SET status = 'resolved', disposition = 'noise', disposition_by = 'system' WHERE id = ?", (sys_inc,))

    m = aiquality.metrics(conn, days=30)
    o = m["overall"]
    assert (o["n"], o["tp"], o["fn"], o["fp"], o["tn"]) == (8, 3, 1, 1, 3)
    assert o["precision"] == 75.0 and o["recall"] == 75.0 and o["accuracy"] == 75.0
    assert o["exact"] == 50.0   # suspicious on a confirmed attack counts for the binary score, not for exact agreement
    assert m["confusion"]["benign"]["true_positive"] == 1
    assert [x["title"] for x in m["misses"]] == ["ci metric case 3"] or m["misses"][0]["verdict"] == "benign"
    assert {x["key"] for x in m["by_model"]} == {"model-a", "model-b"}
    assert aiquality.metrics(conn, days=30, include_system=True)["overall"]["n"] == 9


def test_drift_alert_on_accuracy_drop(conn, ingest, fresh_verdicts):
    for k in range(12):   # baseline: all right
        inc = _incident(ingest, f"ci drift base {k}")
        _verdict(conn, inc, "malicious", days_ago=15)
        triage.set_status(conn, inc, "resolved", "", "ci", disposition="true_positive")
    for k in range(12):   # recent: half wrong
        inc = _incident(ingest, f"ci drift recent {k}")
        _verdict(conn, inc, "malicious" if k % 2 else "benign", days_ago=1)
        triage.set_status(conn, inc, "resolved", "", "ci", disposition="true_positive")
    d = aiquality.drift(conn)
    assert d["enough_data"] and d["drop_pts"] == 50.0 and d["alert"]


def test_casebase_finds_similar_human_labelled_cases(conn, ingest):
    old = _incident(ingest, "Kerberoasting: TGS requests for ci-svc-sql from workstation", rule_id="ci-kerb")
    triage.set_status(conn, old, "resolved", "Red team exercise, approved", "ci-analyst", disposition="benign")
    other = _incident(ingest, "Disk usage above 90 percent on ci-db-07")
    triage.set_status(conn, other, "resolved", "", "ci-analyst", disposition="noise")
    casebase.refresh(conn, force=True)
    new = {"id": 0, "title": "Kerberoasting: TGS requests for ci-svc-backup", "rule_id": "ci-kerb"}
    hits = casebase.similar(conn, incident=new, k=3, human_only=True)
    assert hits and hits[0]["id"] == old and hits[0]["disposition"] == "benign"
    assert other not in [h["id"] for h in hits]
    assert "Red team exercise" in casebase.prompt_block(hits)
    # no hindsight: a benchmark replaying an incident older than the case must not see it
    assert old not in [h["id"] for h in casebase.similar(conn, incident=new, before="2000-01-01T00:00:00Z")]


def test_triage_records_verdict_with_context(conn, ingest, monkeypatch, fresh_verdicts):
    old = _incident(ingest, "Webshell upload ci-portal eval base64", rule_id="ci-webshell")
    triage.set_status(conn, old, "resolved", "Confirmed webshell, host rebuilt", "ci-analyst", disposition="true_positive")
    casebase.refresh(conn, force=True)
    new = _incident(ingest, "Webshell upload ci-portal eval base64 again", rule_id="ci-webshell")
    seen = {}

    def fake_triage(provider, data, guidance=""):
        seen["data"] = data
        return {"verdict": "malicious", "confidence": "high", "technique": "T1505.003", "reason": "matches a confirmed past case"}
    monkeypatch.setattr(ai, "triage_incident", fake_triage)
    triage.triage_one(conn, {"name": "ci", "model": "ci-model"}, new)
    assert "Confirmed webshell" in seen["data"]
    v = conn.execute("SELECT * FROM ai_verdicts WHERE incident_id = ?", (new,)).fetchone()
    assert v["verdict"] == "malicious" and "+cases" in v["prompt_version"] and str(old) in v["similar_ids"].split(",")


def test_benchmark_replays_labelled_cases_without_changing_them(conn, ingest, monkeypatch):
    for k, d in enumerate(["true_positive", "benign", "true_positive"]):
        inc = _incident(ingest, f"ci bench {k} {'attack' if d == 'true_positive' else 'harmless'}")
        triage.set_status(conn, inc, "resolved", "", "ci-analyst", disposition=d)
        conn.execute("UPDATE incidents SET resolved_at = ? WHERE id = ?", (iso(datetime.now(timezone.utc) + timedelta(days=1, seconds=k)), inc))
    monkeypatch.setattr(ai, "triage_incident",
                        lambda p, data, guidance="": {"verdict": "malicious" if "attack" in data else "benign", "confidence": "high", "technique": "", "reason": ""})
    before = conn.execute("SELECT COUNT(*) FROM ai_verdicts").fetchone()[0]
    events = list(aiquality.run_benchmark({"name": "ci", "model": "bench-model"}, 3, "ci"))
    assert events[0]["type"] == "bench" and events[-1]["type"] == "final"
    res = events[-1]["result"]
    assert res["done"] == 3 and res["accuracy"] == 100.0 and res["model"] == "bench-model"
    assert conn.execute("SELECT COUNT(*) FROM ai_verdicts").fetchone()[0] == before


# ───────────────────────── budget ─────────────────────────

@pytest.fixture()
def budget(conn):
    conn.execute("DELETE FROM ai_usage")
    pid = conn.execute("INSERT INTO ai_providers (name, kind, base_url, model, created_at) VALUES ('ci-local', 'openai', 'http://127.0.0.1:1', 'small', ?)",
                       (now(),)).lastrowid
    yield pid
    ai.save_budget_config(conn, ai.BUDGET_DEFAULTS, "ci")
    conn.execute("DELETE FROM ai_providers WHERE id = ?", (pid,))
    conn.execute("DELETE FROM ai_usage")


def _spend(conn, tokens, provider="ci-main"):
    conn.execute("INSERT INTO ai_usage (ts, run_id, purpose, actor, provider, model, prompt_tokens, completion_tokens, reasoning_tokens, total_tokens, "
                 "estimated, tool_calls, ms, ok, error) VALUES (?, 'r', 'triage', 'ci', ?, 'm', 0, 0, 0, ?, 0, 0, 1, 1, '')", (now(), provider, tokens))
    ai._SPEND["t"] = 0.0


def test_budget_routes_to_fallback_past_soft_limit(conn, budget):
    main = {"name": "ci-main", "model": "big"}
    ai.save_budget_config(conn, {"daily_token_limit": 1000, "soft_pct": 80, "fallback_provider_id": budget}, "ci")
    _spend(conn, 500)
    assert ai._route(main) is main
    _spend(conn, 400)
    st = ai.budget_status(conn)
    assert st["state"] == "soft" and st["used"] == 900
    assert ai._route(main)["name"] == "ci-local"
    _spend(conn, 5000, provider="ci-local")   # fallback spend does not count
    assert ai.budget_status(conn)["used"] == 900


def test_budget_hard_limit_blocks_background_not_interactive(conn, budget):
    ai.save_budget_config(conn, {"daily_token_limit": 100, "fallback_provider_id": 0, "block_background": True, "block_interactive": False}, "ci")
    _spend(conn, 150)
    main = {"name": "ci-main", "model": "big"}
    with ai.usage("triage"):
        with pytest.raises(ai.AIError, match="budget"):
            ai._route(main)
    with ai.usage("chat"):
        assert ai._route(main) is main
    with ai.usage("hunt"):
        with pytest.raises(ai.AIError):
            ai._route(main)
