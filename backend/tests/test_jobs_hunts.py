"""Jobs survive a restart (persisted log, auto-resume, continuation) and proactive threat hunts."""
import time
import uuid

import pytest

from app import harness, hunts, jobs, reliability, threatintel
from app.db import now


def _wait(job, timeout=5.0):
    end = time.time() + timeout
    while not job.done and time.time() < end:
        time.sleep(0.02)
    assert job.done


# ───────────────────────── jobs ─────────────────────────

def test_job_log_is_persisted_and_readable_after_leaving_memory():
    def work():
        yield {"type": "run", "run_id": "RUN-CI-PERSIST"}
        for k in range(30):
            yield {"type": "step", "n": k}
    job = jobs.start("run", "ci", work, "ci persist")
    _wait(job)
    jobs._JOBS.pop(job.id)                      # as if the process restarted
    stored = jobs.get(job.id)
    assert isinstance(stored, jobs.StoredJob)
    assert stored.ref == "RUN-CI-PERSIST" and stored.status == "completed"
    assert [e["_seq"] for e in stored.since(-1)] == list(range(32))
    assert stored.since(29)[-1]["type"] == "job_end"


def test_failed_job_records_error():
    def work():
        yield {"type": "start"}
        raise RuntimeError("model went away")
    job = jobs.start("run", "ci", work)
    _wait(job)
    jobs._JOBS.pop(job.id)
    stored = jobs.get(job.id)
    assert stored.status == "failed" and "model went away" in stored.error


def test_recover_marks_running_jobs_interrupted(conn):
    jid = f"JOB-CI{uuid.uuid4().hex[:6].upper()}"
    conn.execute("INSERT INTO jobs (id, kind, actor, status, ref, started) VALUES (?, 'swarm', 'ci', 'running', 'SW-1', ?)", (jid, time.time()))
    old = f"JOB-OLD{uuid.uuid4().hex[:6].upper()}"
    conn.execute("INSERT INTO jobs (id, kind, actor, status, started) VALUES (?, 'run', 'ci', 'completed', ?)", (old, time.time() - 30 * 86400))
    died = jobs.recover(conn)
    assert jid in [d["id"] for d in died]
    assert conn.execute("SELECT status FROM jobs WHERE id = ?", (jid,)).fetchone()[0] == "interrupted"
    assert conn.execute("SELECT COUNT(*) FROM jobs WHERE id = ?", (old,)).fetchone()[0] == 0   # pruned


def test_interrupted_run_is_auto_resumed_and_old_job_points_to_new(conn, monkeypatch):
    rid = f"RUN-CI{uuid.uuid4().hex[:6].upper()}"
    conn.execute("INSERT INTO harness_runs (id, agent_slug, actor, status, prompt, started_at) VALUES (?, 'investigator', 'ci-analyst', 'running', 'look at 198.51.100.9', ?)",
                 (rid, now()))
    jid = f"JOB-CI{uuid.uuid4().hex[:6].upper()}"
    conn.execute("INSERT INTO jobs (id, kind, actor, status, ref, started) VALUES (?, 'run', 'ci-analyst', 'running', ?, ?)", (jid, rid, time.time()))
    seen = {}

    def fake_stream(c, **kw):
        seen.update(kw)
        yield {"type": "run", "run_id": kw["resume_from"]["id"]}
        yield {"type": "final", "reply": "done"}
    monkeypatch.setattr(harness, "execute_run_stream", fake_stream)

    res = reliability.recover_on_startup(conn)
    assert rid in res["resumed"]
    new_id = conn.execute("SELECT continued_by FROM jobs WHERE id = ?", (jid,)).fetchone()[0]
    assert new_id.startswith("JOB-")
    _wait(jobs.get(new_id))
    assert seen["trigger_source"] == "auto-resume" and seen["resume_from"]["id"] == rid and seen["actor"] == "ci-analyst"
    old = jobs.get(jid)
    assert old.status == "interrupted" and old.public()["continued_by"] == new_id
    assert old.since(-1)[-1]["continued_by"] == new_id     # the browser sees where to go next
    assert conn.execute("SELECT auto_resumes FROM harness_runs WHERE id = ?", (rid,)).fetchone()[0] == 1


def test_auto_resume_respects_limit_and_setting(conn, monkeypatch):
    monkeypatch.setattr(harness, "execute_run_stream", lambda c, **kw: iter(()))
    rid = f"RUN-CI{uuid.uuid4().hex[:6].upper()}"
    conn.execute("INSERT INTO harness_runs (id, status, prompt, started_at, auto_resumes) VALUES (?, 'interrupted', 'x', ?, ?)", (rid, now(), reliability.AUTO_RESUME_MAX))
    assert reliability.auto_resume(conn, [{"id": "JOB-X", "kind": "run", "actor": "ci", "ref": rid}]) == []
    conn.execute("UPDATE harness_runs SET auto_resumes = 0 WHERE id = ?", (rid,))
    assert reliability.auto_resume(conn, [{"id": "JOB-Y", "kind": "swarm", "actor": "ci", "ref": rid}]) == []   # only harness runs
    reliability.save_config(conn, {"auto_resume": False}, "ci")
    try:
        conn.execute("UPDATE harness_runs SET status = 'running' WHERE id = ?", (rid,))
        jid = f"JOB-CI{uuid.uuid4().hex[:6].upper()}"
        conn.execute("INSERT INTO jobs (id, kind, actor, status, ref, started) VALUES (?, 'run', 'ci', 'running', ?, ?)", (jid, rid, time.time()))
        assert reliability.recover_on_startup(conn)["resumed"] == []
    finally:
        reliability.save_config(conn, {"auto_resume": True}, "ci")


# ───────────────────────── hunts ─────────────────────────

@pytest.mark.parametrize("reply,found,sev", [
    ('Looked at auth logs.\nHUNT_RESULT {"found": true, "severity": 8, "confidence": "high", "summary": "x", "source_ip": "1.2.3.4", "evidence": ["ev 1"]}', True, 8),
    ('HUNT_RESULT {"found": "yes", "severity": 99}', False, 10),      # only a real true counts; severity is clamped
    ("No structured line at all", False, 0),
    ('HUNT_RESULT {"found": true, "summary": "unclosed', False, 0),
])
def test_parse_hunt_result(reply, found, sev):
    r = hunts.parse_result(reply)
    assert r["found"] is found and r["severity"] == sev


def test_retro_hunt_finds_indicator_listed_after_the_activity(conn, ingest):
    ip = "198.18.200.7"
    ingest(source="snort", source_ip=ip, title="outbound beacon", timestamp=now())    # seen before the feed knew it
    conn.execute("INSERT INTO ioc_watchlist (kind, value, source, confidence, enabled, created_by, created_at) VALUES ('ip', ?, 'ci-late-feed', 90, 1, 'ci', ?)", (ip, now()))
    conn.execute("INSERT INTO ioc_watchlist (kind, value, source, confidence, enabled, created_by, created_at) VALUES ('domain', 'ci-evil.example', 'ci-late-feed', 90, 1, 'ci', ?)", (now(),))
    ingest(source="wazuh", title="DNS query", message="client resolved ci-evil.example", source_ip="10.20.0.9")
    threatintel._INDEX.clear()
    res = hunts.retro_hunt(conn, days=2)
    assert ip in res["found"] and "ci-evil.example" in res["found"]
    ev = conn.execute("SELECT * FROM events WHERE source = 'hunt' AND source_ip = ?", (ip,)).fetchone()
    assert ev and ev["incident_id"] and "ci-late-feed" in ev["title"]
    assert ip not in hunts.retro_hunt(conn, days=2)["found"]     # not raised twice
    assert hunts.list_hunts(conn)[0]["kind"] == "retro"


def test_ai_hunt_raises_event_only_with_evidence(conn, monkeypatch):
    replies = iter([
        {"id": "RUN-H1", "status": "completed", "total_tokens": 900,
         "reply": 'Found it.\nHUNT_RESULT {"found": true, "severity": 8, "confidence": "high", "summary": "Kerberoasting from 198.18.9.9", "source_ip": "198.18.9.9", "evidence": ["event 12"]}'},
        {"id": "RUN-H2", "status": "completed", "total_tokens": 400, "reply": 'HUNT_RESULT {"found": false, "severity": 0, "confidence": "medium", "summary": "No traces"}'},
    ])
    calls = []

    def fake_run(c, **kw):
        calls.append(kw)
        return next(replies)
    monkeypatch.setattr(harness, "execute_run", fake_run)
    hit = hunts.run_hunt(conn, {"key": "mitre:T1558.003", "hypothesis": "Kerberoasting", "basis": "gap", "technique": "T1558.003"}, "ci")
    clean = hunts.run_hunt(conn, {"key": "mitre:T1003", "hypothesis": "Credential dumping", "basis": "gap", "technique": "T1003"}, "ci")
    assert calls[0]["trigger_source"] == "hunt" and "HUNT_RESULT" in calls[0]["prompt"]
    assert hit["status"] == "found" and clean["status"] == "clear"
    assert conn.execute("SELECT COUNT(*) FROM events WHERE source = 'hunt' AND source_event_id = ?", (f"hunt:{hit['id']}",)).fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM events WHERE source = 'hunt' AND source_event_id = ?", (f"hunt:{clean['id']}",)).fetchone()[0] == 0
    assert "mitre:T1558.003" not in [c["key"] for c in hunts.candidates(conn)]   # not re-hunted within a week
