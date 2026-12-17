"""Run watchdog: nothing stays "running" forever.

* On startup no AI work can be in flight, so every harness run still marked running is set to
  ``interrupted`` (resumable from its last checkpoint) and transitional council sessions to ``failed``.
* Every two minutes, runs with no new step for STALE_MINUTES that no live background job owns are
  marked ``interrupted`` too.
* Runs that a person started (a ``run`` or ``resume`` job) and that a restart or deploy cut off are
  resumed automatically from their checkpoint, at most AUTO_RESUME_MAX times per run. The old job
  points at the new one, so a browser that was watching simply continues.
"""
from __future__ import annotations

import json
import logging
import time

from . import jobs
from .db import ago, audit, db, get_setting, now, set_setting

log = logging.getLogger("cerberus.reliability")
AUTO_RESUME_KINDS = ("run", "resume")
AUTO_RESUME_MAX = 2

STALE_MINUTES = 15
COUNCIL_STALE_MINUTES = 60
COUNCIL_LIVE = ("deliberating", "executing", "synthesizing", "deciding")
_LAST = {"t": 0.0}


def config(conn) -> dict:
    try:
        saved = json.loads(get_setting(conn, "reliability_config", "{}") or "{}")
    except ValueError:
        saved = {}
    return {"auto_resume": bool(saved.get("auto_resume", True))}


def save_config(conn, data: dict, actor: str) -> dict:
    cfg = {**config(conn), **({"auto_resume": bool(data["auto_resume"])} if "auto_resume" in data else {})}
    set_setting(conn, "reliability_config", json.dumps(cfg))
    audit(conn, actor, "reliability.config", cfg)
    return cfg


def migrate(conn) -> None:
    cols = {r[1] for r in conn.execute("PRAGMA table_info(harness_runs)")}
    if "auto_resumes" not in cols:
        conn.execute("ALTER TABLE harness_runs ADD COLUMN auto_resumes INTEGER NOT NULL DEFAULT 0")


def recover_on_startup(conn) -> dict:
    died = jobs.recover(conn)
    runs = conn.execute("UPDATE harness_runs SET status = 'interrupted', error = 'Server restarted while this run was in progress. Resume to continue from the last checkpoint.', "
                        "finished_at = ? WHERE status IN ('running', 'queued')", (now(),)).rowcount
    sessions = conn.execute(f"UPDATE council_sessions SET status = 'failed', error = 'Server restarted during the session.', finished_at = ? "
                            f"WHERE status IN ({','.join('?' * len(COUNCIL_LIVE))})", (now(), *COUNCIL_LIVE)).rowcount
    resumed = auto_resume(conn, died) if config(conn)["auto_resume"] else []
    if runs or sessions or resumed:
        audit(conn, "watchdog", "reliability.recover", {"runs": runs, "council_sessions": sessions, "resumed": resumed})
    return {"runs": runs, "council_sessions": sessions, "resumed": resumed}


def auto_resume(conn, died_jobs: list[dict]) -> list[str]:
    """Restart the work of jobs killed by a restart, from each run's last checkpoint."""
    from . import harness
    out = []
    for j in died_jobs:
        if j["kind"] not in AUTO_RESUME_KINDS or not str(j.get("ref") or "").startswith("RUN-"):
            continue
        run = harness.get_run(conn, j["ref"])
        if not run or run["status"] != "interrupted" or int(run.get("auto_resumes") or 0) >= AUTO_RESUME_MAX:
            continue
        conn.execute("UPDATE harness_runs SET auto_resumes = auto_resumes + 1 WHERE id = ?", (run["id"],))
        actor = j["actor"] or run.get("actor") or "system"

        def gen(run=run, actor=actor):
            with db() as c2:
                yield from harness.execute_run_stream(
                    c2, prompt=run["prompt"], actor=actor, agent_slug=run["agent_slug"], trigger_source="auto-resume",
                    resume_from=run, guidance="The server restarted while you were working. Continue from the checkpoint and conclude.")

        new = jobs.start("resume", actor, gen, run["id"])
        jobs.link_continuation(j["id"], new.id)
        out.append(run["id"])
        log.info("auto-resumed %s as %s after restart", run["id"], new.id)
    return out


def sweep(conn) -> dict:
    live = jobs.running_refs()
    cutoff = ago(minutes=STALE_MINUTES)
    stuck = []
    for r in conn.execute("SELECT id, started_at, (SELECT MAX(ts) FROM harness_steps s WHERE s.run_id = harness_runs.id) last_ts "
                          "FROM harness_runs WHERE status = 'running'").fetchall():
        last = r["last_ts"] or r["started_at"]
        if last < cutoff and r["id"] not in live:
            stuck.append(r["id"])
    for rid in stuck:
        conn.execute("UPDATE harness_runs SET status = 'interrupted', finished_at = ?, error = ? WHERE id = ? AND status = 'running'",
                     (now(), f"No progress for {STALE_MINUTES} minutes; the worker was lost. Resume to continue from the last checkpoint.", rid))
    c_cut = ago(minutes=COUNCIL_STALE_MINUTES)
    sessions = [r["id"] for r in conn.execute(
        f"SELECT id FROM council_sessions WHERE status IN ({','.join('?' * len(COUNCIL_LIVE))}) AND created_at < ?",
        (*COUNCIL_LIVE, c_cut)).fetchall() if r["id"] not in live]
    for sid in sessions:
        conn.execute("UPDATE council_sessions SET status = 'failed', error = 'Session stalled and was stopped by the watchdog.', finished_at = ? WHERE id = ?",
                     (now(), sid))
    if stuck or sessions:
        audit(conn, "watchdog", "reliability.sweep", {"runs": stuck, "council_sessions": sessions})
    return {"runs": stuck, "council_sessions": sessions}


def tick() -> None:
    if time.monotonic() - _LAST["t"] < 120:
        return
    _LAST["t"] = time.monotonic()
    with db() as conn:
        sweep(conn)
