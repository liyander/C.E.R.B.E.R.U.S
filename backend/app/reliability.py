"""Run watchdog: nothing stays "running" forever.

* On startup no AI work can be in flight, so every harness run still marked running is set to
  ``interrupted`` (resumable from its last checkpoint) and transitional council sessions to ``failed``.
* Every two minutes, runs with no new step for STALE_MINUTES that no live background job owns are
  marked ``interrupted`` too.
"""
from __future__ import annotations

import time

from . import jobs
from .db import ago, audit, db, now

STALE_MINUTES = 15
COUNCIL_STALE_MINUTES = 60
COUNCIL_LIVE = ("deliberating", "executing", "synthesizing", "deciding")
_LAST = {"t": 0.0}


def recover_on_startup(conn) -> dict:
    runs = conn.execute("UPDATE harness_runs SET status = 'interrupted', error = 'Server restarted while this run was in progress. Resume to continue from the last checkpoint.', "
                        "finished_at = ? WHERE status IN ('running', 'queued')", (now(),)).rowcount
    sessions = conn.execute(f"UPDATE council_sessions SET status = 'failed', error = 'Server restarted during the session.', finished_at = ? "
                            f"WHERE status IN ({','.join('?' * len(COUNCIL_LIVE))})", (now(), *COUNCIL_LIVE)).rowcount
    if runs or sessions:
        audit(conn, "watchdog", "reliability.recover", {"runs": runs, "council_sessions": sessions})
    return {"runs": runs, "council_sessions": sessions}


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
