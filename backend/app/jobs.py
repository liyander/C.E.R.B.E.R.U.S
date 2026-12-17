"""Background jobs for long AI work (harness runs, swarm, loop, council, DAG pipelines).

Work runs in its own thread, independent of the HTTP request that started it. The request only
watches the job's event log. If a proxy cuts the connection, the browser is refreshed or the laptop
sleeps, the work carries on and the client re-attaches by polling ``/api/v1/jobs/{id}?after=N``.

Streams send an SSE comment every few seconds so proxies that close idle connections keep them open.

Every job and its events are also written to SQLite. After a restart or deploy the log is still
readable, and ``reliability`` resumes interrupted harness runs as new jobs; the old job then points
at its continuation (``continued_by``) so a watching browser follows it without noticing.
"""
from __future__ import annotations

import json
import logging
import threading
import time
import uuid

log = logging.getLogger("cerberus.jobs")

SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    label TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running',
    error TEXT NOT NULL DEFAULT '',
    ref TEXT NOT NULL DEFAULT '',
    continued_by TEXT NOT NULL DEFAULT '',
    events INTEGER NOT NULL DEFAULT 0,
    started REAL NOT NULL,
    ended REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_jobs_started ON jobs(started DESC);
CREATE TABLE IF NOT EXISTS job_events (
    job_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ev TEXT NOT NULL,
    PRIMARY KEY (job_id, seq)
);
"""
MAX_EVENT_BYTES = 60000
PERSIST_DAYS = 7


def _store(sql: str, args: tuple) -> None:
    """Best-effort write: a full disk or locked DB must never break the running job."""
    try:
        from .db import db
        with db() as conn:
            conn.execute(sql, args)
    except Exception as exc:  # noqa: BLE001
        log.debug("job persistence failed: %s", exc)


def _ev_json(ev: dict) -> str:
    raw = json.dumps(ev, default=str)
    if len(raw) > MAX_EVENT_BYTES:
        slim = {k: v for k, v in ev.items() if k in ("type", "_seq", "run_id", "session_id", "status", "error", "step", "tool", "name")}
        slim["truncated"] = True
        raw = json.dumps(slim, default=str)
    return raw

_JOBS: dict[str, "Job"] = {}
_LOCK = threading.Lock()
KEEP_FINISHED_S = 3 * 3600
MAX_EVENTS = 6000
PING_S = 8


class Job:
    def __init__(self, kind: str, actor: str, label: str = ""):
        self.id = f"JOB-{uuid.uuid4().hex[:10].upper()}"
        self.kind = kind
        self.actor = actor
        self.label = label[:200]
        self.events: list[dict] = []
        self.dropped = 0
        self.done = False
        self.status = "running"
        self.error = ""
        self.ref = ""
        self.started = time.time()
        self.ended = 0.0
        self.continued_by = ""
        self.cond = threading.Condition()
        self.persist = True

    def push(self, ev: dict) -> None:
        with self.cond:
            ev = {**ev, "_seq": self.dropped + len(self.events)}
            self.events.append(ev)
            if len(self.events) > MAX_EVENTS:
                # Keep the start of the log (ids, plan) and the most recent events.
                del self.events[50:150]
                self.dropped += 100
            had_ref = bool(self.ref)
            if not self.ref:
                for key in ("run_id", "session_id"):
                    if ev.get(key):
                        self.ref = str(ev[key])
                        break
            t = ev.get("type")
            if t == "error":
                self.status, self.error = "failed", str(ev.get("error") or ev.get("detail") or "")[:400]
            self.cond.notify_all()
        if self.persist:
            _store("INSERT OR REPLACE INTO job_events (job_id, seq, ev) VALUES (?, ?, ?)", (self.id, ev["_seq"], _ev_json(ev)))
            if ev["_seq"] < 3 or (self.ref and not had_ref) or ev["_seq"] % 25 == 0 or ev.get("type") == "error":
                _store("UPDATE jobs SET ref = ?, status = ?, error = ?, events = ? WHERE id = ?",
                       (self.ref, self.status, self.error, ev["_seq"] + 1, self.id))

    def finish(self) -> None:
        with self.cond:
            if self.status == "running":
                self.status = "completed"
            self.ended = time.time()
            end = {"type": "job_end", "status": self.status, "_seq": self.dropped + len(self.events)}
        # Persist before announcing the end, so anyone who sees ``done`` also finds the final state stored.
        if self.persist:
            _store("INSERT OR REPLACE INTO job_events (job_id, seq, ev) VALUES (?, ?, ?)", (self.id, end["_seq"], json.dumps(end)))
            _store("UPDATE jobs SET ref = ?, status = ?, error = ?, events = ?, ended = ? WHERE id = ?",
                   (self.ref, self.status, self.error, end["_seq"] + 1, self.ended, self.id))
        with self.cond:
            self.events.append(end)
            self.done = True
            self.cond.notify_all()

    def since(self, after: int, limit: int = 400) -> list[dict]:
        with self.cond:
            start = max(0, after + 1 - self.dropped)
            return self.events[start:start + limit]

    def public(self) -> dict:
        return {"id": self.id, "kind": self.kind, "actor": self.actor, "label": self.label, "status": self.status,
                "done": self.done, "ref": self.ref, "error": self.error, "events": self.dropped + len(self.events),
                "started": self.started, "ended": self.ended, "seconds": round((self.ended or time.time()) - self.started),
                "continued_by": self.continued_by}


class StoredJob:
    """A finished (or interrupted) job read back from the database after it left memory."""

    def __init__(self, row, events: list[dict]):
        self.id, self.kind, self.actor, self.label = row["id"], row["kind"], row["actor"], row["label"]
        self.status, self.error, self.ref = row["status"], row["error"], row["ref"]
        self.continued_by = row["continued_by"]
        self.started, self.ended = row["started"], row["ended"]
        self.done = True
        self.events = events
        if not events or events[-1].get("type") != "job_end":
            self.events = events + [{"type": "job_end", "status": self.status, "_seq": (events[-1]["_seq"] + 1) if events else 0,
                                     "continued_by": self.continued_by}]
        self.cond = threading.Condition()

    def since(self, after: int, limit: int = 400) -> list[dict]:
        return [e for e in self.events if e["_seq"] > after][:limit]

    def public(self) -> dict:
        return {"id": self.id, "kind": self.kind, "actor": self.actor, "label": self.label, "status": self.status, "done": True,
                "ref": self.ref, "error": self.error, "events": len(self.events), "started": self.started, "ended": self.ended,
                "seconds": round((self.ended or self.started) - self.started), "continued_by": self.continued_by}


def _load_stored(job_id: str):
    try:
        from .db import db
        with db() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if not row:
                return None
            evs = [json.loads(r["ev"]) for r in conn.execute("SELECT ev FROM job_events WHERE job_id = ? ORDER BY seq", (job_id,)).fetchall()]
        return StoredJob(row, evs)
    except Exception as exc:  # noqa: BLE001
        log.debug("could not load stored job %s: %s", job_id, exc)
        return None


def _gc() -> None:
    cutoff = time.time() - KEEP_FINISHED_S
    with _LOCK:
        for jid in [j.id for j in _JOBS.values() if j.done and j.ended < cutoff]:
            _JOBS.pop(jid, None)


def start(kind: str, actor: str, factory, label: str = "") -> Job:
    """Run ``factory()`` (a generator of event dicts) in a background thread."""
    _gc()
    job = Job(kind, actor, label)
    with _LOCK:
        _JOBS[job.id] = job
    _store("INSERT INTO jobs (id, kind, actor, label, status, started) VALUES (?, ?, ?, ?, 'running', ?)",
           (job.id, kind, actor, job.label, job.started))

    def work():
        try:
            for ev in factory():
                if isinstance(ev, dict):
                    job.push(ev)
        except Exception as exc:  # noqa: BLE001 - surfaced to the client as an event
            job.push({"type": "error", "error": str(exc)[:400]})
        finally:
            job.finish()

    threading.Thread(target=work, name=f"job-{job.id}", daemon=True).start()
    return job


def start_call(kind: str, actor: str, fn, label: str = "") -> Job:
    """Run a plain function in the background; its return value arrives as a ``final`` event."""
    def factory():
        yield {"type": "final", "result": fn()}
    return start(kind, actor, factory, label)


def get(job_id: str):
    return _JOBS.get(job_id) or _load_stored(job_id)


def link_continuation(old_id: str, new_id: str) -> None:
    """Point an interrupted job at the job that resumed its work."""
    _store("UPDATE jobs SET continued_by = ? WHERE id = ?", (new_id, old_id))
    old = _JOBS.get(old_id)
    if old:
        old.continued_by = new_id


def recover(conn) -> list[dict]:
    """At startup: jobs still marked running died with the old process. Returns them (with their ref)."""
    rows = [dict(r) for r in conn.execute("SELECT * FROM jobs WHERE status = 'running'").fetchall()]
    if rows:
        conn.execute("UPDATE jobs SET status = 'interrupted', error = 'Server restarted while this job was running.', ended = ? "
                     "WHERE status = 'running'", (time.time(),))
    conn.execute("DELETE FROM job_events WHERE job_id IN (SELECT id FROM jobs WHERE started < ?)", (time.time() - PERSIST_DAYS * 86400,))
    conn.execute("DELETE FROM jobs WHERE started < ?", (time.time() - PERSIST_DAYS * 86400,))
    return rows


def visible(job, user: dict) -> bool:
    return bool(job) and (job.actor == user.get("username") or user.get("role") == "admin")


def active(user: dict | None = None) -> list[dict]:
    with _LOCK:
        jobs = list(_JOBS.values())
    out = [j.public() for j in jobs if not j.done or time.time() - j.ended < 600]
    if user is not None and user.get("role") != "admin":
        out = [j for j in out if j["actor"] == user.get("username")]
    return sorted(out, key=lambda j: -j["started"])


def running_refs() -> set[str]:
    with _LOCK:
        return {j.ref for j in _JOBS.values() if not j.done and j.ref}


def sse(job, after: int = -1):
    """Yield the job's events as SSE, with keep-alive pings, until it ends or the client leaves."""
    yield f"data: {json.dumps({'type': 'job', 'job_id': job.id, '_seq': -1})}\n\n"
    idx = after
    while True:
        batch = job.since(idx)
        if batch:
            for ev in batch:
                idx = ev["_seq"]
                yield f"data: {json.dumps(ev, default=str)}\n\n"
                if ev.get("type") == "job_end":
                    return
            continue
        with job.cond:
            if not job.since(idx):
                if job.done:
                    return
                job.cond.wait(timeout=PING_S)
            pending = bool(job.since(idx))
        if not pending:
            yield f": ping {int(time.time())}\n\n"
