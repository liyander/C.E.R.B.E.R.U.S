"""Background jobs for long AI work (harness runs, swarm, loop, council, DAG pipelines).

Work runs in its own thread, independent of the HTTP request that started it. The request only
watches the job's event log. If a proxy cuts the connection, the browser is refreshed or the laptop
sleeps, the work carries on and the client re-attaches by polling ``/api/v1/jobs/{id}?after=N``.

Streams send an SSE comment every few seconds so proxies that close idle connections keep them open.
"""
from __future__ import annotations

import json
import threading
import time
import uuid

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
        self.cond = threading.Condition()

    def push(self, ev: dict) -> None:
        with self.cond:
            ev = {**ev, "_seq": self.dropped + len(self.events)}
            self.events.append(ev)
            if len(self.events) > MAX_EVENTS:
                # Keep the start of the log (ids, plan) and the most recent events.
                del self.events[50:150]
                self.dropped += 100
            if not self.ref:
                for key in ("run_id", "session_id"):
                    if ev.get(key):
                        self.ref = str(ev[key])
                        break
            t = ev.get("type")
            if t == "error":
                self.status, self.error = "failed", str(ev.get("error") or ev.get("detail") or "")[:400]
            self.cond.notify_all()

    def finish(self) -> None:
        with self.cond:
            if self.status == "running":
                self.status = "completed"
            self.done = True
            self.ended = time.time()
            self.events.append({"type": "job_end", "status": self.status, "_seq": self.dropped + len(self.events)})
            self.cond.notify_all()

    def since(self, after: int, limit: int = 400) -> list[dict]:
        with self.cond:
            start = max(0, after + 1 - self.dropped)
            return self.events[start:start + limit]

    def public(self) -> dict:
        return {"id": self.id, "kind": self.kind, "actor": self.actor, "label": self.label, "status": self.status,
                "done": self.done, "ref": self.ref, "error": self.error, "events": self.dropped + len(self.events),
                "started": self.started, "ended": self.ended, "seconds": round((self.ended or time.time()) - self.started)}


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


def get(job_id: str) -> Job | None:
    return _JOBS.get(job_id)


def visible(job: Job | None, user: dict) -> bool:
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


def sse(job: Job, after: int = -1):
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
