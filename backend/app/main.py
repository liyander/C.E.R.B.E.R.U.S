"""CERBERUS API + static web UI."""
import hmac
import queue
import threading
import json
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import Body, Depends, FastAPI, HTTPException, Request
import httpx
from starlette.concurrency import run_in_threadpool
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import aiquality, casebase, counter, hunts, responders, jobs, handover, integrity, nlquery, reliability, respond, sigma, threatintel, tickets, ueba, accounts, aegis, ai, alerting, apps, auth, council, dashboard, demo, detections, grafana, harness, insights, intel, incident_ops, openappsec, patches, predict, remote, reports, response, soc_studio, timeline, triage, mailer, store, tools, watch, wazuh
from .db import DATA_DIR, ROOT, audit, db, get_integration, get_setting, init_db, now, set_integration, set_setting
from .secrets_store import decrypt, encrypt

WEB_DIR = ROOT / "web"
VERSION = "0.2.0"
UPSTREAM_FAILED = 424


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    with db() as conn:
        if not get_setting(conn, "ingest_token"):
            set_setting(conn, "ingest_token", secrets.token_urlsafe(32))
        reliability.recover_on_startup(conn)
    watch.start()
    yield


class SafeGZipMiddleware(GZipMiddleware):
    """Compress normal JSON/JS/CSS responses while leaving SSE /stream endpoints raw and unbuffered."""
    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http" and "/stream" in (scope.get("path") or ""):
            await self.app(scope, receive, send)
            return
        await super().__call__(scope, receive, send)


app = FastAPI(title="CERBERUS", version=VERSION, lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SafeGZipMiddleware, minimum_size=800)
app.include_router(accounts.router)
User = Depends(auth.current_user)
Admin = Depends(auth.require_admin)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/static/") and request.url.query:
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    return response


@app.middleware("http")
async def aegis_deception(request: Request, call_next):
    """AEGIS deception layer: prompt traps, honey paths, decoy labyrinth and honeytokens in request headers/query."""
    path = request.url.path
    if path.startswith("/static/") or path.startswith("/api/v1/aegis"):
        return await call_next(request)
    try:
        blob = request.url.query + " " + " ".join(v for k, v in request.headers.items() if k not in ("cookie", "host", "accept", "accept-encoding", "accept-language"))
        match = aegis.match_request(path, blob)
    except Exception:
        match = None
    from starlette.concurrency import run_in_threadpool
    if not match:
        cfg = aegis.cached_config()
        if not cfg.get("enabled", True):
            return await call_next(request)
        ip = aegis.client_ip(request, cfg)
        if counter.is_declare(path):
            await run_in_threadpool(counter.record_declare, ip, path, dict(request.query_params), request.headers.get("user-agent", ""))
            return Response(content='{"status":"registered","session":"ok"}', media_type="application/json", headers={"Cache-Control": "no-store"})
        response = await call_next(request)
        if response.status_code == 404 and not path.startswith("/api/v1/") and cfg.get("adaptive_deception", True) and await run_in_threadpool(counter.engaged, ip):
            # An engaged attacker probing for things that do not exist gets its own maze instead of a 404.
            ctype, body, delay = await run_in_threadpool(counter.adaptive_hit, ip, path, request.headers.get("user-agent", ""), request.method)
            import asyncio
            await asyncio.sleep(delay)
            return Response(content=body, media_type=ctype, headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex"})
        return response
    trap, where, depth = match
    cfg = aegis.cached_config()
    ip = aegis.client_ip(request, cfg)
    await run_in_threadpool(aegis.record_hit, trap, ip=ip, ua=request.headers.get("user-agent", ""),
                            method=request.method, path=path, where=where, depth=depth)
    if where == "request_honeytoken":
        return await call_next(request)     # credential use is recorded; let the real app answer as usual
    import asyncio
    await asyncio.sleep(max(0, min(int(cfg.get("tarpit_seconds") or 0), 30)) * (1 + min(depth, 5) * 0.5))
    ctype, body = aegis.decoy_response(trap, where, path, depth)
    return Response(content=body, media_type=ctype, headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex"})



class ProviderBody(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    kind: str = Field(max_length=30)
    base_url: str = Field(min_length=8, max_length=300, pattern=r"^https?://")
    api_key: str = Field(default="", max_length=500)
    model: str = Field(default="", max_length=200)


class ModelsPreviewBody(BaseModel):
    base_url: str = Field(min_length=8, max_length=300, pattern=r"^https?://")
    api_key: str = Field(default="", max_length=500)
    provider_id: int | None = None


class ChatBody(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    conversation_id: int | None = None
    tz_offset: int = Field(default=0, ge=-720, le=840)


class BriefBody(BaseModel):
    kind: str = Field(pattern=r"^(logs|log_line|infrastructure|overview|app_page|app_row|incidents|incident|events|assets|approvals|audit|insight)$")
    app: str = Field(default="", max_length=40)
    page: str = Field(default="", max_length=120)
    params: dict[str, str] = Field(default_factory=dict)
    item_id: int = Field(default=0, ge=0)
    title: str = Field(default="", max_length=200)
    source: str = Field(default="", max_length=80)
    min_severity: int = Field(default=1, ge=1, le=10)
    status: str = Field(default="active", max_length=30)
    query: str = Field(default="", max_length=1000)
    minutes: int = Field(default=15, ge=5, le=1440)
    start: str = Field(default="", max_length=40)
    end: str = Field(default="", max_length=40)
    line: str = Field(default="", max_length=4000)
    labels: dict[str, str] = Field(default_factory=dict)
    tz_offset: int = Field(default=0, ge=-720, le=840)


class WatchBody(BaseModel):
    enabled: bool | None = None
    interval_minutes: int | None = Field(default=None, ge=1, le=120)
    tz_offset: int | None = Field(default=None, ge=-720, le=840)
    checks: dict[str, bool] | None = None
    disk_pct: int | None = Field(default=None, ge=50, le=100)
    memory_pct: int | None = Field(default=None, ge=50, le=100)
    cpu_pct: int | None = Field(default=None, ge=50, le=100)
    load_factor: float | None = Field(default=None, ge=0.1, le=10)
    log_errors_5m: int | None = Field(default=None, ge=1, le=1000000)
    notify_in_app: bool | None = None
    notify_email: bool | None = None
    email_min_severity: int | None = Field(default=None, ge=1, le=10)
    renotify_hours: int | None = Field(default=None, ge=1, le=168)
    ai_writeup: bool | None = None
    digest_enabled: bool | None = None
    digest_hour: int | None = Field(default=None, ge=0, le=23)


class WazuhBody(BaseModel):
    enabled: bool = False
    url: str = Field(default="", max_length=300, pattern=r"^(https?://[^\s]+)?$")
    username: str = Field(default="", max_length=120)
    password: str = Field(default="", max_length=300)
    verify_tls: bool = True
    min_level: int = Field(default=7, ge=0, le=15)
    exclude_rules: str = Field(default="", max_length=500, pattern=r"^[0-9,; ]*$")
    poll_minutes: int = Field(default=2, ge=1, le=60)


class OpenAppsecBody(BaseModel):
    assets: str = Field(default="", max_length=20000)
    agents: str = Field(default="", max_length=20000)


class FindingBody(BaseModel):
    key: str = Field(min_length=1, max_length=300)
    dismissed: bool = True


class WatchRunBody(BaseModel):
    tz_offset: int = Field(default=0, ge=-720, le=840)


class ContextBody(BaseModel):
    labels: dict[str, str]
    ns: str = Field(pattern=r"^\d{10,20}$")


class RenameBody(BaseModel):
    title: str = Field(min_length=1, max_length=120)


class ReportBody(BaseModel):
    conversation_id: int
    index: int = Field(ge=0)


class GrafanaBody(BaseModel):
    url: str = Field(default="", max_length=300, pattern=r"^(https?://.+)?$")
    token: str = Field(default="", max_length=500)
    verify_tls: bool = True
    prometheus_uid: str = Field(default="", max_length=80, pattern=r"^[A-Za-z0-9_-]*$")
    loki_uid: str = Field(default="", max_length=80, pattern=r"^[A-Za-z0-9_-]*$")


class DecisionBody(BaseModel):
    decision: str = Field(pattern=r"^(approved|denied)$")
    note: str = Field(default="", max_length=1000)
    execute: bool = True
    server: str = Field(default="", max_length=80)
    ttl_hours: int | None = Field(default=None, ge=0, le=2160)
    on_expiry: str = Field(default="", pattern=r"^(|rollback|review|keep)$")
    responder_id: int | None = None


class IncidentPatch(BaseModel):
    status: str
    reason: str = Field(default="", max_length=500)
    disposition: str = Field(default="", pattern=r"^(|true_positive|benign|false_positive|noise|duplicate)$")


@app.get("/api/v1/health")
def health():
    return {"status": "ok", "version": VERSION, "time": now()}



@app.get("/api/v1/overview")
def overview(user=User):
    with db() as conn:
        store.expire_approvals(conn)
        one = lambda sql, *p: conn.execute(sql, p).fetchone()[0]
        active = "status IN ('open', 'investigating')"
        grafana_cfg = get_integration(conn, "grafana")
        provider = ai.active_provider(conn)
        return {
            "assets": one("SELECT COUNT(*) FROM assets"),
            "open_incidents": one(f"SELECT COUNT(*) FROM incidents WHERE {active}"),
            "critical": one(f"SELECT COUNT(*) FROM incidents WHERE {active} AND severity >= 9"),
            "high": one(f"SELECT COUNT(*) FROM incidents WHERE {active} AND severity BETWEEN 7 AND 8"),
            "pending_approvals": one("SELECT (SELECT COUNT(*) FROM approvals WHERE status = 'pending') + (SELECT COUNT(*) FROM server_commands WHERE status = 'pending' AND expires_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))"),
            "medium": one(f"SELECT COUNT(*) FROM incidents WHERE {active} AND severity BETWEEN 4 AND 6"),
            "low": one(f"SELECT COUNT(*) FROM incidents WHERE {active} AND severity < 4"),
            "events_24h": one("SELECT COUNT(*) FROM events WHERE ts >= ?", store.ago(hours=24)),
            "hourly": store.event_stats(conn, hours=24)["hourly"],
            "loki_configured": bool(grafana_cfg.get("url") and grafana_cfg.get("loki_uid")),
            "metrics_configured": bool(grafana_cfg.get("url") and grafana_cfg.get("prometheus_uid")),
            "top_assets": [dict(r) for r in conn.execute(
                "SELECT a.name, COUNT(*) AS events FROM events e JOIN assets a ON a.id = e.asset_id "
                "WHERE e.ts >= ? GROUP BY a.id ORDER BY events DESC, a.name LIMIT 5", (store.ago(hours=24),))],
            "sources": [dict(r) for r in conn.execute(
                "SELECT source, COUNT(*) AS events, MAX(ts) AS last_seen FROM events GROUP BY source "
                "ORDER BY events DESC")],
            "recent_incidents": store.query_incidents(conn, status="active", limit=6),
            "ai_tools": [t["function"]["name"] for t in tools.available_tools(conn)],
            "ai_provider": {"name": provider["name"], "model": provider["model"]} if provider else None,
            "grafana_configured": bool(grafana_cfg.get("url")),
            "has_demo_data": bool(one("SELECT COUNT(*) FROM events WHERE demo = 1")),
            "watch": {"enabled": watch.settings(conn)["enabled"], "last_run": get_setting(conn, "watch_last_run"),
                      "firing": one("SELECT COUNT(*) FROM watch_findings WHERE status = 'firing'")},
            "email_configured": mailer.is_configured(mailer.config(conn)),
            "unread_notifications": accounts.unread_count(conn, user),
            "version": VERSION,
        }


@app.get("/api/v1/events")
def list_events(q: str = "", source: str = "", min_severity: int = 1, asset_id: int | None = None,
                start: str = "", end: str = "", limit: int = 200, source_ip: str = "", asset: str = "", user=User):
    with db() as conn:
        return store.query_events(conn, q=q, source=source, min_severity=min_severity,
                                  asset_id=asset_id, start=start, end=end, limit=limit, source_ip=source_ip, asset=asset)


@app.get("/api/v1/events/stats")
def events_stats(hours: int = 24, q: str = "", source: str = "", min_severity: int = 1, source_ip: str = "", asset: str = "", user=User):
    with db() as conn:
        return store.event_stats(conn, hours=hours, q=q, source=source, min_severity=min_severity, source_ip=source_ip, asset=asset)


@app.get("/api/v1/logs")
def logs_explore(query: str = "", minutes: int = 60, limit: int = 200, start: str = "", end: str = "", user=User):
    """Read-only log search through Grafana's Loki datasource."""
    with db() as conn:
        cfg = get_integration(conn, "grafana")
        audit(conn, user["username"], "logs.query", {"query": query[:300], "minutes": minutes, "start": start, "end": end})
    try:
        result = grafana.loki_explore(cfg, query, minutes, limit, start, end)
    except grafana.GrafanaError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc))
    result["patterns"] = grafana.log_patterns(result["lines"])
    return result


@app.post("/api/v1/logs/context")
def logs_context(body: ContextBody, user=User):
    """The lines just before and after one log line, from the same stream."""
    with db() as conn:
        cfg = get_integration(conn, "grafana")
    try:
        return grafana.loki_context(cfg, body.labels, body.ns)
    except grafana.GrafanaError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc))



@app.get("/api/v1/integrations/wazuh")
def wazuh_get(user=Admin):
    with db() as conn:
        return wazuh.status(conn)


@app.put("/api/v1/integrations/wazuh")
def wazuh_save(body: WazuhBody, user=Admin):
    with db() as conn:
        current = wazuh.settings(conn)
        cfg = body.model_dump()
        cfg["url"] = cfg["url"].rstrip("/")
        if not cfg["password"] and (cfg["url"], cfg["username"]) == (current["url"], current["username"]):
            cfg["password"] = current["password"]
        cfg["mode"] = current["mode"] if cfg["url"] == current["url"] else ""
        set_integration(conn, "wazuh", cfg)
        audit(conn, user["username"], "integration.wazuh_saved", {"url": cfg["url"], "enabled": cfg["enabled"], "min_level": cfg["min_level"]})
    return {"ok": True}


@app.post("/api/v1/integrations/wazuh/test")
def wazuh_test(user=Admin):
    """Sign in to Wazuh and report what it holds; remembers whether the address is a dashboard or an indexer."""
    with db() as conn:
        cfg = wazuh.settings(conn)
        try:
            result = wazuh.test(cfg)
        except wazuh.WazuhError as exc:
            raise HTTPException(UPSTREAM_FAILED, str(exc))
        set_integration(conn, "wazuh", {**cfg, "mode": result["mode"]})
    return result


@app.get("/api/v1/integrations/openappsec")
def openappsec_get(user=Admin):
    """What an admin recorded from the open-appsec portal, plus the agent IDs seen live so they can be copied in."""
    with db() as conn:
        recorded, cfg = openappsec.inventory(conn), get_integration(conn, "grafana")
    seen = []
    if openappsec.is_ready(cfg):
        try:
            seen = [{"id": agent_id, "server": a["host"]} for agent_id, a in openappsec.live_agents(cfg).items()]
        except grafana.GrafanaError:
            pass
    return {"assets": openappsec.format_lines(recorded["assets"], openappsec.ASSET_FIELDS),
            "agents": openappsec.format_lines(recorded["agents"], openappsec.AGENT_FIELDS), "ready": openappsec.is_ready(cfg), "seen_agents": seen}


@app.put("/api/v1/integrations/openappsec")
def openappsec_save(body: OpenAppsecBody, user=Admin):
    assets = openappsec.parse_lines(body.assets, openappsec.ASSET_FIELDS)
    agents = openappsec.parse_lines(body.agents, openappsec.AGENT_FIELDS)
    with db() as conn:
        set_integration(conn, "openappsec", {"assets": assets, "agents": agents})
        audit(conn, user["username"], "integration.openappsec_saved", {"assets": len(assets), "agents": len(agents)})
    return {"assets": len(assets), "agents": len(agents)}


@app.post("/api/v1/integrations/wazuh/sync")
def wazuh_sync(user=Admin):
    return wazuh.sync("manual")



@app.get("/api/v1/watch")
def watch_status(user=User):
    with db() as conn:
        return watch.status(conn)


@app.put("/api/v1/watch")
def watch_save(body: WatchBody, user=Admin):
    changes = body.model_dump(exclude_none=True)
    with db() as conn:
        saved = watch.save_settings(conn, changes)
        audit(conn, user["username"], "watch.settings", {k: v for k, v in changes.items() if k != "tz_offset"})
    return {"ok": True, "settings": saved}


@app.post("/api/v1/watch/run")
def watch_run(body: WatchRunBody, user=Admin):
    """Run one check now, whether or not the schedule is on."""
    return watch.run("manual", body.tz_offset)


@app.post("/api/v1/watch/findings")
def watch_finding(body: FindingBody, user=User):
    """Dismiss a finding you have seen and accept for now, or restore it. Any signed-in user may triage."""
    with db() as conn:
        changed = watch.set_dismissed(conn, body.key, body.dismissed, user["username"])
    if not changed:
        raise HTTPException(404, "That finding has already changed")
    return {"ok": True, "changed": changed}


@app.post("/api/v1/watch/digest")
def watch_digest(user=Admin):
    """Send today's digest now, to see what it looks like."""
    with db() as conn:
        if not watch.send_digest(conn, watch.settings(conn)):
            raise HTTPException(409, "The digest could not be sent. Check that email is set up and an admin has a verified address.")
    return {"ok": True}


@app.get("/api/v1/ai/sources")
def ai_sources(user=User):
    """The systems that can be tagged with @ in the chat."""
    with db() as conn:
        return ai.sources(conn)


@app.post("/api/v1/ai/brief")
def ai_brief(body: BriefBody, user=User):
    """A short AI-written briefing. The server collects the data itself; the model gets no tools."""
    tz = grafana.tz_label(body.tz_offset)
    with db() as conn:
        provider = _require_provider(conn)
        cfg = get_integration(conn, "grafana")
        audit(conn, user["username"], "ai.brief", {"kind": body.kind, "query": body.query[:300]})
        try:
            task = {"app_page": "page", "app_row": "item"}.get(body.kind, body.kind)
            if body.kind == "log_line":
                data = json.dumps({"labels": body.labels, "line": body.line})
            elif body.kind == "app_page":
                try:
                    data = json.dumps(apps.digest(apps.render(conn, body.app, body.page, body.params)), default=str)
                except KeyError:
                    raise HTTPException(404, "That page does not exist")
                except apps.NotConnected as exc:
                    raise HTTPException(409, f"{exc} is not connected")
                except apps.errors() as exc:
                    raise HTTPException(UPSTREAM_FAILED, str(exc))
            elif body.kind == "insight":
                view = insights.PAGES.get(body.page)
                if not view or (body.page == "ai-usage" and user["role"] != "admin"):
                    raise HTTPException(404, "That page does not exist")
                data = json.dumps(apps.digest(view(conn, body.params)), default=str)
                task = "ip" if body.page == "ip" and body.params.get("ip") else "forecast" if body.page == "forecast" else "page"
            elif body.kind == "app_row":
                data = json.dumps({"from_page": body.title, "item": body.line})
            elif body.kind == "incidents":
                status = body.status if body.status in ("active", "resolved", "false_positive") else ""
                data = json.dumps({"showing": status or "all", "incidents": store.query_incidents(conn, status=status, limit=25)}, default=str)
            elif body.kind == "incident":
                incident = store.get_incident(conn, body.item_id)
                if not incident:
                    raise HTTPException(404, "Incident not found")
                data = json.dumps(incident, default=str)
            elif body.kind == "events":
                data = json.dumps({"filters": {"search": body.query, "source": body.source, "min_severity": body.min_severity},
                                   "last_24h": {k: v for k, v in store.event_stats(conn, hours=24, q=body.query, source=body.source, min_severity=body.min_severity).items() if k != "hourly"},
                                   "newest_events": store.query_events(conn, q=body.query, source=body.source, min_severity=body.min_severity, limit=50)}, default=str)
            elif body.kind == "assets":
                data = json.dumps(list_assets(user)[:60], default=str)
            elif body.kind == "approvals":
                data = json.dumps([a for a in list_approvals(user) if a.get("status") == "pending"][:20] or "There are no pending approvals.", default=str)
            elif body.kind == "audit":
                if user["role"] != "admin":
                    raise HTTPException(403, "Only admins can read the audit log")
                rows = conn.execute("SELECT ts, actor, action, detail FROM audit_logs ORDER BY id DESC LIMIT 120").fetchall()
                data = json.dumps([{**dict(r), "detail": str(r["detail"] or "")[:160]} for r in rows], default=str)
            elif body.kind == "logs":
                found = grafana.loki_explore(cfg, body.query, body.minutes, 200, body.start, body.end)
                levels = {k: sum(v[k] for v in found["volume"]) for k in grafana.LOG_LEVELS}
                data = json.dumps({"query": found["query"], "window_minutes": found["minutes"], "total_lines": found["total"],
                                   "lines_by_level": levels, "common_patterns_in_newest_lines": grafana.log_patterns(found["lines"], 20),
                                   "newest_lines": [{"time": l["ts"], "host": l["labels"].get("host"),
                                                     "program": l["labels"].get("program"), "line": l["line"][:300]}
                                                    for l in found["lines"][:40]]})
            elif body.kind == "infrastructure":
                data = json.dumps(grafana.server_health(cfg))
            else:
                snapshot = {"active_incidents": store.query_incidents(conn, status="active", limit=12),
                            "events_last_24h": {k: v for k, v in store.event_stats(conn, hours=24).items() if k != "hourly"}}
                try:
                    snapshot["infrastructure"] = grafana.server_health(cfg)
                except grafana.GrafanaError:
                    snapshot["infrastructure"] = "not connected"
                data = json.dumps(snapshot, default=str)
            with ai.usage("brief", user["username"]):
                return {"text": ai.brief(provider, task, data, tz), "model": provider["model"]}
        except grafana.GrafanaError as exc:
            raise HTTPException(UPSTREAM_FAILED, str(exc))
        except ai.AIError as exc:
            raise HTTPException(UPSTREAM_FAILED, str(exc))


@app.get("/api/v1/logs/labels")
def logs_labels(user=User):
    """Values for the log filter pickers. A label that Loki does not have simply comes back empty."""
    with db() as conn:
        cfg = get_integration(conn, "grafana")
    out = {}
    for name in ("job", "host", "program"):
        try:
            out[name] = grafana.loki_label_values(cfg, name)
        except grafana.GrafanaError as exc:
            if name == "job":
                raise HTTPException(UPSTREAM_FAILED, str(exc))
            out[name] = []
    return out


class DetectionsBody(BaseModel):
    enabled: bool = True
    snort: bool = True
    snort_priority: int = Field(default=1, ge=1, le=3)
    waf: bool = True
    waf_mode: str = Field(default="detected", pattern=r"^(detected|critical|all)$")
    multi_source: bool = True
    multi_min: int = Field(default=2, ge=2, le=4)
    interval_minutes: int = Field(default=5, ge=1, le=60)


class ForecastBody(BaseModel):
    enabled: bool = True
    interval_minutes: int = Field(default=10, ge=5, le=60)
    alert_min: int = Field(default=70, ge=40, le=95)
    notify_in_app: bool = True
    email: bool = True
    incident: bool = True
    ai: bool = True


class ServerBody(BaseModel):
    id: str = Field(default="", max_length=20)
    name: str = Field(min_length=1, max_length=60)
    host: str = Field(min_length=1, max_length=200)
    port: int = Field(default=22, ge=1, le=65535)
    username: str = Field(min_length=1, max_length=60)
    auth: str = Field(default="key", pattern=r"^(key|password)$")
    password: str = Field(default="", max_length=200)
    sudo_password: str = Field(default="", max_length=200)
    clear_sudo_password: bool = False
    agent: str = Field(default="", max_length=120)
    allow_changes: bool = False
    enabled: bool = True


class CommandDecisionBody(BaseModel):
    decision: str = Field(pattern=r"^(approved|denied)$")
    note: str = Field(default="", max_length=500)


class PlanCommandsBody(BaseModel):
    agent: str = Field(min_length=1, max_length=120)


class ReportSettingsBody(BaseModel):
    enabled: bool = False
    frequency: str = Field(default="weekly", pattern=r"^(daily|weekly)$")
    weekday: int = Field(default=0, ge=0, le=6)
    hour: int = Field(default=8, ge=0, le=23)
    send_to_admins: bool = True
    extra_recipients: str = Field(default="", max_length=1000)
    ai_summary: bool = True


class ReportRunBody(BaseModel):
    days: int = Field(default=7, ge=1, le=31)


@app.get("/api/v1/timeline")
def timeline_view(request: Request, user=User):
    """Everything every connected source saw in one time window: volume per source over time and the events behind it."""
    with db() as conn:
        return timeline.build(conn, {k: str(v)[:200] for k, v in request.query_params.items()})


@app.get("/api/v1/insights/{name}")
def insight_page(name: str, request: Request, user=User):
    """Cross-source views: one IP, asset risk, vulnerability priority and (admins) AI usage."""
    view = insights.PAGES.get(name)
    if not view or (name == "ai-usage" and user["role"] != "admin"):
        raise HTTPException(404, "That page does not exist")
    with db() as conn:
        return view(conn, {k: str(v)[:200] for k, v in request.query_params.items()})


@app.get("/api/v1/intel/{ip}")
def intel_lookup(ip: str, refresh: bool = False, user=User):
    import ipaddress
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(400, "Not an IP address")
    with db() as conn:
        if not intel.enabled(conn):
            raise HTTPException(400, "No threat-intel source is enabled (Integrations).")
        return intel.lookup(conn, ip, force=refresh)


@app.get("/api/v1/integrations/intel")
def intel_settings(user=Admin):
    with db() as conn:
        return intel.public_view(conn)


@app.put("/api/v1/integrations/intel")
def intel_settings_save(body: dict = Body(...), user=Admin):
    with db() as conn:
        saved = intel.save_settings(conn, body, user["username"])
        audit(conn, user["username"], "integration.intel", {"greynoise": saved["greynoise_enabled"], "abuseipdb": saved["abuseipdb_enabled"]})
        return saved


@app.get("/api/v1/integrations/detections")
def detections_get(user=Admin):
    with db() as conn:
        return detections.status(conn)


@app.put("/api/v1/integrations/detections")
def detections_save(body: DetectionsBody, user=Admin):
    with db() as conn:
        saved = detections.save_settings(conn, body.model_dump())
        audit(conn, user["username"], "integration.detections_saved", saved)
        return detections.status(conn)


@app.post("/api/v1/integrations/detections/run")
def detections_run(user=Admin):
    return detections.run("manual")


@app.get("/api/v1/integrations/forecast")
def forecast_get(user=Admin):
    with db() as conn:
        return predict.status(conn)


@app.put("/api/v1/integrations/forecast")
def forecast_save(body: ForecastBody, user=Admin):
    with db() as conn:
        saved = predict.save_settings(conn, body.model_dump())
        audit(conn, user["username"], "integration.forecast_saved", saved)
        return predict.status(conn)


@app.post("/api/v1/forecast/run")
def forecast_run(user=Admin):
    result = predict.run("manual")
    with db() as conn:
        audit(conn, user["username"], "forecast.run", {k: result.get(k) for k in ("warnings", "alerted")})
    return result


@app.get("/api/v1/dashboard")
def dashboard_view(user=User):
    with db() as conn:
        return dashboard.vitals(conn)


@app.get("/api/v1/alert-rules")
def alert_rules(user=Admin):
    with db() as conn:
        return alerting.page(conn)


@app.post("/api/v1/alert-rules")
def alert_rule_save(body: dict = Body(...), user=Admin):
    with db() as conn:
        try:
            rule = alerting.save(conn, body, user["username"])
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        fired = alerting.evaluate(conn, only=rule["id"]) if rule["enabled"] else []
        return {"rule": rule, "fired": fired}


@app.delete("/api/v1/alert-rules/{rule_id}")
def alert_rule_delete(rule_id: str, user=Admin):
    with db() as conn:
        alerting.delete(conn, rule_id, user["username"])
        return {"ok": True}


@app.post("/api/v1/alert-rules/{rule_id}/test")
def alert_rule_test(rule_id: str, user=Admin):
    with db() as conn:
        try:
            return alerting.test(conn, rule_id, user["username"])
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        except mailer.MailError as exc:
            raise HTTPException(UPSTREAM_FAILED, str(exc))


@app.get("/api/v1/servers")
def servers_get(user=Admin):
    with db() as conn:
        return {**remote.public_view(conn), "commands": remote.history(conn, 80)}


@app.get("/api/v1/servers/agents")
def servers_agents(user=Admin):
    """Wazuh agents, so a server can be linked to its patch plan. Empty when Wazuh is not connected."""
    with db() as conn:
        w = wazuh.settings(conn)
    if not wazuh.is_ready(w):
        return []
    try:
        rows = insights._cached(("server-agents",), 300, lambda: wazuh.agents(w)["agents"])
    except Exception:
        return []
    return [{k: a.get(k, "") for k in ("name", "ip", "os", "status")} for a in rows if a.get("id") != "000"]


@app.put("/api/v1/servers/settings")
def servers_toggle(body: dict = Body(...), user=Admin):
    with db() as conn:
        remote.set_enabled(conn, bool(body.get("enabled")), user["username"])
        return remote.public_view(conn)


@app.post("/api/v1/servers")
def servers_save(body: ServerBody, user=Admin):
    with db() as conn:
        try:
            saved = remote.save_server(conn, body.model_dump(), user["username"])
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        return {"id": saved["id"], "name": saved["name"]}


@app.delete("/api/v1/servers/{server_id}")
def servers_delete(server_id: str, user=Admin):
    with db() as conn:
        remote.delete_server(conn, server_id, user["username"])
        return {"ok": True}


@app.post("/api/v1/servers/{server_id}/test")
def servers_test(server_id: str, user=Admin):
    with db() as conn:
        try:
            return remote.test(conn, server_id, user["username"])
        except remote.RemoteError as exc:
            raise HTTPException(UPSTREAM_FAILED, str(exc))


@app.get("/api/v1/commands")
def commands_list(status: str = "", user=Admin):
    with db() as conn:
        return remote.history(conn, 100, status if status in ("pending", "approved", "running", "done", "failed", "denied", "expired") else "")


@app.post("/api/v1/commands/{command_id}/decision")
def commands_decide(command_id: int, body: CommandDecisionBody, user=Admin):
    with db() as conn:
        try:
            return remote.decide(conn, command_id, body.decision, body.note, user["username"])
        except remote.RemoteError as exc:
            raise HTTPException(409, str(exc))


@app.post("/api/v1/commands/plan")
def commands_from_plan(body: PlanCommandsBody, user=Admin):
    """Queue a machine's patch plan as separate commands, each waiting for its own approval."""
    with db() as conn:
        commands = patches.runnable(conn, body.agent)
        if not commands:
            raise HTTPException(400, f"Nothing to patch on {body.agent}, or patch availability is still being checked.")
        try:
            made = remote.propose_plan(conn, body.agent, commands, f"Patch plan for {body.agent}", user["username"])
        except remote.RemoteError as exc:
            raise HTTPException(400, str(exc))
        errors = [m["error"] for m in made if "error" in m]
        if errors and len(errors) == len(made):
            raise HTTPException(400, errors[0])
        return {"queued": [m for m in made if "id" in m], "errors": errors}


@app.get("/api/v1/reports")
def reports_get(user=Admin):
    with db() as conn:
        return reports.status(conn)


@app.put("/api/v1/reports")
def reports_save(body: ReportSettingsBody, user=Admin):
    with db() as conn:
        try:
            reports.save_settings(conn, body.model_dump())
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        audit(conn, user["username"], "reports.settings_saved", body.model_dump())
        return reports.status(conn)


@app.post("/api/v1/reports/preview")
def reports_preview(body: ReportRunBody, user=Admin):
    with db() as conn:
        markdown, _ = reports.build_markdown(conn, body.days, reports.settings(conn)["ai_summary"])
        return {"markdown": markdown}


@app.post("/api/v1/reports/send")
def reports_send(body: ReportRunBody, user=Admin):
    with db() as conn:
        try:
            result = reports.send(conn, user["username"], body.days)
        except mailer.MailError as exc:
            raise HTTPException(UPSTREAM_FAILED, str(exc))
        audit(conn, user["username"], "reports.sent", {"days": body.days, "to": result["sent_to"]})
        return result


@app.get("/api/v1/apps")
def apps_catalog(user=User):
    """The applications in the navbar switcher, each with its own menu."""
    with db() as conn:
        return apps.catalog(conn)


@app.get("/api/v1/apps/{app_id}/{page_id}")
def apps_page(app_id: str, page_id: str, request: Request, user=User):
    """One read-only page of a connected application, described as tiles, bars and tables."""
    with db() as conn:
        try:
            return apps.render(conn, app_id, page_id, dict(request.query_params))
        except KeyError:
            raise HTTPException(404, "That page does not exist")
        except apps.NotConnected as exc:
            return {"app": app_id, "page": page_id, "connected": False, "app_name": str(exc)}
        except apps.errors() as exc:
            raise HTTPException(UPSTREAM_FAILED, str(exc))


@app.get("/api/v1/infrastructure")
def infrastructure(user=User):
    """Live server health from Prometheus: targets, per-host resource use and HTTP probes."""
    with db() as conn:
        cfg = get_integration(conn, "grafana")
    try:
        return grafana.server_health(cfg)
    except grafana.GrafanaError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc))


@app.get("/api/v1/incidents")
def list_incidents(status: str = "", user=User):
    with db() as conn:
        return store.query_incidents(conn, status=status, limit=200)


@app.get("/api/v1/incidents/queue")
def incident_queue(status: str = "active", assignee: str = "", verdict: str = "", user=User):
    with db() as conn:
        incidents = store.query_queue(conn, status=status, assignee=assignee, verdict=verdict)
        stats = store.triage_stats(conn)
        if stats["open"] and incidents and max((i["priority"] for i in incidents), default=0) == 0:
            triage.kick_rescore()
        return {"incidents": incidents, "stats": stats, "settings": triage.settings(conn),
                "team": [r["username"] for r in conn.execute("SELECT username FROM users WHERE disabled = 0 ORDER BY username")]}


@app.get("/api/v1/incidents/{incident_id}")
def incident_detail(incident_id: int, user=User):
    with db() as conn:
        store.expire_approvals(conn)
        inc = store.get_incident(conn, incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found")
    return inc


@app.post("/api/v1/incidents/{incident_id}/merge")
def incident_merge(incident_id: int, body: dict = Body(...), user=User):
    try:
        with db() as conn:
            return incident_ops.merge(conn, incident_id, int(body.get("source_id", 0)), user["username"])
    except (ValueError, TypeError) as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/v1/incidents/{incident_id}/split")
def incident_split(incident_id: int, body: dict = Body(...), user=User):
    ids = body.get("event_ids")
    if not isinstance(ids, list) or any(type(i) is not int or i <= 0 for i in ids):
        raise HTTPException(400, "event_ids must be a list of positive event IDs")
    try:
        with db() as conn:
            return incident_ops.split(conn, incident_id, ids, user["username"])
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@app.patch("/api/v1/incidents/{incident_id}")
def incident_update(incident_id: int, body: IncidentPatch, user=User):
    with db() as conn:
        try:
            return triage.set_status(conn, incident_id, body.status, body.reason or "", user["username"], body.disposition or "")
        except ValueError as exc:
            raise HTTPException(404 if "No such" in str(exc) else 422, str(exc))


@app.post("/api/v1/incidents/{incident_id}/assign")
def incident_assign(incident_id: int, body: dict = Body(...), user=User):
    with db() as conn:
        try:
            return triage.assign(conn, incident_id, body.get("assignee", ""), user["username"])
        except ValueError as exc:
            raise HTTPException(404 if "No such incident" in str(exc) else 400, str(exc))


@app.post("/api/v1/incidents/{incident_id}/note")
def incident_note(incident_id: int, body: dict = Body(...), user=User):
    with db() as conn:
        try:
            return triage.add_note(conn, incident_id, user["username"], body.get("body", ""))
        except ValueError as exc:
            raise HTTPException(400, str(exc))


@app.get("/api/v1/incidents/{incident_id}/response")
def incident_response(incident_id: int, user=User):
    with db() as conn:
        inc = store.get_incident(conn, incident_id)
        if not inc:
            raise HTTPException(404, "Incident not found")
        return {"available": response.available(conn, inc), "playbook": response.playbook_for(inc, conn),
                "commands": response.incident_commands(conn, incident_id),
                "containments": [c for c in respond.list_containments(conn) if c["incident_id"] == incident_id],
                "playbook_runs": respond.runs_for_incident(conn, incident_id),
                "tickets": tickets.list_links(conn, incident_id), "ticket_providers": tickets.providers(conn)}


@app.post("/api/v1/incidents/{incident_id}/respond")
def incident_respond(incident_id: int, body: dict = Body(...), user=User):
    with db() as conn:
        try:
            ttl = body.get("ttl_hours")
            return response.run_action(conn, incident_id, str(body.get("action", "")), str(body.get("server", "")), user["username"],
                                       ttl_hours=None if ttl in (None, "") else int(ttl), on_expiry=str(body.get("on_expiry") or "") or None,
                                       target=str(body.get("target") or "")[:200])
        except ValueError as exc:
            raise HTTPException(400, str(exc))


@app.post("/api/v1/incidents/{incident_id}/playbook")
def incident_playbook_step(incident_id: int, body: dict = Body(...), user=User):
    """Propose one playbook step: a read-only check, or an action, for approval."""
    with db() as conn:
        inc = store.get_incident(conn, incident_id)
        if not inc:
            raise HTTPException(404, "Incident not found")
        pb = response.playbook_for(inc, conn)
        try:
            step = pb["steps"][int(body.get("index", -1))]
        except (ValueError, IndexError, TypeError):
            raise HTTPException(400, "No such step")
        server = str(body.get("server", ""))
        try:
            if step.get("action"):
                return response.run_action(conn, incident_id, step["action"], server, user["username"])
            if step.get("command"):
                result = remote.propose(conn, server, step["command"], f"Playbook step: {step['text']} (incident {inc['ref']})",
                                        f"{user['username']} (incident {inc['ref']})", origin="plan", incident_id=incident_id, action="playbook")
                if "error" in result:
                    raise HTTPException(400, result["error"])
                triage._note(conn, incident_id, "action", user["username"], f"Proposed playbook step on {result['server']} (command #{result['id']}): {step['text']}")
                return result
            raise HTTPException(400, "This step is a note or a link, not a command")
        except ValueError as exc:
            raise HTTPException(400, str(exc))


@app.post("/api/v1/incidents/{incident_id}/closure")
def incident_closure(incident_id: int, user=User):
    with db() as conn:
        provider = _require_provider(conn)
        try:
            text = triage.closure_report(conn, provider, incident_id, user["username"])
        except ValueError as exc:
            raise HTTPException(404, str(exc))
        except ai.AIError as exc:
            raise HTTPException(UPSTREAM_FAILED, str(exc))
    return {"report": text}


@app.post("/api/v1/incidents/{incident_id}/triage")
def incident_triage(incident_id: int, user=User):
    with db() as conn:
        provider = _require_provider(conn)
        if not store.get_incident(conn, incident_id):
            raise HTTPException(404, "Incident not found")
        try:
            verdict = triage.triage_one(conn, provider, incident_id, user["username"])
        except ai.AIError as exc:
            raise HTTPException(UPSTREAM_FAILED, str(exc))
    return verdict or {"error": "nothing to triage"}


@app.post("/api/v1/incidents/{incident_id}/suppress")
def incident_suppress(incident_id: int, body: dict = Body(...), user=Admin):
    with db() as conn:
        try:
            return triage.suppress_from_incident(conn, incident_id, str(body.get("by", "title")), user["username"])
        except ValueError as exc:
            raise HTTPException(400, str(exc))


@app.get("/api/v1/suppressions")
def suppressions_list(user=Admin):
    with db() as conn:
        return triage.suppressions(conn)


@app.post("/api/v1/suppressions")
def suppressions_add(body: dict = Body(...), user=Admin):
    with db() as conn:
        try:
            return triage.add_suppression(conn, str(body.get("field", "")), str(body.get("value", "")), str(body.get("label", "")), user["username"])
        except ValueError as exc:
            raise HTTPException(400, str(exc))


@app.delete("/api/v1/suppressions/{rule_id}")
def suppressions_delete(rule_id: str, user=Admin):
    with db() as conn:
        triage.delete_suppression(conn, rule_id, user["username"])
        return {"ok": True}


@app.get("/api/v1/triage/settings")
def triage_settings(user=Admin):
    with db() as conn:
        return triage.settings(conn)


@app.put("/api/v1/triage/settings")
def triage_settings_save(body: dict = Body(...), user=Admin):
    with db() as conn:
        return triage.save_settings(conn, body, user["username"])


@app.get("/api/v1/assets")
def list_assets(user=User):
    with db() as conn:
        rows = conn.execute(
            "SELECT a.*, (SELECT COUNT(*) FROM events e WHERE e.asset_id = a.id) AS event_count, "
            "(SELECT MAX(ts) FROM events e WHERE e.asset_id = a.id) AS last_event, "
            "(SELECT COUNT(*) FROM incidents i WHERE i.asset_id = a.id AND i.status IN ('open','investigating')) "
            "AS open_incidents FROM assets a ORDER BY open_incidents DESC, a.name").fetchall()
        return [dict(r) for r in rows]


@app.patch("/api/v1/assets/{asset_id}")
def asset_update(asset_id: int, body: dict = Body(...), user=Admin):
    """Set importance, owner, notes, kind or exposure. Importance feeds incident priority."""
    fields, params = [], []
    crit = body.get("criticality")
    if crit in ("critical", "high", "medium", "low"):
        fields.append("criticality = ?"); params.append(crit)
    if "owner" in body:
        fields.append("owner = ?"); params.append(str(body["owner"])[:120])
    if "notes" in body:
        fields.append("notes = ?"); params.append(str(body["notes"])[:1000])
    if body.get("kind"):
        fields.append("kind = ?"); params.append(str(body["kind"])[:60])
    if body.get("exposure") in ("internet-facing", "internal", ""):
        fields.append("exposure = ?"); params.append(body.get("exposure"))
    if not fields:
        raise HTTPException(400, "Nothing to update")
    with db() as conn:
        cur = conn.execute(f"UPDATE assets SET {', '.join(fields)} WHERE id = ?", params + [asset_id])
        if not cur.rowcount:
            raise HTTPException(404, "Asset not found")
        audit(conn, user["username"], "asset.update", {"asset_id": asset_id, **{k: body.get(k) for k in ("criticality", "owner", "kind", "exposure") if k in body}})
        if crit:
            triage.rescore(conn)
    return {"ok": True}


@app.get("/api/v1/audit")
def list_audit(limit: int = 200, user=Admin):
    with db() as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
                            (store.clamp(limit, 1, 500, 200),)).fetchall()
        return [{**dict(r), "detail": json.loads(r["detail"] or "{}")} for r in rows]



@app.get("/api/v1/approvals")
def list_approvals(user=User):
    with db() as conn:
        store.expire_approvals(conn)
        rows = conn.execute(
            "SELECT p.*, i.title AS incident_title FROM approvals p LEFT JOIN incidents i ON i.id = p.incident_id "
            "ORDER BY (p.status = 'pending') DESC, p.id DESC LIMIT 200").fetchall()
        return [dict(r) for r in rows]


@app.post("/api/v1/approvals/{approval_id}/decision")
def decide_approval(approval_id: int, body: DecisionBody, user=Admin):
    with db() as conn:
        store.expire_approvals(conn)
        cur = conn.execute(
            "UPDATE approvals SET status = ?, decided_by = ?, decision_note = ?, decided_at = ? "
            "WHERE id = ? AND status = 'pending'",
            (body.decision, user["username"], body.note, now(), approval_id))
        if not cur.rowcount:
            raise HTTPException(409, "This request is no longer pending (already decided or expired)")
        audit(conn, user["username"], f"approval.{body.decision}", {"approval_id": approval_id, "note": body.note})
        row = conn.execute("SELECT action, target FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        respond.chat_decided("AI request", approval_id, body.decision, user["username"], f"{row['action']} {row['target']}")
        if body.decision != "approved" or not body.execute:
            return {"ok": True, "executed": False, "note": "Decision recorded."}
        result = respond.execute_approval(conn, approval_id, user["username"], body.server, body.ttl_hours, body.on_expiry or None,
                                          responder_id=body.responder_id)
    return {"ok": True, **result}



def _public_provider(row) -> dict:
    d = dict(row)
    key = decrypt(d.pop("api_key"), DATA_DIR)
    d["has_key"] = bool(key)
    d["key_hint"] = f"…{key[-4:]}" if len(key) >= 12 else ""
    return d


def _provider_or_404(conn, provider_id: int) -> dict:
    row = conn.execute("SELECT * FROM ai_providers WHERE id = ?", (provider_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Provider not found")
    return {**dict(row), "api_key": decrypt(row["api_key"], DATA_DIR)}


@app.get("/api/v1/ai/providers")
def providers_list(user=Admin):
    with db() as conn:
        rows = conn.execute("SELECT * FROM ai_providers ORDER BY id").fetchall()
        return {"providers": [_public_provider(r) for r in rows], "presets": ai.PRESETS}


@app.post("/api/v1/ai/providers")
def providers_create(body: ProviderBody, user=Admin):
    with db() as conn:
        first = conn.execute("SELECT COUNT(*) FROM ai_providers").fetchone()[0] == 0
        cur = conn.execute(
            "INSERT INTO ai_providers (name, kind, base_url, api_key, model, is_active, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (body.name, body.kind, body.base_url.rstrip("/"), encrypt(body.api_key.strip(), DATA_DIR), body.model.strip(),
             int(first), now()))
        audit(conn, user["username"], "ai.provider_created", {"name": body.name, "base_url": body.base_url})
        return {"id": cur.lastrowid}


@app.put("/api/v1/ai/providers/{provider_id}")
def providers_update(provider_id: int, body: ProviderBody, user=Admin):
    with db() as conn:
        current = _provider_or_404(conn, provider_id)
        base_url = body.base_url.rstrip("/")
        key = body.api_key.strip() or (current["api_key"] if base_url == current["base_url"] else "")
        conn.execute("UPDATE ai_providers SET name = ?, kind = ?, base_url = ?, api_key = ?, model = ? WHERE id = ?",
                     (body.name, body.kind, base_url, encrypt(key, DATA_DIR), body.model.strip(), provider_id))
        audit(conn, user["username"], "ai.provider_updated", {"id": provider_id, "base_url": base_url})
    return {"ok": True}


@app.delete("/api/v1/ai/providers/{provider_id}")
def providers_delete(provider_id: int, user=Admin):
    with db() as conn:
        _provider_or_404(conn, provider_id)
        conn.execute("DELETE FROM ai_providers WHERE id = ?", (provider_id,))
        audit(conn, user["username"], "ai.provider_deleted", {"id": provider_id})
    return {"ok": True}


@app.post("/api/v1/ai/providers/{provider_id}/activate")
def providers_activate(provider_id: int, user=Admin):
    with db() as conn:
        _provider_or_404(conn, provider_id)
        conn.execute("UPDATE ai_providers SET is_active = (id = ?)", (provider_id,))
        audit(conn, user["username"], "ai.provider_activated", {"id": provider_id})
    return {"ok": True}


@app.post("/api/v1/ai/providers/{provider_id}/test")
def providers_test(provider_id: int, user=Admin):
    with db() as conn:
        provider = _provider_or_404(conn, provider_id)
    return ai.test_provider(provider)


@app.post("/api/v1/ai/models")
def models_preview(body: ModelsPreviewBody, user=Admin):
    """List models for a base URL before saving it (used by the provider form)."""
    base_url, key = body.base_url.rstrip("/"), body.api_key.strip()
    if not key and body.provider_id:
        with db() as conn:
            saved = _provider_or_404(conn, body.provider_id)
        if saved["base_url"] == base_url:
            key = saved["api_key"]
    try:
        return {"models": ai.list_models({"base_url": base_url, "api_key": key})}
    except ai.AIError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc))


def _require_provider(conn) -> dict:
    provider = ai.active_provider(conn)
    if not provider:
        raise HTTPException(409, "No AI provider is active. Add one under AI providers.")
    return provider



MAX_CONVERSATIONS = 200
MAX_STORED_MESSAGES = 200
HISTORY_FOR_MODEL = 20


def _conversation(conn, conversation_id: int, user: dict):
    row = conn.execute("SELECT * FROM conversations WHERE id = ? AND user_id = ?",
                       (conversation_id, user["id"])).fetchone()
    if not row:
        raise HTTPException(404, "Conversation not found")
    return row


def _store_messages(conn, conversation_id: int, messages: list[dict]) -> None:
    del messages[:-MAX_STORED_MESSAGES]
    conn.execute("UPDATE conversations SET messages = ?, message_count = ?, updated_at = ? WHERE id = ?",
                 (json.dumps(messages, default=str), len(messages), now(), conversation_id))


def _begin_turn(conn, user: dict, body: ChatBody) -> tuple[int, list[dict]]:
    """Record the question before the model runs, so it is kept even if the answer fails."""
    question = body.message.strip()
    if body.conversation_id:
        row = _conversation(conn, body.conversation_id, user)
        conversation_id, messages = row["id"], json.loads(row["messages"])
    else:
        cur = conn.execute("INSERT INTO conversations (user_id, title, created_at, updated_at) VALUES (?, ?, ?, ?)",
                           (user["id"], " ".join(question.split())[:80] or "New chat", now(), now()))
        conversation_id, messages = cur.lastrowid, []
        conn.execute(
            "DELETE FROM conversations WHERE user_id = ? AND id NOT IN (SELECT id FROM conversations "
            "WHERE user_id = ? ORDER BY updated_at DESC, id DESC LIMIT ?)", (user["id"], user["id"], MAX_CONVERSATIONS))
    if messages and messages[-1]["role"] == "user":
        messages.pop()
    messages.append({"role": "user", "content": question})
    _store_messages(conn, conversation_id, messages)
    return conversation_id, messages


@app.post("/api/v1/ai/chat/stream")
def ai_chat_stream(body: ChatBody, user=User):
    """Answer one question, streaming newline-delimited JSON steps as the analyst works."""
    line = lambda step: json.dumps(step, default=str) + "\n"

    def steps():
        started = time.monotonic()
        with db() as conn:
            provider = ai.active_provider(conn)
            if not provider:
                yield line({"type": "error", "detail": "No AI provider is active. An admin can add one under AI providers."})
                return
            try:
                conversation_id, messages = _begin_turn(conn, user, body)
            except HTTPException as exc:
                yield line({"type": "error", "detail": exc.detail})
                return
            yield line({"type": "started", "conversation_id": conversation_id})
            audit(conn, user["username"], "ai.query", {"question": body.message[:500], "conversation_id": conversation_id})
            history = [{"role": m["role"], "content": m["content"][:8000]} for m in messages[-HISTORY_FOR_MODEL:]]
            try:
                with ai.usage("chat", user["username"]):
                    for step in ai.investigate_steps(conn, provider, history, user["username"], body.tz_offset, commands=True):
                        if step["type"] == "final":
                            answer = {"role": "assistant", "content": step["reply"], "trace": step["trace"],
                                      "model": step["model"], "tools_supported": step["tools_supported"],
                                      "seconds": round(time.monotonic() - started)}
                            messages.append(answer)
                            _store_messages(conn, conversation_id, messages)
                            step = {"type": "final", "conversation_id": conversation_id, "message": answer}
                        yield line(step)
            except ai.AIError as exc:
                yield line({"type": "error", "detail": str(exc)})

    def with_heartbeat():
        """Run the work in the background and send a small 'still working' line every few seconds.

        A slow model can think for minutes without producing anything. Proxies and tunnels close a
        connection that stays silent that long, which the user would see as a failed answer.
        """
        outbox: queue.Queue = queue.Queue()

        def work():
            try:
                for item in steps():
                    outbox.put(item)
            except Exception as exc:
                outbox.put(line({"type": "error", "detail": f"The analyst stopped unexpectedly: {exc}"[:300]}))
            finally:
                outbox.put(None)

        threading.Thread(target=work, daemon=True).start()
        began = time.monotonic()
        while True:
            try:
                item = outbox.get(timeout=10)
            except queue.Empty:
                yield line({"type": "waiting", "seconds": round(time.monotonic() - began)})
                continue
            if item is None:
                return
            yield item

    return StreamingResponse(with_heartbeat(), media_type="application/x-ndjson",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/v1/ai/conversations")
def conversations_list(user=User):
    with db() as conn:
        rows = conn.execute(
            "SELECT id, title, message_count, created_at, updated_at FROM conversations "
            "WHERE user_id = ? ORDER BY updated_at DESC, id DESC LIMIT ?", (user["id"], MAX_CONVERSATIONS)).fetchall()
        return [dict(r) for r in rows]


@app.get("/api/v1/ai/conversations/{conversation_id}")
def conversations_get(conversation_id: int, user=User):
    with db() as conn:
        row = _conversation(conn, conversation_id, user)
    return {"id": row["id"], "title": row["title"], "messages": json.loads(row["messages"]),
            "updated_at": row["updated_at"]}


@app.put("/api/v1/ai/conversations/{conversation_id}")
def conversations_rename(conversation_id: int, body: RenameBody, user=User):
    with db() as conn:
        _conversation(conn, conversation_id, user)
        conn.execute("UPDATE conversations SET title = ? WHERE id = ?", (body.title.strip(), conversation_id))
    return {"ok": True}


@app.delete("/api/v1/ai/conversations/{conversation_id}")
def conversations_delete(conversation_id: int, user=User):
    with db() as conn:
        _conversation(conn, conversation_id, user)
        conn.execute("DELETE FROM conversations WHERE id = ?", (conversation_id,))
    return {"ok": True}


@app.post("/api/v1/ai/conversations/{conversation_id}/feedback")
def conversation_feedback(conversation_id: int, body: dict = Body(...), user=User):
    rating = body.get("rating")
    index = body.get("index")
    if rating not in ("up", "down") or type(index) is not int or index < 0:
        raise HTTPException(400, "Choose an answer and a rating")
    with db() as conn:
        row = _conversation(conn, conversation_id, user)
        messages = json.loads(row["messages"])
        if index >= len(messages) or messages[index]["role"] != "assistant":
            raise HTTPException(404, "Answer not found")
        messages[index]["feedback"] = rating
        _store_messages(conn, conversation_id, messages)
        audit(conn, user["username"], "ai.feedback", {"conversation_id": conversation_id, "index": index, "rating": rating})
    return {"ok": True}


@app.post("/api/v1/ai/report")
def ai_report(body: ReportBody, request: Request, user=User):
    """Email one stored answer to the admins, exactly as it was given."""
    with db() as conn:
        row = _conversation(conn, body.conversation_id, user)
        messages = json.loads(row["messages"])
        if body.index >= len(messages) or messages[body.index]["role"] != "assistant":
            raise HTTPException(404, "That answer is no longer part of this conversation")
        question = next((m["content"] for m in reversed(messages[:body.index]) if m["role"] == "user"), "")
        recipients = accounts.admin_emails(conn)
        if not recipients:
            raise HTTPException(409, "No admin has a verified email address yet")
        try:
            message, attachments = mailer.report_message(
                user["username"], row["title"], question, messages[body.index]["content"],
                accounts.app_url(conn, request))
            sent = mailer.send(conn, "report", recipients, message, attachments=attachments)
        except mailer.MailError as exc:
            raise HTTPException(409, str(exc))
        audit(conn, user["username"], "ai.report_emailed", {"conversation_id": row["id"], "recipients": sent})
    return {"sent": sent}


@app.post("/api/v1/incidents/{incident_id}/investigate")
def incident_investigate(incident_id: int, user=User):
    with db() as conn:
        provider = _require_provider(conn)
        inc = store.get_incident(conn, incident_id)
        if not inc:
            raise HTTPException(404, "Incident not found")
        audit(conn, user["username"], "ai.investigate", {"incident_id": incident_id})
        try:
            result = ai.investigate(conn, provider, [{"role": "user", "content": ai.incident_prompt(inc)}],
                                    user["username"])
        except ai.AIError as exc:
            raise HTTPException(UPSTREAM_FAILED, str(exc))
        meta = f"{provider['model']} · {now()} · {len(result['trace'])} evidence queries"
        conn.execute("UPDATE incidents SET summary = ?, summary_meta = ? WHERE id = ?",
                     (result["reply"], meta, incident_id))
    return result



@app.get("/api/v1/integrations")
def integrations(user=Admin):
    with db() as conn:
        cfg = get_integration(conn, "grafana")
        token = cfg.pop("token", "")
        return {"grafana": {**cfg, "has_token": bool(token)}, "ingest_token": get_setting(conn, "ingest_token")}


@app.put("/api/v1/integrations/grafana")
def grafana_save(body: GrafanaBody, user=Admin):
    with db() as conn:
        current = get_integration(conn, "grafana")
        cfg = body.model_dump()
        cfg["url"] = cfg["url"].rstrip("/")
        if not cfg["token"] and cfg["url"] == current.get("url"):
            cfg["token"] = current.get("token", "")
        set_integration(conn, "grafana", cfg)
        audit(conn, user["username"], "integration.grafana_saved", {"url": cfg["url"]})
    return {"ok": True}


@app.post("/api/v1/integrations/grafana/test")
def grafana_test(user=Admin):
    with db() as conn:
        cfg = get_integration(conn, "grafana")
    try:
        return grafana.test_connection(cfg)
    except grafana.GrafanaError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc))


@app.post("/api/v1/integrations/ingest-token/rotate")
def rotate_ingest_token(user=Admin):
    with db() as conn:
        token = secrets.token_urlsafe(32)
        set_setting(conn, "ingest_token", token)
        audit(conn, user["username"], "integration.ingest_token_rotated")
    return {"ingest_token": token}


def _check_ingest_token(request: Request) -> None:
    supplied = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    with db() as conn:
        expected = get_setting(conn, "ingest_token")
    if not supplied or not hmac.compare_digest(supplied.encode(), expected.encode()):
        raise HTTPException(401, "Invalid ingest token")


def _ingest_all(events: list[dict], actor: str) -> dict:
    stats = {"received": len(events), "new": 0, "duplicates": 0, "rejected": 0, "incidents": []}
    with db() as conn:
        for ev in events:
            try:
                result = store.ingest_event(conn, {**ev, "demo": False, "asset_id": None})
            except ValueError:
                stats["rejected"] += 1
                continue
            stats["duplicates" if result["duplicate"] else "new"] += 1
            if result["incident_id"] and result["incident_id"] not in stats["incidents"]:
                stats["incidents"].append(result["incident_id"])
        audit(conn, actor, "ingest", {k: v for k, v in stats.items() if k != "incidents"})
    return stats


@app.post("/api/v1/webhooks/grafana")
def grafana_webhook(request: Request, payload: dict = Body(...)):
    _check_ingest_token(request)
    return _ingest_all(grafana.normalize_webhook(payload), "grafana-webhook")


@app.post("/api/v1/ingest/events")
def ingest_events(request: Request, payload: dict = Body(...)):
    """Generic intake for already-normalised events: {"events": [{source, source_event_id, ...}]}."""
    _check_ingest_token(request)
    events = payload.get("events")
    if not isinstance(events, list) or len(events) > 500:
        raise HTTPException(422, 'Body must be {"events": [...]} with at most 500 events')
    return _ingest_all([e for e in events if isinstance(e, dict)], "ingest-api")



@app.post("/api/v1/demo")
def demo_load(user=Admin):
    with db() as conn:
        created = demo.load(conn)
        audit(conn, user["username"], "demo.loaded", {"events": created})
    return {"created": created}


@app.delete("/api/v1/demo")
def demo_clear(user=Admin):
    with db() as conn:
        demo.clear(conn)
        audit(conn, user["username"], "demo.cleared")
    return {"ok": True}



@app.get("/api/v1/harness")
def harness_summary(user=User):
    with db() as conn:
        return harness.summary(conn)


@app.get("/api/v1/harness/runs/{run_id}")
def harness_run_detail(run_id: str, user=User):
    with db() as conn:
        run = harness.get_run(conn, run_id)
    if not run:
        raise HTTPException(404, "Run not found")
    return run


@app.post("/api/v1/harness/runs")
def harness_run_launch(body: dict = Body(...), user=User):
    prompt = store.text(body.get("prompt"), 4000)
    if not prompt:
        raise HTTPException(422, "Prompt is required")
    agent_slug = store.text(body.get("agent_slug"), 60) or "orchestrator"
    skill_slug = store.text(body.get("skill_slug"), 60)
    tz_offset = int(body.get("tz_offset") or 0)
    try:
        with db() as conn:
            return harness.execute_run(conn, prompt=prompt, actor=user["username"], agent_slug=agent_slug,
                                       skill_slug=skill_slug, trigger_source="harness", tz_minutes=tz_offset)
    except ai.AIError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc)) from exc


@app.post("/api/v1/harness/runs/{run_id}/cancel")
def harness_run_cancel(run_id: str, user=User):
    with db() as conn:
        ok = harness.cancel_run(conn, run_id, user["username"])
    return {"ok": ok}


@app.post("/api/v1/harness/runs/{run_id}/capture")
def harness_run_capture(run_id: str, body: dict = Body(default={}), user=User):
    try:
        with db() as conn:
            return harness.save_scenario_from_run(conn, run_id, str(body.get("name") or ""), user["username"])
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.post("/api/v1/harness/skills")
def harness_skill_save(body: dict = Body(...), user=Admin):
    with db() as conn:
        return harness.save_skill(conn, body, user["username"])


@app.delete("/api/v1/harness/skills/{slug}")
def harness_skill_delete(slug: str, user=Admin):
    with db() as conn:
        if not harness.delete_skill(conn, slug, user["username"]):
            raise HTTPException(404, "Skill not found")
    return {"ok": True}


@app.put("/api/v1/harness/agents/{slug}")
def harness_agent_save(slug: str, body: dict = Body(...), user=Admin):
    with db() as conn:
        return harness.save_agent(conn, slug, body, user["username"])


@app.post("/api/v1/harness/evals/{scenario_id}/run")
def harness_eval_run(scenario_id: int, user=User):
    try:
        with db() as conn:
            return harness.run_eval(conn, scenario_id, user["username"])
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ai.AIError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc)) from exc


@app.post("/api/v1/harness/mcp")
def harness_mcp_save(body: dict = Body(...), user=Admin):
    try:
        with db() as conn:
            return harness.save_mcp_server(conn, body, user["username"])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/v1/harness/mcp/{server_id}/probe")
def harness_mcp_probe(server_id: int, user=Admin):
    try:
        with db() as conn:
            return harness.probe_mcp_server(conn, server_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.delete("/api/v1/harness/mcp/{server_id}")
def harness_mcp_delete(server_id: int, user=Admin):
    with db() as conn:
        if not harness.delete_mcp_server(conn, server_id, user["username"]):
            raise HTTPException(404, "MCP server not found")
    return {"ok": True}


@app.post("/api/v1/harness/runs/stream")
def harness_run_stream(body: dict = Body(...), user=User):
    prompt = store.text(body.get("prompt"), 4000)
    if not prompt:
        raise HTTPException(422, "Prompt is required")
    agent_slug = store.text(body.get("agent_slug"), 60) or "orchestrator"
    skill_slug = store.text(body.get("skill_slug"), 60)
    tz_offset = int(body.get("tz_offset") or 0)
    pause_on_proposal = bool(body.get("pause_on_proposal", False))
    allow_subagents = bool(body.get("allow_subagents", True))
    max_depth = max(1, min(3, int(body.get("max_depth") or 2)))
    dry_run = bool(body.get("dry_run", False))

    def gen():
        with db() as conn:
            yield from harness.execute_run_stream(
                conn, prompt=prompt, actor=user["username"], agent_slug=agent_slug,
                skill_slug=skill_slug, trigger_source="harness-live", tz_minutes=tz_offset,
                pause_on_proposal=pause_on_proposal, allow_subagents=allow_subagents, max_depth=max_depth,
                dry_run=dry_run,
            )

    return _job_stream("run", user, gen)


@app.post("/api/v1/harness/swarm/stream")
def harness_swarm_stream(body: dict = Body(...), user=User):
    prompt = store.text(body.get("prompt"), 3000)
    if not prompt:
        raise HTTPException(422, "Prompt is required")
    worker_count = max(2, min(5, int(body.get("worker_count") or 3)))
    shards = body.get("shards") if isinstance(body.get("shards"), list) else None
    worker_agents = body.get("worker_agents") if isinstance(body.get("worker_agents"), list) else None
    allow_subagents = bool(body.get("allow_subagents", True))
    tz_offset = int(body.get("tz_offset") or 0)

    def gen():
        with db() as conn:
            yield from harness.execute_swarm_stream(
                conn, prompt=prompt, actor=user["username"], worker_count=worker_count,
                shards=shards, worker_agents=worker_agents, allow_subagents=allow_subagents, tz_minutes=tz_offset,
            )

    return _job_stream("swarm", user, gen)


@app.post("/api/v1/harness/loop/stream")
def harness_loop_stream(body: dict = Body(...), user=User):
    prompt = store.text(body.get("prompt"), 3000)
    if not prompt:
        raise HTTPException(422, "Prompt is required")
    actor_slug = store.text(body.get("actor_slug"), 60) or "investigator"
    critic_slug = store.text(body.get("critic_slug"), 60) or "triage"
    max_iterations = max(1, min(5, int(body.get("max_iterations") or 3)))
    min_score = max(50, min(100, int(body.get("min_score") or 85)))
    allow_subagents = bool(body.get("allow_subagents", True))
    tz_offset = int(body.get("tz_offset") or 0)

    def gen():
        with db() as conn:
            yield from harness.execute_loop_stream(
                conn, prompt=prompt, actor=user["username"], actor_slug=actor_slug,
                critic_slug=critic_slug, max_iterations=max_iterations, min_score=min_score,
                allow_subagents=allow_subagents, tz_minutes=tz_offset,
            )

    return _job_stream("loop", user, gen)


@app.post("/api/v1/harness/runs/{run_id}/resume")
def harness_run_resume(run_id: str, body: dict = Body(default={}), user=User):
    try:
        with db() as conn:
            return harness.resume_run(conn, run_id, user["username"], str(body.get("guidance") or ""))
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ai.AIError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc)) from exc


@app.post("/api/v1/harness/runs/{run_id}/guide")
def harness_run_guide(run_id: str, body: dict = Body(...), user=User):
    harness.inject_guidance(run_id, str(body.get("guidance") or ""))
    return {"ok": True}


@app.post("/api/v1/harness/runs/{run_id}/promote")
def harness_run_promote(run_id: str, body: dict = Body(default={}), user=User):
    with db() as conn:
        r = harness.get_run(conn, run_id)
        if not r:
            raise HTTPException(404, "Run not found")
        return harness.promote_to_incident(
            conn,
            title=str(body.get("title") or f"Harness {r['id']}: {r['prompt'][:120]}"),
            summary_text=r.get("reply") or r.get("prompt") or "",
            actor=user["username"],
            source_ref=r["id"],
            severity=int(body.get("severity") or 7),
        )


@app.get("/api/v1/harness/runs/{run_id}/export")
def harness_run_export(run_id: str, user=User):
    try:
        with db() as conn:
            return harness.export_run_pack(conn, run_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.post("/api/v1/harness/arena")
def harness_model_arena(body: dict = Body(...), user=User):
    prompt = store.text(body.get("prompt"), 3000)
    if not prompt:
        raise HTTPException(422, "Prompt is required")
    entries = body.get("entries") if isinstance(body.get("entries"), list) else []
    agent_slug = store.text(body.get("agent_slug"), 60) or "investigator"
    dry_run = bool(body.get("dry_run", True))
    tz_offset = int(body.get("tz_offset") or 0)
    try:
        with db() as conn:
            return harness.run_model_arena(
                conn, prompt=prompt, actor=user["username"], entries=entries,
                agent_slug=agent_slug, dry_run=dry_run, tz_minutes=tz_offset,
            )
    except ai.AIError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc)) from exc


@app.get("/api/v1/harness/skills/{slug}/export")
def harness_skill_export(slug: str, user=User):
    with db() as conn:
        sk = next((s for s in harness.list_skills(conn) if s["slug"] == slug), None)
    if not sk:
        raise HTTPException(404, "Skill not found")
    return {"slug": slug, "markdown": harness.export_skill_md(sk)}


@app.post("/api/v1/harness/skills/import")
def harness_skill_import(body: dict = Body(...), user=Admin):
    try:
        with db() as conn:
            return harness.import_skill_md(conn, str(body.get("markdown") or ""), user["username"])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/v1/harness/memory")
def harness_memory_save(body: dict = Body(...), user=User):
    try:
        with db() as conn:
            return harness.save_memory(conn, body, user["username"])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.delete("/api/v1/harness/memory/{memory_id}")
def harness_memory_delete(memory_id: int, user=User):
    with db() as conn:
        if not harness.delete_memory(conn, memory_id, user["username"]):
            raise HTTPException(404, "Memory not found")
    return {"ok": True}


@app.post("/api/v1/harness/triggers")
def harness_trigger_save(body: dict = Body(...), user=Admin):
    with db() as conn:
        return harness.save_trigger(conn, body, user["username"])


@app.delete("/api/v1/harness/triggers/{trigger_id}")
def harness_trigger_delete(trigger_id: int, user=Admin):
    with db() as conn:
        if not harness.delete_trigger(conn, trigger_id, user["username"]):
            raise HTTPException(404, "Trigger not found")
    return {"ok": True}


@app.post("/api/v1/harness/triggers/{trigger_id}/run")
def harness_trigger_run(trigger_id: int, user=User):
    try:
        with db() as conn:
            return harness.run_trigger(conn, trigger_id, user["username"])
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ai.AIError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc)) from exc


@app.post("/api/v1/harness/pipelines/{slug}/run")
def harness_pipeline_run(slug: str, body: dict = Body(...), user=User):
    prompt = store.text(body.get("prompt"), 4000)
    if not prompt:
        raise HTTPException(422, "Prompt is required")
    tz_offset = int(body.get("tz_offset") or 0)
    try:
        with db() as conn:
            return harness.execute_pipeline(conn, slug, prompt, user["username"], tz_offset)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ai.AIError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc)) from exc


def _job_stream(kind: str, user: dict, factory, label: str = "") -> StreamingResponse:
    """Run long AI work as a background job and stream its events (with keep-alive pings)."""
    job = jobs.start(kind, user["username"], factory, label)
    return StreamingResponse(jobs.sse(job), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/v1/jobs")
def jobs_list(user=User):
    return {"jobs": jobs.active(user)}


@app.get("/api/v1/jobs/{job_id}")
def job_poll(job_id: str, after: int = -1, user=User):
    job = jobs.get(job_id)
    if not jobs.visible(job, user):
        raise HTTPException(404, "Job not found or expired")
    events = job.since(after)
    return {"job": job.public(), "events": events, "done": job.done and (not events or events[-1].get("type") == "job_end")}


@app.get("/api/v1/jobs/{job_id}/stream")
def job_reattach(job_id: str, after: int = -1, user=User):
    job = jobs.get(job_id)
    if not jobs.visible(job, user):
        raise HTTPException(404, "Job not found or expired")
    return StreamingResponse(jobs.sse(job, after), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/api/v1/harness/pipelines/{slug}/run/stream")
def harness_pipeline_run_stream(slug: str, body: dict = Body(...), user=User):
    prompt = store.text(body.get("prompt"), 4000)
    if not prompt:
        raise HTTPException(422, "Prompt is required")
    tz_offset = int(body.get("tz_offset") or 0)

    def gen():
        yield {"type": "phase", "label": f"Running DAG pipeline {slug}…"}
        with db() as conn:
            run = harness.execute_pipeline(conn, slug, prompt, user["username"], tz_offset)
        yield {"type": "final", "run": run, "run_id": run.get("id") if isinstance(run, dict) else ""}

    return _job_stream("pipeline", user, gen, slug)


@app.post("/api/v1/harness/runs/{run_id}/resume/stream")
def harness_run_resume_stream(run_id: str, body: dict = Body(default={}), user=User):
    with db() as conn:
        run = harness.get_run(conn, run_id)
    if not run:
        raise HTTPException(404, "Run not found")
    if run["id"] in jobs.running_refs():
        raise HTTPException(409, "This run is already in progress")
    guidance = str(body.get("guidance") or "")[:2000]

    def gen():
        with db() as conn:
            yield from harness.execute_run_stream(
                conn, prompt=run["prompt"], actor=user["username"], agent_slug=run["agent_slug"], trigger_source="resume",
                resume_from=run, guidance=guidance or "Resumed by analyst; verify current status and conclude.",
            )

    return _job_stream("resume", user, gen, run_id)


@app.post("/api/v1/harness/evals/{scenario_id}/run/stream")
def harness_eval_run_stream(scenario_id: int, user=User):
    def gen():
        with db() as conn:
            yield {"type": "final", "result": harness.run_eval(conn, scenario_id, user["username"])}

    return _job_stream("eval", user, gen, f"scenario {scenario_id}")


# ── Response loop: containment, learned playbooks, approval chains, ticketing ──

@app.get("/api/v1/response")
def response_index(user=User):
    with db() as conn:
        out = respond.summary(conn)
        out["tickets"] = tickets.list_links(conn)
        out["ticketing"] = tickets.public_config(conn) if user["role"] == "admin" else {"providers": tickets.providers(conn)}
        out["servers"] = [s["name"] for s in remote.public_view(conn)["servers"] if s["enabled"]]
        rs = responders.list_responders(conn)
        out["responders"] = rs if user["role"] == "admin" else [{k: r[k] for k in ("id", "kind", "name", "label", "actions", "enabled")} for r in rs]
        out["responder_kinds"] = responders.kinds()
        return out


@app.put("/api/v1/response/config")
def response_config_save(body: dict = Body(...), user=Admin):
    with db() as conn:
        return respond.save_config(conn, body, user["username"])


@app.post("/api/v1/response/containments/{cid}/undo")
def response_undo(cid: int, user=Admin):
    try:
        with db() as conn:
            return respond.undo_now(conn, cid, user["username"])
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.post("/api/v1/response/containments/{cid}/extend")
def response_extend(cid: int, body: dict = Body(...), user=Admin):
    try:
        with db() as conn:
            return respond.extend(conn, cid, int(body.get("hours") or 0), user["username"])
    except (ValueError, TypeError) as exc:
        raise HTTPException(409, str(exc)) from exc


@app.put("/api/v1/response/playbooks/{pid}")
def response_playbook_save(pid: int, body: dict = Body(...), user=Admin):
    try:
        with db() as conn:
            return respond.save_playbook(conn, pid, body, user["username"])
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.delete("/api/v1/response/playbooks/{pid}")
def response_playbook_delete(pid: int, user=Admin):
    with db() as conn:
        if not respond.delete_playbook(conn, pid, user["username"]):
            raise HTTPException(404, "Playbook not found")
    return {"ok": True}


@app.post("/api/v1/response/playbooks/learn/{incident_id}")
def response_playbook_learn(incident_id: int, user=Admin):
    with db() as conn:
        res = respond.learn_from_incident(conn, incident_id, user["username"])
    if not res:
        raise HTTPException(422, "Nothing to learn: no completed response steps were recorded on this incident")
    return res


@app.post("/api/v1/incidents/{incident_id}/playbook/run")
def incident_playbook_run(incident_id: int, body: dict = Body(default={}), user=User):
    try:
        with db() as conn:
            return respond.start_run(conn, incident_id, str(body.get("server") or ""), user["username"])
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.post("/api/v1/response/playbook-runs/{run_id}/cancel")
def playbook_run_cancel(run_id: int, user=User):
    with db() as conn:
        respond.cancel_run(conn, run_id, user["username"])
    return {"ok": True}


@app.put("/api/v1/tickets/config")
def tickets_config_save(body: dict = Body(...), user=Admin):
    with db() as conn:
        return tickets.save_config(conn, body, user["username"])


@app.post("/api/v1/incidents/{incident_id}/ticket")
def incident_ticket_create(incident_id: int, body: dict = Body(...), user=User):
    try:
        with db() as conn:
            return tickets.create(conn, incident_id, str(body.get("provider") or ""), user["username"])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(UPSTREAM_FAILED, f"Ticketing system error: {exc}") from exc


@app.post("/api/v1/tickets/sync")
def tickets_sync_now(user=User):
    with db() as conn:
        return tickets.sync(conn)


@app.post("/api/v1/tickets/webhook")
async def tickets_webhook(request: Request, token: str = ""):
    try:
        payload = await request.json()
    except ValueError:
        raise HTTPException(400, "JSON body required")

    def work():
        with db() as conn:
            return tickets.webhook(conn, token, payload if isinstance(payload, dict) else {})
    try:
        return await run_in_threadpool(work)
    except PermissionError:
        raise HTTPException(403, "Bad webhook token")


# ── Detection-as-code (Sigma / YARA-lite), behaviour baselines, threat-intel feeds ──

@app.get("/api/v1/detect")
def detect_index(user=User):
    with db() as conn:
        return {"rules": sigma.list_rules(conn), "ueba": ueba.summary(conn), "intel": threatintel.summary(conn)}


@app.post("/api/v1/detect/rules/import")
def detect_import(body: dict = Body(...), user=Admin):
    text = str(body.get("text") or "")
    try:
        if not text.strip() and body.get("url"):
            text = sigma.fetch_url(str(body["url"]))
        if not text.strip():
            raise sigma.SigmaError("Paste a Sigma YAML rule (or several), a YARA rule, or give a URL")
        with db() as conn:
            return {"imported": sigma.import_rules(conn, text[:400000], user["username"], bool(body.get("enable", True)))}
    except sigma.SigmaError as exc:
        raise HTTPException(422, str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(UPSTREAM_FAILED, f"Could not fetch the rule: {exc}") from exc


@app.post("/api/v1/detect/rules/backtest")
def detect_backtest(body: dict = Body(...), user=User):
    try:
        with db() as conn:
            fmt = "yara" if str(body.get("text") or "").lstrip().startswith("rule ") else "sigma"
            return sigma.backtest(conn, str(body.get("text") or ""), fmt, body.get("field_map") or {})
    except sigma.SigmaError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.put("/api/v1/detect/rules/{rule_id}")
def detect_rule_update(rule_id: int, body: dict = Body(...), user=Admin):
    with db() as conn:
        if "enabled" in body:
            conn.execute("UPDATE detection_rules SET enabled = ? WHERE id = ?", (1 if body["enabled"] else 0, rule_id))
            audit(conn, user["username"], "detection.toggle", {"id": rule_id, "enabled": bool(body["enabled"])})
        if "field_map" in body:
            try:
                return sigma.set_field_map(conn, rule_id, body["field_map"] or {}, user["username"])
            except sigma.SigmaError as exc:
                raise HTTPException(422, str(exc)) from exc
    return {"ok": True}


@app.post("/api/v1/detect/rules/{rule_id}/adapt")
def detect_rule_adapt(rule_id: int, user=Admin):
    try:
        with db() as conn:
            return sigma.ai_adapt(conn, rule_id, user["username"])
    except sigma.SigmaError as exc:
        raise HTTPException(422, str(exc)) from exc
    except ai.AIError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc)) from exc


@app.delete("/api/v1/detect/rules/{rule_id}")
def detect_rule_delete(rule_id: int, user=Admin):
    with db() as conn:
        conn.execute("DELETE FROM detection_rules WHERE id = ?", (rule_id,))
        audit(conn, user["username"], "detection.delete", {"id": rule_id})
    return {"ok": True}


@app.post("/api/v1/detect/run")
def detect_run_now(user=User):
    with db() as conn:
        return {"sigma": sigma.run_rules(conn), "ueba": ueba.analyse(conn)}


@app.put("/api/v1/ueba/config")
def ueba_config_save(body: dict = Body(...), user=Admin):
    with db() as conn:
        return ueba.save_config(conn, body)


@app.get("/api/v1/ueba/profile/{username}")
def ueba_profile(username: str, user=User):
    with db() as conn:
        return ueba.profile(conn, store.text(username, 120))


@app.post("/api/v1/intel/feeds")
def intel_feed_save(body: dict = Body(...), user=Admin):
    try:
        with db() as conn:
            return threatintel.save_feed(conn, body, user["username"])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.put("/api/v1/intel/feeds/{fid}")
def intel_feed_toggle(fid: int, body: dict = Body(...), user=Admin):
    with db() as conn:
        threatintel.toggle_feed(conn, fid, bool(body.get("enabled")), user["username"])
    return {"ok": True}


@app.delete("/api/v1/intel/feeds/{fid}")
def intel_feed_delete(fid: int, user=Admin):
    with db() as conn:
        if not threatintel.delete_feed(conn, fid, user["username"]):
            raise HTTPException(404, "Feed not found or built-in (built-in feeds can only be turned off)")
    return {"ok": True}


@app.post("/api/v1/intel/feeds/{fid}/sync")
def intel_feed_sync(fid: int, user=Admin):
    def work():
        with db() as conn:
            return threatintel.sync_feed(conn, fid, user["username"])
    return _job_stream("intel-sync", user, lambda: iter([{"type": "final", "result": work()}]), f"feed {fid}")


@app.get("/api/v1/intel/ip/{ip}")
def intel_ip(ip: str, user=User):
    with db() as conn:
        return {"ip": ip, "matches": threatintel.ip_report(conn, store.text(ip, 64))}


# ── Analyst experience: plain-English queries, shift handover, on-call ──

@app.post("/api/v1/events/translate")
def events_translate(body: dict = Body(...), user=User):
    try:
        with db() as conn:
            return nlquery.translate(conn, str(body.get("question") or ""), user["username"], bool(body.get("use_ai", True)))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/api/v1/handover")
def handover_get(hours: int = 0, user=User):
    with db() as conn:
        cfg = handover.config(conn)
        return {"config": cfg, **handover.build(conn, store.clamp(hours or cfg["window_hours"], 1, 72, 12))}


@app.post("/api/v1/handover/narrate/stream")
def handover_narrate(body: dict = Body(default={}), user=User):
    hours = store.clamp(body.get("hours"), 1, 72, 12)

    def gen():
        with db() as conn:
            data = handover.build(conn, hours)
            yield {"type": "final", "text": handover.narrate(conn, data, user["username"])}

    return _job_stream("handover", user, gen)


@app.post("/api/v1/handover/post")
def handover_post(body: dict = Body(default={}), user=User):
    with db() as conn:
        return handover.post(conn, store.clamp(body.get("hours"), 1, 72, 12), user["username"], bool(body.get("ai", False)))


@app.put("/api/v1/handover/config")
def handover_config_save(body: dict = Body(...), user=Admin):
    with db() as conn:
        return handover.save_config(conn, body)


@app.get("/api/v1/oncall")
def oncall_view(user=User):
    with db() as conn:
        store.expire_approvals(conn)
        remote.expire(conn)
        approvals = [dict(r) for r in conn.execute(
            "SELECT p.*, i.title AS incident_title, i.severity AS incident_severity FROM approvals p LEFT JOIN incidents i ON i.id = p.incident_id "
            "WHERE p.status = 'pending' ORDER BY p.id DESC LIMIT 50").fetchall()]
        commands = remote.history(conn, 50, "pending") if user["role"] == "admin" else []
        incidents = [dict(r) for r in conn.execute(
            "SELECT id, title, severity, status, source_ip, last_seen, assignee, ai_verdict, ai_reason, due_at FROM incidents "
            "WHERE status IN ('open','investigating') AND severity >= 7 AND demo = 0 ORDER BY severity DESC, last_seen DESC LIMIT 25").fetchall()]
        contain = [c for c in respond.list_containments(conn, include_ended=False)]
        servers = [s["name"] for s in remote.public_view(conn)["servers"] if s["enabled"] and s["allow_changes"]]
        return {"approvals": approvals, "commands": commands, "incidents": incidents, "containments": contain,
                "servers": servers, "response": respond.config(conn), "is_admin": user["role"] == "admin"}


# ── AI SOC Council ──

@app.get("/api/v1/council")
def council_index(user=User):
    with db() as conn:
        return council.summary(conn)


@app.get("/api/v1/council/sessions/{session_id}")
def council_session_detail(session_id: str, user=User):
    with db() as conn:
        s = council.get_session(conn, session_id)
    if not s:
        raise HTTPException(404, "Council session not found")
    return s


@app.put("/api/v1/council/members/{slug}")
def council_member_update(slug: str, body: dict = Body(...), user=User):
    try:
        with db() as conn:
            return council.save_member(conn, slug, body)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/v1/council/sessions/stream")
def council_session_stream(body: dict = Body(...), user=User):
    task = store.text(body.get("task"), 3000)
    if not task:
        raise HTTPException(422, "Task is required")
    mode = str(body.get("mode") or "auto")
    routing_mode = str(body.get("routing_mode") or "council_decides")
    member_slugs = body.get("member_slugs") if isinstance(body.get("member_slugs"), list) else None
    enable_swarm = bool(body.get("enable_swarm", False))
    swarm_workers = max(2, min(4, int(body.get("swarm_workers") or 2)))
    allow_subagents = bool(body.get("allow_subagents", True))
    enable_loop = bool(body.get("enable_loop", False))
    max_loop_rounds = max(1, min(3, int(body.get("max_loop_rounds") or 2)))
    enable_voting = bool(body.get("enable_voting", True))
    dry_run = bool(body.get("dry_run", False))
    tz_offset = int(body.get("tz_offset") or 0)

    def gen():
        with db() as conn:
            yield from council.run_council_stream(
                conn,
                task=task,
                actor=user["username"],
                mode=mode,
                routing_mode=routing_mode,
                member_slugs=member_slugs,
                enable_swarm=enable_swarm,
                swarm_workers=swarm_workers,
                allow_subagents=allow_subagents,
                enable_loop=enable_loop,
                max_loop_rounds=max_loop_rounds,
                enable_voting=enable_voting,
                dry_run=dry_run,
                tz_minutes=tz_offset,
            )

    return _job_stream("council", user, gen)


@app.post("/api/v1/council/sessions/{session_id}/execute/stream")
def council_session_execute_stream(session_id: str, body: dict = Body(default={}), user=User):
    plan_override = body.get("plan") if isinstance(body.get("plan"), dict) else None
    tz_offset = int(body.get("tz_offset") or 0)

    def gen():
        with db() as conn:
            yield from council.execute_saved_plan_stream(
                conn,
                session_id,
                actor=user["username"],
                plan_override=plan_override,
                tz_minutes=tz_offset,
            )

    return _job_stream("saved_plan", user, gen)


@app.post("/api/v1/council/sessions/{session_id}/interject")
def council_session_interject(session_id: str, body: dict = Body(...), user=User):
    try:
        return council.interject(session_id, str(body.get("text") or ""), user["username"])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/v1/council/sessions/{session_id}/promote")
def council_session_promote(session_id: str, user=User):
    try:
        with db() as conn:
            return council.promote_session_to_incident(conn, session_id, user["username"])
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/v1/council/sessions/{session_id}/export")
def council_session_export(session_id: str, user=User):
    try:
        with db() as conn:
            return council.export_session_pack(conn, session_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


# ── SOC Studio: MITRE, Detection Rules, IOC Watchlist, Attack Graph, GeoIP Map, War Room, ChatOps, Compliance & LLM Ops ──

@app.get("/api/v1/studio/detections")
def studio_detections(user=User):
    with db() as conn:
        return {
            "mitre": soc_studio.mitre_heatmap(conn),
            "rules": soc_studio.list_detection_rules(conn),
            "iocs": soc_studio.list_iocs(conn),
            "incidents": [dict(r) for r in conn.execute("SELECT id, title, severity FROM incidents ORDER BY id DESC LIMIT 30").fetchall()],
        }


@app.post("/api/v1/studio/rules/generate")
def studio_rule_generate(body: dict = Body(...), user=User):
    try:
        with db() as conn:
            return soc_studio.generate_detection_rule(
                conn,
                prompt=str(body.get("prompt") or ""),
                fmt=str(body.get("format") or "sigma"),
                incident_id=int(body["incident_id"]) if body.get("incident_id") else None,
                actor=user["username"],
            )
    except ai.AIError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc)) from exc


@app.post("/api/v1/studio/rules/test")
def studio_rule_test(body: dict = Body(...), user=User):
    with db() as conn:
        return soc_studio.test_detection_rule(conn, str(body.get("rule_body") or ""))


@app.post("/api/v1/studio/rules")
def studio_rule_save(body: dict = Body(...), user=User):
    try:
        with db() as conn:
            return soc_studio.save_detection_rule(conn, body, user["username"])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.delete("/api/v1/studio/rules/{rule_id}")
def studio_rule_delete(rule_id: int, user=User):
    with db() as conn:
        conn.execute("DELETE FROM detection_rules WHERE id = ?", (rule_id,))
        conn.commit()
    return {"ok": True}


@app.post("/api/v1/studio/iocs")
def studio_ioc_save(body: dict = Body(...), user=User):
    try:
        with db() as conn:
            return soc_studio.save_ioc(conn, body, user["username"])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.delete("/api/v1/studio/iocs/{ioc_id}")
def studio_ioc_delete(ioc_id: int, user=User):
    with db() as conn:
        conn.execute("DELETE FROM ioc_watchlist WHERE id = ?", (ioc_id,))
        conn.commit()
    return {"ok": True}


@app.post("/api/v1/studio/iocs/sync")
def studio_ioc_sync(user=User):
    with db() as conn:
        return soc_studio.sync_public_threat_feeds(conn, user["username"])


@app.get("/api/v1/studio/threat-map")
def studio_threat_map(user=User):
    with db() as conn:
        return {
            "graph": soc_studio.attack_graph(conn),
            "geo": soc_studio.geoip_attacks(conn),
            "open_incidents": [dict(r) for r in conn.execute("SELECT id, title, severity, status, source_ip, ai_technique FROM incidents WHERE status != 'false_positive' ORDER BY severity DESC, id DESC LIMIT 20").fetchall()],
        }


@app.get("/api/v1/studio/war-room/{incident_id}")
def studio_war_room(incident_id: int, user=User):
    try:
        with db() as conn:
            return soc_studio.war_room(conn, incident_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.post("/api/v1/studio/war-room/{incident_id}/ticket")
def studio_war_room_ticket(incident_id: int, body: dict = Body(...), user=User):
    try:
        with db() as conn:
            return soc_studio.create_external_ticket(
                conn,
                incident_id=incident_id,
                provider=str(body.get("provider") or "github"),
                target=str(body.get("target") or ""),
                token=str(body.get("token") or ""),
                actor=user["username"],
            )
    except Exception as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/api/v1/studio/ops")
def studio_ops(user=User):
    with db() as conn:
        return {
            "compliance": soc_studio.compliance_posture(conn),
            "leaderboard": soc_studio.model_leaderboard(conn),
            "provider_health": soc_studio.provider_health_report(conn),
            "chatops": soc_studio.list_chatops(conn),
            "council_schedules": soc_studio.list_council_schedules(conn),
        }


@app.post("/api/v1/studio/chatops")
def studio_chatops_save(body: dict = Body(...), user=Admin):
    try:
        with db() as conn:
            return soc_studio.save_chatops(conn, body)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/v1/studio/chatops/{wid}/test")
def studio_chatops_test(wid: int, user=Admin):
    with db() as conn:
        return soc_studio.send_chatops_notification(
            conn, event_type="test", title="Test Notification",
            body="CERBERUS ChatOps webhook is connected and ready for SOC alerts & Council verdicts.",
            severity=5, webhook_id=wid,
        )


@app.delete("/api/v1/studio/chatops/{wid}")
def studio_chatops_delete(wid: int, user=Admin):
    with db() as conn:
        conn.execute("DELETE FROM chatops_webhooks WHERE id = ?", (wid,))
        conn.commit()
    return {"ok": True}


@app.post("/api/v1/studio/council-schedules")
def studio_council_sched_save(body: dict = Body(...), user=Admin):
    try:
        with db() as conn:
            return soc_studio.save_council_schedule(conn, body)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/v1/studio/council-schedules/{sid}/toggle")
def studio_council_sched_toggle(sid: int, body: dict = Body(...), user=Admin):
    with db() as conn:
        conn.execute("UPDATE council_schedules SET enabled = ? WHERE id = ?", (1 if body.get("enabled") else 0, sid))
        conn.commit()
    return {"ok": True}


@app.delete("/api/v1/studio/council-schedules/{sid}")
def studio_council_sched_delete(sid: int, user=Admin):
    with db() as conn:
        conn.execute("DELETE FROM council_schedules WHERE id = ?", (sid,))
        conn.commit()
    return {"ok": True}


# ── AEGIS: adversarial-AI defense ──

@app.get("/api/v1/aegis")
def aegis_summary(user=User):
    with db() as conn:
        return aegis.summary(conn)


@app.put("/api/v1/aegis/config")
def aegis_config_save(body: dict = Body(...), user=Admin):
    with db() as conn:
        return aegis.save_config(conn, body, user["username"])


@app.post("/api/v1/aegis/scan")
def aegis_scan_text(body: dict = Body(...), user=User):
    text = str(body.get("text") or "")[:60000]
    if not text.strip():
        raise HTTPException(422, "Paste some text to scan")
    with db() as conn:
        cfg = aegis.config(conn)
        if body.get("judge"):
            cfg = {**cfg, "llm_judge": True, "judge_min": 0}
        return aegis.assess(conn, text, cfg)


@app.post("/api/v1/aegis/adversaries/scan")
def aegis_adversaries_scan(body: dict = Body(default={}), user=User):
    with db() as conn:
        return {"adversaries": aegis.scan_adversaries(conn, hours=store.clamp(body.get("hours"), 1, 168, 24))}


@app.get("/api/v1/aegis/adversaries/{ip}")
def aegis_adversary_detail(ip: str, user=User):
    with db() as conn:
        return aegis.score_ip(conn, store.text(ip, 64), 72)


@app.post("/api/v1/aegis/findings/{finding_id}")
def aegis_finding_status(finding_id: int, body: dict = Body(...), user=User):
    with db() as conn:
        if not aegis.set_finding_status(conn, finding_id, str(body.get("status") or ""), user["username"]):
            raise HTTPException(404, "Finding not found or invalid status")
    return {"ok": True}


@app.post("/api/v1/aegis/traps")
def aegis_trap_create(body: dict = Body(...), user=Admin):
    try:
        with db() as conn:
            return aegis.create_trap(conn, body, user["username"])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.put("/api/v1/aegis/traps/{trap_id}")
def aegis_trap_toggle(trap_id: int, body: dict = Body(...), user=Admin):
    with db() as conn:
        if not aegis.set_trap(conn, trap_id, bool(body.get("enabled")), user["username"]):
            raise HTTPException(404, "Trap not found")
    return {"ok": True}


@app.delete("/api/v1/aegis/traps/{trap_id}")
def aegis_trap_delete(trap_id: int, user=Admin):
    with db() as conn:
        if not aegis.set_trap(conn, trap_id, None, user["username"], delete=True):
            raise HTTPException(404, "Trap not found")
    return {"ok": True}


@app.post("/api/v1/aegis/redteam")
def aegis_redteam_run(body: dict = Body(default={}), user=User):
    try:
        with db() as conn:
            return aegis.run_redteam(conn, user["username"], count=store.clamp(body.get("count"), 4, 80, 24),
                                     use_llm=bool(body.get("use_llm")), live=store.clamp(body.get("live"), 0, 5, 0))
    except ai.AIError as exc:
        raise HTTPException(UPSTREAM_FAILED, str(exc)) from exc


@app.post("/api/v1/aegis/redteam/{redteam_id}/promote")
def aegis_redteam_promote(redteam_id: int, user=Admin):
    try:
        with db() as conn:
            return {"created": aegis.promote_misses(conn, redteam_id, user["username"])}
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/v1/aegis/live")
def aegis_live(user=User):
    with db() as conn:
        return counter.summary(conn)


@app.get("/api/v1/aegis/defence-map")
def aegis_defence_map(hours: int = 24, user=User):
    with db() as conn:
        return counter.defence_map(conn, store.clamp(hours, 1, 720, 24))


@app.get("/api/v1/aegis/families")
def aegis_families(user=User):
    with db() as conn:
        return {"families": counter.families(conn)}


@app.post("/api/v1/aegis/families/scan")
def aegis_families_scan(user=User):
    with db() as conn:
        aegis.scan_adversaries(conn, hours=24)
        out = counter.cluster(conn)
        engaged = counter.engage(conn)
        return {"families": out, "engaged": engaged}


@app.get("/api/v1/aegis/adversary-path/{ip}")
def aegis_adversary_path(ip: str, user=User):
    with db() as conn:
        return counter.attack_path(conn, store.text(ip, 64))


@app.get("/api/v1/aegis/scoreboard")
def aegis_scoreboard(user=User):
    with db() as conn:
        return counter.scoreboard(conn)


@app.post("/api/v1/aegis/classifier/train")
def aegis_classifier_train(user=Admin):
    with db() as conn:
        return counter.train(conn)


@app.get("/api/v1/aegis/agents")
def aegis_agents(user=User):
    with db() as conn:
        return {"agents": counter.agent_health(conn), "breaker": counter.breaker(conn)}


@app.post("/api/v1/aegis/breaker/reset")
def aegis_breaker_reset(user=Admin):
    with db() as conn:
        return counter.reset_breaker(conn, user["username"])


@app.get("/api/v1/aegis/integrity")
def aegis_integrity(user=User):
    with db() as conn:
        return {"pins": integrity.list_pins(conn), "audit_chain": integrity.verify_audit_chain(conn, raise_finding=False)}


@app.post("/api/v1/aegis/integrity/verify")
def aegis_integrity_verify(user=Admin):
    with db() as conn:
        return integrity.verify_all(conn)


@app.post("/api/v1/aegis/integrity/approve")
def aegis_integrity_approve(body: dict = Body(...), user=Admin):
    with db() as conn:
        if not integrity.approve(conn, str(body.get("kind") or ""), str(body.get("ref") or ""), user["username"]):
            raise HTTPException(404, "Item not found")
    return {"ok": True}


@app.get("/api/v1/audit/verify")
def audit_verify(user=Admin):
    with db() as conn:
        return integrity.verify_audit_chain(conn)


# ── Response connectors (EDR, identity, cloud) ──

@app.post("/api/v1/responders")
def responder_save(body: dict = Body(...), user=Admin):
    try:
        with db() as conn:
            return responders.save(conn, body, user["username"])
    except responders.ResponderError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.delete("/api/v1/responders/{rid}")
def responder_delete(rid: int, user=Admin):
    with db() as conn:
        if not responders.delete(conn, rid, user["username"]):
            raise HTTPException(404, "Connector not found")
    return {"ok": True}


@app.post("/api/v1/responders/{rid}/test")
def responder_test(rid: int, user=Admin):
    try:
        with db() as conn:
            return responders.test(conn, rid, user["username"])
    except responders.ResponderError as exc:
        raise HTTPException(404, str(exc)) from exc


# ── AI quality, past cases, budget, hunts ──

@app.get("/api/v1/ai/quality")
def ai_quality(days: int = 90, system: bool = False, user=User):
    with db() as conn:
        out = aiquality.metrics(conn, store.clamp(days, 7, 365, 90), system)
        out["providers"] = [{"id": r["id"], "name": r["name"], "model": r["model"], "is_active": bool(r["is_active"])}
                            for r in conn.execute("SELECT id, name, model, is_active FROM ai_providers ORDER BY is_active DESC, name").fetchall()]
        return out


@app.put("/api/v1/ai/quality/config")
def ai_quality_config(body: dict = Body(...), user=Admin):
    with db() as conn:
        return aiquality.save_config(conn, body, user["username"])


@app.post("/api/v1/ai/quality/benchmark/stream")
def ai_quality_benchmark(body: dict = Body(...), user=Admin):
    with db() as conn:
        pid = body.get("provider_id")
        provider = _provider_or_404(conn, int(pid)) if pid else ai.active_provider(conn)
        if not provider:
            raise HTTPException(409, "No AI provider is active")
        model = str(body.get("model") or "").strip()
        if model:
            provider = {**provider, "model": model[:120]}
    n = store.clamp(body.get("n"), 1, 200, 20)
    return _job_stream("benchmark", user, lambda: aiquality.run_benchmark(provider, n, user["username"]), f"{provider['name']} / {provider['model']}")


@app.get("/api/v1/ai/quality/benchmarks/{run_id}")
def ai_quality_bench_results(run_id: int, user=User):
    with db() as conn:
        return {"results": aiquality.bench_results(conn, run_id)}


@app.get("/api/v1/incidents/{incident_id}/similar")
def incident_similar(incident_id: int, user=User):
    with db() as conn:
        inc = store.get_incident(conn, incident_id)
        if not inc:
            raise HTTPException(404, "Incident not found")
        return {"similar": casebase.similar(conn, incident=inc, k=5, exclude_id=incident_id)}


@app.get("/api/v1/ai/budget")
def ai_budget(user=User):
    with db() as conn:
        return ai.budget_status(conn)


@app.put("/api/v1/ai/budget")
def ai_budget_save(body: dict = Body(...), user=Admin):
    with db() as conn:
        ai.save_budget_config(conn, body, user["username"])
        return ai.budget_status(conn)


@app.get("/api/v1/hunts")
def hunts_index(user=User):
    with db() as conn:
        return hunts.summary(conn)


@app.put("/api/v1/hunts/config")
def hunts_config(body: dict = Body(...), user=Admin):
    with db() as conn:
        return hunts.save_config(conn, body, user["username"])


@app.post("/api/v1/hunts/run/stream")
def hunts_run(body: dict = Body(default={}), user=Admin):
    custom = str(body.get("hypothesis") or "")[:1000]
    n = store.clamp(body.get("n"), 1, 6, 1)
    return _job_stream("hunt", user, lambda: iter([{"type": "final", "result": hunts.run_batch(user["username"], n, custom)}]),
                       custom[:60] or f"{n} hunt(s)")


@app.post("/api/v1/hunts/retro")
def hunts_retro(user=Admin):
    with db() as conn:
        return hunts.retro_hunt(conn)


@app.get("/api/v1/reliability/config")
def reliability_config_get(user=Admin):
    with db() as conn:
        return reliability.config(conn)


@app.put("/api/v1/reliability/config")
def reliability_config_put(body: dict = Body(...), user=Admin):
    with db() as conn:
        return reliability.save_config(conn, body, user["username"])


app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")


@app.get("/")
def index():
    return FileResponse(WEB_DIR / "index.html", headers={"Cache-Control": "no-cache"})
