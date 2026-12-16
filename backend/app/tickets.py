"""Two-way ticketing: Jira, ServiceNow and GitHub Issues.

* Create a ticket from an incident with stored, encrypted credentials.
* Every 5 minutes, open tickets are polled; when one is closed or resolved externally, CERBERUS
  records it on the incident and (if enabled) resolves the incident.
* Providers can also push changes instantly to ``/api/v1/tickets/webhook?token=…``.
* When an incident is resolved in CERBERUS, the linked tickets get a comment and (if enabled) are closed.
"""
from __future__ import annotations

import json
import secrets
import time

import httpx

from .db import DATA_DIR, audit, db, get_setting, now, set_setting
from .secrets_store import decrypt, encrypt

SECRET_KEYS = ("jira_token", "snow_password", "github_token")
DEFAULTS = {
    "jira_url": "", "jira_email": "", "jira_token": "", "jira_project": "", "jira_issue_type": "Task",
    "snow_url": "", "snow_user": "", "snow_password": "",
    "github_repo": "", "github_token": "",
    "close_incident_on_ticket_close": True,
    "close_ticket_on_incident_resolve": True,
    "webhook_token": "",
}
MIGRATIONS = {"external_status": "TEXT NOT NULL DEFAULT ''", "last_synced_at": "TEXT NOT NULL DEFAULT ''", "sync_error": "TEXT NOT NULL DEFAULT ''"}


def migrate(conn) -> None:
    have = {r["name"] for r in conn.execute("PRAGMA table_info(ticket_links)")}
    for col, decl in MIGRATIONS.items():
        if col not in have:
            conn.execute(f"ALTER TABLE ticket_links ADD COLUMN {col} {decl}")


def _raw(conn) -> dict:
    try:
        saved = json.loads(get_setting(conn, "ticketing", "{}") or "{}")
    except ValueError:
        saved = {}
    cfg = {**DEFAULTS, **{k: v for k, v in saved.items() if k in DEFAULTS}}
    if not cfg["webhook_token"]:
        cfg["webhook_token"] = secrets.token_urlsafe(24)
        set_setting(conn, "ticketing", json.dumps(cfg))
    return cfg


def config(conn, reveal: bool = False) -> dict:
    cfg = _raw(conn)
    for k in SECRET_KEYS:
        if reveal:
            cfg[k] = decrypt(cfg[k], DATA_DIR) if cfg[k] else ""
        else:
            cfg[f"has_{k}"] = bool(cfg[k])
            cfg[k] = ""
    return cfg


def public_config(conn) -> dict:
    cfg = config(conn)
    cfg["providers"] = providers(conn)
    return cfg


def save_config(conn, data: dict, actor: str) -> dict:
    cfg = _raw(conn)
    for k, d in DEFAULTS.items():
        if k not in data or k == "webhook_token":
            continue
        v = data[k]
        if isinstance(d, bool):
            cfg[k] = bool(v)
        elif k in SECRET_KEYS:
            if v:  # blank means "keep the saved secret"
                cfg[k] = encrypt(str(v).strip(), DATA_DIR)
        else:
            cfg[k] = str(v or "").strip().rstrip("/")[:300]
    if data.get("rotate_webhook_token"):
        cfg["webhook_token"] = secrets.token_urlsafe(24)
    set_setting(conn, "ticketing", json.dumps(cfg))
    audit(conn, actor, "tickets.config", {k: cfg[k] for k in cfg if k not in SECRET_KEYS and k != "webhook_token"})
    return public_config(conn)


def providers(conn) -> list[str]:
    c = config(conn, reveal=True)
    out = []
    if c["jira_url"] and c["jira_email"] and c["jira_token"] and c["jira_project"]:
        out.append("jira")
    if c["snow_url"] and c["snow_user"] and c["snow_password"]:
        out.append("servicenow")
    if c["github_repo"] and c["github_token"]:
        out.append("github")
    return out


def _client() -> httpx.Client:
    return httpx.Client(timeout=12.0)


def _incident(conn, incident_id: int):
    row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not row:
        raise ValueError("Incident not found")
    return row


def create(conn, incident_id: int, provider: str, actor: str) -> dict:
    c = config(conn, reveal=True)
    if provider not in providers(conn):
        raise ValueError(f"{provider} is not configured (Response › Ticketing)")
    inc = _incident(conn, incident_id)
    ref = f"INC-{incident_id:04d}"
    title = f"[CERBERUS {ref}] {inc['title']}"[:240]
    body = (f"Severity: {inc['severity']}/10\nSource IP: {inc['source_ip'] or '-'}\nStatus in CERBERUS: {inc['status']}\n\n"
            f"{(inc['summary'] or '')[:6000]}")
    with _client() as h:
        if provider == "jira":
            r = h.post(f"{c['jira_url']}/rest/api/2/issue", auth=(c["jira_email"], c["jira_token"]),
                       json={"fields": {"project": {"key": c["jira_project"]}, "summary": title, "description": body,
                                        "issuetype": {"name": c["jira_issue_type"] or "Task"}, "labels": ["cerberus", "security"]}})
            r.raise_for_status()
            key = r.json()["key"]
            url = f"{c['jira_url']}/browse/{key}"
        elif provider == "servicenow":
            r = h.post(f"{c['snow_url']}/api/now/table/incident", auth=(c["snow_user"], c["snow_password"]),
                       headers={"Accept": "application/json"},
                       json={"short_description": title, "description": body, "urgency": "1" if inc["severity"] >= 8 else "2",
                             "correlation_id": ref, "correlation_display": "CERBERUS"})
            r.raise_for_status()
            res = r.json()["result"]
            key = f"{res['number']}|{res['sys_id']}"
            url = f"{c['snow_url']}/nav_to.do?uri=incident.do?sys_id={res['sys_id']}"
        else:
            r = h.post(f"https://api.github.com/repos/{c['github_repo']}/issues",
                       headers={"Authorization": f"Bearer {c['github_token']}", "Accept": "application/vnd.github+json"},
                       json={"title": title, "body": body, "labels": ["security", "cerberus"]})
            r.raise_for_status()
            key = f"#{r.json()['number']}"
            url = r.json().get("html_url", "")
    cur = conn.execute("INSERT INTO ticket_links (incident_id, provider, external_key, external_url, status, external_status, created_by, created_at, last_synced_at) "
                       "VALUES (?, ?, ?, ?, 'open', 'open', ?, ?, ?)", (incident_id, provider, key, url, actor, now(), now()))
    from . import triage
    triage._note(conn, incident_id, "action", actor, f"Opened {provider} ticket [{key.split('|')[0]}]({url}). Status changes sync back automatically.")
    audit(conn, actor, "tickets.create", {"incident_id": incident_id, "provider": provider, "key": key})
    return dict(conn.execute("SELECT * FROM ticket_links WHERE id = ?", (cur.lastrowid,)).fetchone())


def _remote_state(c: dict, link) -> tuple[str, bool]:
    """Return (external status text, closed?)."""
    with _client() as h:
        if link["provider"] == "jira":
            r = h.get(f"{c['jira_url']}/rest/api/2/issue/{link['external_key']}?fields=status", auth=(c["jira_email"], c["jira_token"]))
            r.raise_for_status()
            st = r.json()["fields"]["status"]
            return st.get("name", ""), (st.get("statusCategory") or {}).get("key") == "done"
        if link["provider"] == "servicenow":
            sys_id = link["external_key"].split("|")[-1]
            r = h.get(f"{c['snow_url']}/api/now/table/incident/{sys_id}?sysparm_fields=state,incident_state",
                      auth=(c["snow_user"], c["snow_password"]), headers={"Accept": "application/json"})
            r.raise_for_status()
            state = str(r.json()["result"].get("state") or r.json()["result"].get("incident_state") or "")
            names = {"1": "New", "2": "In Progress", "3": "On Hold", "6": "Resolved", "7": "Closed", "8": "Canceled"}
            return names.get(state, state), state in ("6", "7", "8")
        if link["provider"] == "github":
            num = link["external_key"].lstrip("#")
            r = h.get(f"https://api.github.com/repos/{c['github_repo']}/issues/{num}",
                      headers={"Authorization": f"Bearer {c['github_token']}", "Accept": "application/vnd.github+json"})
            r.raise_for_status()
            j = r.json()
            return j.get("state", ""), j.get("state") == "closed"
    return "", False


def apply_external(conn, link, ext_status: str, closed: bool, via: str) -> bool:
    """Record an external status change; resolve the incident if the ticket closed."""
    changed = ext_status and ext_status != (link["external_status"] or "")
    conn.execute("UPDATE ticket_links SET external_status = ?, last_synced_at = ?, sync_error = '', status = ? WHERE id = ?",
                 (ext_status or link["external_status"], now(), "closed" if closed else "open", link["id"]))
    if not changed:
        return False
    from . import triage
    triage._note(conn, link["incident_id"], "status", f"{link['provider']} ({via})",
                 f"Ticket {link['external_key'].split('|')[0]} is now **{ext_status}**.")
    if closed and config(conn)["close_incident_on_ticket_close"]:
        inc = conn.execute("SELECT status FROM incidents WHERE id = ?", (link["incident_id"],)).fetchone()
        if inc and inc["status"] not in ("resolved", "false_positive"):
            triage.set_status(conn, link["incident_id"], "resolved", f"Closed in {link['provider']} ({link['external_key'].split('|')[0]})",
                              f"{link['provider']}-sync")
    return True


def sync(conn) -> dict:
    c = config(conn, reveal=True)
    configured = set(providers(conn))
    done, errors = 0, 0
    for link in conn.execute("SELECT * FROM ticket_links WHERE status != 'closed' AND provider IN ('jira','servicenow','github')").fetchall():
        if link["provider"] not in configured:
            continue
        try:
            st, closed = _remote_state(c, link)
            if apply_external(conn, link, st, closed, "sync"):
                done += 1
        except Exception as exc:  # noqa: BLE001
            errors += 1
            conn.execute("UPDATE ticket_links SET sync_error = ?, last_synced_at = ? WHERE id = ?", (str(exc)[:300], now(), link["id"]))
    return {"changed": done, "errors": errors}


def webhook(conn, token: str, payload: dict) -> dict:
    if not token or not secrets.compare_digest(token, _raw(conn)["webhook_token"]):
        raise PermissionError("bad token")
    key, status, closed, provider = "", "", False, ""
    if isinstance(payload.get("issue"), dict) and "fields" in payload["issue"]:  # Jira
        provider = "jira"
        key = payload["issue"].get("key", "")
        st = payload["issue"]["fields"].get("status") or {}
        status, closed = st.get("name", ""), (st.get("statusCategory") or {}).get("key") == "done"
    elif isinstance(payload.get("issue"), dict) and "number" in payload["issue"]:  # GitHub
        provider = "github"
        key = f"#{payload['issue']['number']}"
        status = payload["issue"].get("state", "")
        closed = status == "closed"
    elif payload.get("sys_id") or payload.get("number"):  # ServiceNow business rule / flow
        provider = "servicenow"
        key = str(payload.get("sys_id") or payload.get("number"))
        state = str(payload.get("state") or "")
        status = {"6": "Resolved", "7": "Closed", "8": "Canceled"}.get(state, payload.get("state_display") or state)
        closed = state in ("6", "7", "8") or str(status).lower() in ("resolved", "closed", "canceled")
    if not key:
        return {"ok": False, "matched": 0}
    rows = conn.execute("SELECT * FROM ticket_links WHERE provider = ? AND (external_key = ? OR external_key LIKE ? OR external_key LIKE ?)",
                        (provider, key, f"{key}|%", f"%|{key}")).fetchall()
    for link in rows:
        apply_external(conn, link, status, closed, "webhook")
    return {"ok": True, "matched": len(rows)}


def on_incident_resolved(conn, incident_id: int, actor: str) -> None:
    c = config(conn, reveal=True)
    if not c["close_ticket_on_incident_resolve"]:
        return
    inc = conn.execute("SELECT close_reason FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    note = f"Resolved in CERBERUS by {actor}." + (f" Reason: {inc['close_reason']}" if inc and inc["close_reason"] else "")
    for link in conn.execute("SELECT * FROM ticket_links WHERE incident_id = ? AND status != 'closed'", (incident_id,)).fetchall():
        try:
            with _client() as h:
                if link["provider"] == "github" and "github" in providers(conn):
                    num = link["external_key"].lstrip("#")
                    hdr = {"Authorization": f"Bearer {c['github_token']}", "Accept": "application/vnd.github+json"}
                    h.post(f"https://api.github.com/repos/{c['github_repo']}/issues/{num}/comments", headers=hdr, json={"body": note}).raise_for_status()
                    h.patch(f"https://api.github.com/repos/{c['github_repo']}/issues/{num}", headers=hdr, json={"state": "closed"}).raise_for_status()
                elif link["provider"] == "jira" and "jira" in providers(conn):
                    auth = (c["jira_email"], c["jira_token"])
                    base = f"{c['jira_url']}/rest/api/2/issue/{link['external_key']}"
                    h.post(f"{base}/comment", auth=auth, json={"body": note}).raise_for_status()
                    tr = h.get(f"{base}/transitions", auth=auth).json().get("transitions", [])
                    done = next((t for t in tr if (t.get("to", {}).get("statusCategory") or {}).get("key") == "done"), None)
                    if done:
                        h.post(f"{base}/transitions", auth=auth, json={"transition": {"id": done["id"]}}).raise_for_status()
                elif link["provider"] == "servicenow" and "servicenow" in providers(conn):
                    sys_id = link["external_key"].split("|")[-1]
                    h.patch(f"{c['snow_url']}/api/now/table/incident/{sys_id}", auth=(c["snow_user"], c["snow_password"]),
                            headers={"Accept": "application/json"},
                            json={"state": "6", "close_code": "Solved (Permanently)", "close_notes": note, "work_notes": note}).raise_for_status()
                else:
                    continue
            conn.execute("UPDATE ticket_links SET status = 'closed', external_status = 'closed by CERBERUS', last_synced_at = ? WHERE id = ?", (now(), link["id"]))
        except Exception as exc:  # noqa: BLE001
            conn.execute("UPDATE ticket_links SET sync_error = ? WHERE id = ?", (f"Close failed: {exc}"[:300], link["id"]))


def list_links(conn, incident_id: int | None = None) -> list[dict]:
    q = "SELECT t.*, i.title AS incident_title FROM ticket_links t LEFT JOIN incidents i ON i.id = t.incident_id"
    args: tuple = ()
    if incident_id:
        q += " WHERE t.incident_id = ?"
        args = (incident_id,)
    return [dict(r) for r in conn.execute(q + " ORDER BY t.id DESC LIMIT 200", args).fetchall()]


_LAST = {"t": 0.0}


def tick() -> None:
    if time.monotonic() - _LAST["t"] < 300:
        return
    _LAST["t"] = time.monotonic()
    with db() as conn:
        if providers(conn):
            sync(conn)
