"""Response connectors: containment beyond the server firewall.

Each connector carries out one kind of containment through the vendor's API and returns what is
needed to undo it, so it plugs into the same containment lifecycle as SSH firewall blocks (time
limit, automatic rollback, review, one-click undo):

* CrowdStrike Falcon      isolate_host    (network containment / lift containment)
* Microsoft Defender      isolate_host    (isolate / unisolate machine)
* Microsoft Entra ID      disable_account (accountEnabled false, optional sign-in revocation)
* Okta                    disable_account (suspend / unsuspend, optional session clear)
* AWS                     block_ip        (network ACL deny entry)  and
                          isolate_host    (swap an EC2 instance's security groups for a quarantine group)

Nothing here runs on its own: a connector action is only executed after an admin approves it.
Secrets are encrypted at rest with the same key as every other credential.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from .db import DATA_DIR, audit, now
from .secrets_store import decrypt, encrypt

SCHEMA = """
CREATE TABLE IF NOT EXISTS responders (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    last_test TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT ''
);
"""
TIMEOUT = 25

KINDS = {
    "crowdstrike": {"label": "CrowdStrike Falcon", "actions": ["isolate_host"],
                    "fields": [("base_url", "API base URL", "https://api.crowdstrike.com", False), ("client_id", "Client ID", "", False),
                               ("client_secret", "Client secret", "", True)]},
    "defender": {"label": "Microsoft Defender for Endpoint", "actions": ["isolate_host"],
                 "fields": [("tenant_id", "Tenant ID", "", False), ("client_id", "App (client) ID", "", False),
                            ("client_secret", "Client secret", "", True), ("isolation_type", "Isolation type (Full or Selective)", "Full", False)]},
    "entra": {"label": "Microsoft Entra ID", "actions": ["disable_account"],
              "fields": [("tenant_id", "Tenant ID", "", False), ("client_id", "App (client) ID", "", False),
                         ("client_secret", "Client secret", "", True), ("revoke_sessions", "Also revoke sign-in sessions (yes/no)", "yes", False)]},
    "okta": {"label": "Okta", "actions": ["disable_account"],
             "fields": [("domain", "Okta domain", "yourco.okta.com", False), ("api_token", "API token", "", True),
                        ("clear_sessions", "Also clear sessions (yes/no)", "yes", False)]},
    "aws": {"label": "AWS", "actions": ["block_ip", "isolate_host"],
            "fields": [("region", "Region", "us-east-1", False), ("access_key_id", "Access key ID", "", False),
                       ("secret_access_key", "Secret access key", "", True), ("network_acl_id", "Network ACL to block IPs in (acl-…)", "", False),
                       ("rule_base", "Lowest NACL rule number to use (below your allow rules)", "1", False),
                       ("quarantine_sg_id", "Quarantine security group for isolation (sg-…)", "", False)]},
}
ACTION_LABEL = {"isolate_host": "Isolate the host", "disable_account": "Disable the account", "block_ip": "Block the IP"}


class ResponderError(Exception):
    pass


# ───────────────────────── storage ─────────────────────────

def _secret_keys(kind: str) -> set[str]:
    return {f for f, _, _, secret in KINDS[kind]["fields"] if secret}


def _cfg(row, reveal: bool = False) -> dict:
    raw = json.loads(row["config_json"] or "{}")
    out = {}
    for f, _, default, secret in KINDS[row["kind"]]["fields"]:
        v = raw.get(f, default)
        if secret:
            out[f] = decrypt(v, DATA_DIR) if (reveal and v) else ""
            out[f"has_{f}"] = bool(v)
        else:
            out[f] = v
    return out


def public(row) -> dict:
    d = {k: row[k] for k in ("id", "kind", "name", "enabled", "created_by", "created_at", "last_test", "last_error")}
    d["enabled"] = bool(d["enabled"])
    d["label"] = KINDS[row["kind"]]["label"]
    d["actions"] = KINDS[row["kind"]]["actions"]
    d["config"] = _cfg(row)
    return d


def list_responders(conn) -> list[dict]:
    return [public(r) for r in conn.execute("SELECT * FROM responders ORDER BY id").fetchall() if r["kind"] in KINDS]


def for_action(conn, action: str) -> list[dict]:
    return [r for r in list_responders(conn) if r["enabled"] and action in r["actions"]]


def kinds() -> list[dict]:
    return [{"kind": k, "label": v["label"], "actions": v["actions"],
             "fields": [{"name": f, "label": l, "default": d, "secret": s} for f, l, d, s in v["fields"]]} for k, v in KINDS.items()]


def save(conn, data: dict, actor: str) -> dict:
    kind = str(data.get("kind") or "")
    if kind not in KINDS:
        raise ResponderError("Unknown connector type")
    rid = int(data.get("id") or 0)
    old = {}
    if rid:
        row = conn.execute("SELECT * FROM responders WHERE id = ?", (rid,)).fetchone()
        if not row:
            raise ResponderError("Connector not found")
        old = json.loads(row["config_json"] or "{}")
    cfg = {}
    given = data.get("config") or {}
    for f, _, default, secret in KINDS[kind]["fields"]:
        v = str(given.get(f) if given.get(f) is not None else "").strip()
        if secret:
            cfg[f] = encrypt(v, DATA_DIR) if v else old.get(f, "")
        else:
            cfg[f] = v[:300] or old.get(f) or default
    for f, _, _, secret in KINDS[kind]["fields"]:
        if secret and not cfg[f]:
            raise ResponderError(f"{dict((x[0], x[1]) for x in KINDS[kind]['fields'])[f]} is required")
    name = str(data.get("name") or KINDS[kind]["label"]).strip()[:80]
    if rid:
        conn.execute("UPDATE responders SET name = ?, config_json = ?, enabled = ? WHERE id = ?",
                     (name, json.dumps(cfg), 1 if data.get("enabled", True) else 0, rid))
    else:
        rid = conn.execute("INSERT INTO responders (kind, name, config_json, enabled, created_by, created_at) VALUES (?, ?, ?, 1, ?, ?)",
                           (kind, name, json.dumps(cfg), actor, now())).lastrowid
    audit(conn, actor, "responder.save", {"id": rid, "kind": kind, "name": name})
    return public(conn.execute("SELECT * FROM responders WHERE id = ?", (rid,)).fetchone())


def delete(conn, rid: int, actor: str) -> bool:
    n = conn.execute("DELETE FROM responders WHERE id = ?", (rid,)).rowcount
    if n:
        audit(conn, actor, "responder.delete", {"id": rid})
    return bool(n)


def _row(conn, rid: int):
    row = conn.execute("SELECT * FROM responders WHERE id = ?", (rid,)).fetchone()
    if not row or row["kind"] not in KINDS:
        raise ResponderError("Connector not found")
    return row


# ───────────────────────── HTTP helpers ─────────────────────────

def _check(resp: httpx.Response, what: str) -> httpx.Response:
    if resp.status_code >= 400:
        try:
            body = resp.json()
            detail = json.dumps(body.get("errors") or body.get("error") or body)[:300]
        except ValueError:
            detail = resp.text[:300]
        raise ResponderError(f"{what}: HTTP {resp.status_code} {detail}")
    return resp


def _ms_token(c: dict, scope: str) -> str:
    r = _check(httpx.post(f"https://login.microsoftonline.com/{quote(c['tenant_id'], safe='')}/oauth2/v2.0/token",
                          data={"grant_type": "client_credentials", "client_id": c["client_id"], "client_secret": c["client_secret"],
                                "scope": scope}, timeout=TIMEOUT), "Microsoft sign-in")
    return r.json()["access_token"]


def _yes(v) -> bool:
    return str(v or "").strip().lower() in ("yes", "y", "true", "1", "on")


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _fql(v: str) -> str:
    return re.sub(r"[^\w.\-:]", "", v)[:120]


# ───────────────────────── CrowdStrike ─────────────────────────

def _cs_token(c: dict) -> tuple[str, str]:
    base = (c.get("base_url") or "https://api.crowdstrike.com").rstrip("/")
    if not base.startswith("https://"):
        raise ResponderError("CrowdStrike base URL must start with https://")
    r = _check(httpx.post(f"{base}/oauth2/token", data={"client_id": c["client_id"], "client_secret": c["client_secret"]}, timeout=TIMEOUT),
               "CrowdStrike sign-in")
    return base, r.json()["access_token"]


def _cs_device(base: str, h: dict, target: str) -> str:
    field = "local_ip" if _is_ip(target) else "hostname"
    r = _check(httpx.get(f"{base}/devices/queries/devices/v1", params={"filter": f"{field}:'{_fql(target)}'"}, headers=h, timeout=TIMEOUT),
               "CrowdStrike device lookup")
    ids = r.json().get("resources") or []
    if not ids:
        raise ResponderError(f"CrowdStrike has no device matching {target}")
    return ids[0]


def _cs_isolate(c, target, reason):
    base, tok = _cs_token(c)
    h = {"Authorization": f"Bearer {tok}"}
    dev = _cs_device(base, h, target)
    _check(httpx.post(f"{base}/devices/entities/devices-actions/v2", params={"action_name": "contain"}, json={"ids": [dev]}, headers=h,
                      timeout=TIMEOUT), "CrowdStrike contain")
    return {"detail": f"Falcon network containment requested for device {dev}", "undo": {"device_id": dev}}


def _cs_unisolate(c, undo):
    base, tok = _cs_token(c)
    _check(httpx.post(f"{base}/devices/entities/devices-actions/v2", params={"action_name": "lift_containment"},
                      json={"ids": [undo["device_id"]]}, headers={"Authorization": f"Bearer {tok}"}, timeout=TIMEOUT), "CrowdStrike lift containment")
    return f"Containment lifted for device {undo['device_id']}"


def _cs_test(c):
    base, tok = _cs_token(c)
    _check(httpx.get(f"{base}/devices/queries/devices/v1", params={"limit": 1}, headers={"Authorization": f"Bearer {tok}"}, timeout=TIMEOUT),
           "CrowdStrike device query")
    return "Signed in and listed devices"


# ───────────────────────── Defender for Endpoint ─────────────────────────

MDE = "https://api.securitycenter.microsoft.com"


def _mde_machine(h: dict, target: str) -> str:
    if _is_ip(target):
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        r = _check(httpx.get(f"{MDE}/api/machines/findbyip(ip='{target}',timestamp={ts})", headers=h, timeout=TIMEOUT), "Defender machine lookup")
    else:
        name = target.replace("'", "")
        r = _check(httpx.get(f"{MDE}/api/machines", params={"$filter": f"computerDnsName eq '{name}'"}, headers=h, timeout=TIMEOUT),
                   "Defender machine lookup")
    found = r.json().get("value") or []
    if not found:
        raise ResponderError(f"Defender has no machine matching {target}")
    return found[0]["id"]


def _mde_isolate(c, target, reason):
    h = {"Authorization": f"Bearer {_ms_token(c, MDE + '/.default')}"}
    mid = _mde_machine(h, target)
    kind = "Selective" if str(c.get("isolation_type", "")).lower().startswith("sel") else "Full"
    _check(httpx.post(f"{MDE}/api/machines/{mid}/isolate", json={"Comment": f"CERBERUS: {reason}"[:900], "IsolationType": kind}, headers=h,
                      timeout=TIMEOUT), "Defender isolate")
    return {"detail": f"Defender {kind.lower()} isolation requested for machine {mid}", "undo": {"machine_id": mid}}


def _mde_unisolate(c, undo):
    h = {"Authorization": f"Bearer {_ms_token(c, MDE + '/.default')}"}
    _check(httpx.post(f"{MDE}/api/machines/{undo['machine_id']}/unisolate", json={"Comment": "CERBERUS: containment ended"}, headers=h,
                      timeout=TIMEOUT), "Defender release")
    return f"Released machine {undo['machine_id']} from isolation"


def _mde_test(c):
    h = {"Authorization": f"Bearer {_ms_token(c, MDE + '/.default')}"}
    _check(httpx.get(f"{MDE}/api/machines", params={"$top": 1}, headers=h, timeout=TIMEOUT), "Defender machine list")
    return "Signed in and listed machines"


# ───────────────────────── Entra ID ─────────────────────────

GRAPH = "https://graph.microsoft.com/v1.0"


def _entra_disable(c, target, reason):
    h = {"Authorization": f"Bearer {_ms_token(c, 'https://graph.microsoft.com/.default')}"}
    u = _check(httpx.get(f"{GRAPH}/users/{quote(target, safe='@.')}", params={"$select": "id,accountEnabled,userPrincipalName"}, headers=h,
                         timeout=TIMEOUT), "Entra user lookup").json()
    if not u.get("accountEnabled", True):
        raise ResponderError(f"{u.get('userPrincipalName', target)} is already disabled")
    _check(httpx.patch(f"{GRAPH}/users/{u['id']}", json={"accountEnabled": False}, headers=h, timeout=TIMEOUT), "Entra disable")
    revoked = False
    if _yes(c.get("revoke_sessions", "yes")):
        _check(httpx.post(f"{GRAPH}/users/{u['id']}/revokeSignInSessions", headers=h, timeout=TIMEOUT), "Entra revoke sessions")
        revoked = True
    return {"detail": f"Disabled {u.get('userPrincipalName', target)}" + (" and revoked its sign-in sessions" if revoked else ""),
            "undo": {"user_id": u["id"], "upn": u.get("userPrincipalName", target)}}


def _entra_enable(c, undo):
    h = {"Authorization": f"Bearer {_ms_token(c, 'https://graph.microsoft.com/.default')}"}
    _check(httpx.patch(f"{GRAPH}/users/{undo['user_id']}", json={"accountEnabled": True}, headers=h, timeout=TIMEOUT), "Entra enable")
    return f"Re-enabled {undo.get('upn')}"


def _entra_test(c):
    h = {"Authorization": f"Bearer {_ms_token(c, 'https://graph.microsoft.com/.default')}"}
    _check(httpx.get(f"{GRAPH}/users", params={"$top": 1, "$select": "id"}, headers=h, timeout=TIMEOUT), "Entra user list")
    return "Signed in and listed users"


# ───────────────────────── Okta ─────────────────────────

def _okta(c) -> tuple[str, dict]:
    dom = re.sub(r"^https?://", "", str(c.get("domain") or "")).strip("/")
    if not re.fullmatch(r"[\w.\-]+", dom):
        raise ResponderError("Okta domain looks wrong (expected yourco.okta.com)")
    return f"https://{dom}/api/v1", {"Authorization": f"SSWS {c['api_token']}", "Accept": "application/json"}


def _okta_disable(c, target, reason):
    base, h = _okta(c)
    u = _check(httpx.get(f"{base}/users/{quote(target, safe='@.')}", headers=h, timeout=TIMEOUT), "Okta user lookup").json()
    if u.get("status") != "ACTIVE":
        raise ResponderError(f"Okta user {target} is {u.get('status')}, not ACTIVE; nothing to suspend")
    _check(httpx.post(f"{base}/users/{u['id']}/lifecycle/suspend", headers=h, timeout=TIMEOUT), "Okta suspend")
    if _yes(c.get("clear_sessions", "yes")):
        _check(httpx.delete(f"{base}/users/{u['id']}/sessions", headers=h, timeout=TIMEOUT), "Okta clear sessions")
    return {"detail": f"Suspended Okta user {(u.get('profile') or {}).get('login', target)}", "undo": {"user_id": u["id"], "login": target}}


def _okta_enable(c, undo):
    base, h = _okta(c)
    _check(httpx.post(f"{base}/users/{undo['user_id']}/lifecycle/unsuspend", headers=h, timeout=TIMEOUT), "Okta unsuspend")
    return f"Unsuspended Okta user {undo.get('login')}"


def _okta_test(c):
    base, h = _okta(c)
    _check(httpx.get(f"{base}/users", params={"limit": 1}, headers=h, timeout=TIMEOUT), "Okta user list")
    return "Authenticated and listed users"


# ───────────────────────── AWS (EC2 Query API, Signature V4) ─────────────────────────

def _sha(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


def _hm(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sign_v4(method: str, host: str, path: str, query: str, headers: dict, payload: str, region: str, service: str,
            access_key: str, secret_key: str, amz_date: str) -> str:
    """Return the Authorization header for an AWS Signature Version 4 request."""
    hdrs = {k.lower(): " ".join(str(v).split()) for k, v in {**headers, "host": host, "x-amz-date": amz_date}.items()}
    signed = ";".join(sorted(hdrs))
    canonical = "\n".join([method, path, query, "".join(f"{k}:{hdrs[k]}\n" for k in sorted(hdrs)), signed, _sha(payload)])
    date = amz_date[:8]
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, _sha(canonical)])
    key = _hm(_hm(_hm(_hm(("AWS4" + secret_key).encode(), date), region), service), "aws4_request")
    sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={sig}"


def _ec2(c: dict, params: dict) -> ET.Element:
    region = re.sub(r"[^a-z0-9\-]", "", str(c.get("region") or "us-east-1"))
    host = f"ec2.{region}.amazonaws.com"
    body = "&".join(f"{quote(str(k), safe='-_.~')}={quote(str(v), safe='-_.~')}" for k, v in sorted({**params, "Version": "2016-11-15"}.items()))
    ctype = "application/x-www-form-urlencoded; charset=utf-8"
    amz = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    auth = sign_v4("POST", host, "/", "", {"content-type": ctype}, body, region, "ec2", c["access_key_id"], c["secret_access_key"], amz)
    r = httpx.post(f"https://{host}/", content=body, headers={"Content-Type": ctype, "X-Amz-Date": amz, "Authorization": auth}, timeout=TIMEOUT)
    if r.status_code >= 400:
        m = re.search(r"<Message>(.*?)</Message>", r.text, re.S)
        raise ResponderError(f"AWS {params.get('Action')}: HTTP {r.status_code} {(m.group(1) if m else r.text)[:300]}")
    root = ET.fromstring(r.text)
    for el in root.iter():
        if "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


def _aws_block(c, target, reason):
    if not _is_ip(target):
        raise ResponderError(f"{target} is not an IP address")
    acl = str(c.get("network_acl_id") or "")
    if not acl.startswith("acl-"):
        raise ResponderError("Set the network ACL ID (acl-…) on the AWS connector to block IPs")
    root = _ec2(c, {"Action": "DescribeNetworkAcls", "NetworkAclId.1": acl})
    used = {int(e.findtext("ruleNumber") or 0) for e in root.iter("item") if e.findtext("ruleNumber") and e.findtext("egress") == "false"}
    start = max(1, int(str(c.get("rule_base") or "1") or 1))
    num = next((n for n in range(start, 32766) if n not in used), None)
    if num is None:
        raise ResponderError("No free rule number in the network ACL")
    v6 = ":" in target
    params = {"Action": "CreateNetworkAclEntry", "NetworkAclId": acl, "RuleNumber": num, "Protocol": "-1", "RuleAction": "deny", "Egress": "false",
              ("Ipv6CidrBlock" if v6 else "CidrBlock"): f"{target}/{128 if v6 else 32}"}
    _ec2(c, params)
    return {"detail": f"Denied {target} in {acl} (rule {num})", "undo": {"acl": acl, "rule": num}}


def _aws_unblock(c, undo):
    _ec2(c, {"Action": "DeleteNetworkAclEntry", "NetworkAclId": undo["acl"], "RuleNumber": undo["rule"], "Egress": "false"})
    return f"Removed rule {undo['rule']} from {undo['acl']}"


def _aws_instance(c, target) -> ET.Element:
    if re.fullmatch(r"i-[0-9a-f]{8,17}", target):
        params = {"Action": "DescribeInstances", "InstanceId.1": target}
    else:
        name = "private-ip-address" if _is_ip(target) and ipaddress.ip_address(target).is_private else "ip-address" if _is_ip(target) else "tag:Name"
        params = {"Action": "DescribeInstances", "Filter.1.Name": name, "Filter.1.Value.1": target}
    root = _ec2(c, params)
    inst = next((i for i in root.iter("item") if i.find("instanceId") is not None), None)
    if inst is None:
        raise ResponderError(f"No EC2 instance matches {target}")
    return inst


def _aws_isolate(c, target, reason):
    sg = str(c.get("quarantine_sg_id") or "")
    if not sg.startswith("sg-"):
        raise ResponderError("Set the quarantine security group (sg-…) on the AWS connector to isolate instances")
    inst = _aws_instance(c, target)
    iid = inst.findtext("instanceId")
    gs = inst.find("groupSet")
    groups = [g.findtext("groupId") for g in (list(gs) if gs is not None else []) if g.findtext("groupId")]
    if groups == [sg]:
        raise ResponderError(f"{iid} is already in the quarantine group")
    _ec2(c, {"Action": "ModifyInstanceAttribute", "InstanceId": iid, "GroupId.1": sg})
    return {"detail": f"Moved {iid} into quarantine group {sg} (was {', '.join(groups)})", "undo": {"instance_id": iid, "groups": groups}}


def _aws_unisolate(c, undo):
    params = {"Action": "ModifyInstanceAttribute", "InstanceId": undo["instance_id"]}
    for k, g in enumerate(undo["groups"], 1):
        params[f"GroupId.{k}"] = g
    _ec2(c, params)
    return f"Restored security groups {', '.join(undo['groups'])} on {undo['instance_id']}"


def _aws_test(c):
    _ec2(c, {"Action": "DescribeRegions", "RegionName.1": c.get("region") or "us-east-1"})
    return "Signed request accepted"


EXEC = {
    ("crowdstrike", "isolate_host"): (_cs_isolate, _cs_unisolate),
    ("defender", "isolate_host"): (_mde_isolate, _mde_unisolate),
    ("entra", "disable_account"): (_entra_disable, _entra_enable),
    ("okta", "disable_account"): (_okta_disable, _okta_enable),
    ("aws", "block_ip"): (_aws_block, _aws_unblock),
    ("aws", "isolate_host"): (_aws_isolate, _aws_unisolate),
}
TESTS = {"crowdstrike": _cs_test, "defender": _mde_test, "entra": _entra_test, "okta": _okta_test, "aws": _aws_test}


# ───────────────────────── public API ─────────────────────────

def test(conn, rid: int, actor: str) -> dict:
    row = _row(conn, rid)
    try:
        detail = TESTS[row["kind"]](_cfg(row, reveal=True))
        conn.execute("UPDATE responders SET last_test = ?, last_error = '' WHERE id = ?", (now(), rid))
        return {"ok": True, "detail": detail}
    except (ResponderError, httpx.HTTPError, KeyError, ET.ParseError) as exc:
        conn.execute("UPDATE responders SET last_test = ?, last_error = ? WHERE id = ?", (now(), str(exc)[:300], rid))
        return {"ok": False, "detail": str(exc)[:300]}


def execute(conn, rid: int, action: str, target: str, reason: str, actor: str) -> dict:
    """Carry out ``action`` on ``target``. Returns {ok, detail, undo, kind, name}."""
    row = _row(conn, rid)
    if not row["enabled"]:
        raise ResponderError(f"{row['name']} is turned off")
    fn = EXEC.get((row["kind"], action))
    if not fn:
        raise ResponderError(f"{KINDS[row['kind']]['label']} cannot {action.replace('_', ' ')}")
    target = str(target or "").strip()
    if not target or len(target) > 200:
        raise ResponderError("A target is required")
    try:
        res = fn[0](_cfg(row, reveal=True), target, reason)
    except (httpx.HTTPError, KeyError, ET.ParseError, ValueError) as exc:
        raise ResponderError(f"{row['name']}: {exc}") from exc
    audit(conn, actor, "responder.execute", {"responder": rid, "kind": row["kind"], "action": action, "target": target, "detail": res["detail"]})
    return {"ok": True, "detail": res["detail"], "undo": res["undo"], "kind": row["kind"], "name": row["name"]}


def undo(conn, rid: int, action: str, undo_data: dict, actor: str) -> str:
    row = _row(conn, rid)
    fn = EXEC.get((row["kind"], action))
    if not fn:
        raise ResponderError("This connector cannot undo that action")
    try:
        detail = fn[1](_cfg(row, reveal=True), undo_data)
    except (httpx.HTTPError, KeyError, ET.ParseError, ValueError) as exc:
        raise ResponderError(f"{row['name']}: {exc}") from exc
    audit(conn, actor, "responder.undo", {"responder": rid, "kind": row["kind"], "action": action, "detail": detail})
    return detail
