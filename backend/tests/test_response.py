"""Containment lifecycle, vendor connectors (with a fake HTTP layer) and the AWS request signer."""
import json
import re

import httpx
import pytest

from app import respond, response, responders
from app.db import iso, now
from datetime import datetime, timedelta, timezone


# ───────────────────────── fakes ─────────────────────────

class FakeHTTP:
    """Records every request and answers from a list of (method, url-regex, status, body) routes."""

    def __init__(self, monkeypatch, routes):
        self.routes, self.calls = routes, []
        for m in ("get", "post", "patch", "delete"):
            monkeypatch.setattr(responders.httpx, m, self._make(m.upper()))

    def _make(self, method):
        def call(url, **kw):
            self.calls.append((method, url, kw))
            for m, rx, status, body in self.routes:
                if m == method and re.search(rx, url) and (not callable(body) or body(kw) is not None):
                    data = body(kw) if callable(body) else body
                    req = httpx.Request(method, url)
                    if isinstance(data, str):
                        return httpx.Response(status, text=data, request=req)
                    return httpx.Response(status, json=data, request=req)
            raise AssertionError(f"unexpected {method} {url}")
        return call

    def actions(self):
        """EC2 Action names in call order."""
        return [re.search(r"Action=(\w+)", kw.get("content", "")).group(1) for m, u, kw in self.calls if "amazonaws" in u]


def _ec2_route(responses: dict):
    def body(kw):
        action = re.search(r"Action=(\w+)", kw["content"]).group(1)
        return responses.get(action)
    return ("POST", r"ec2\.[a-z0-9-]+\.amazonaws\.com", 200, body)


@pytest.fixture()
def fake_remote(monkeypatch):
    """Stand-in for SSH command proposal/approval; commands are inserted but never run."""
    from app import remote

    def propose(conn, server, command, reason, actor, origin="chat", incident_id=None, undo_command="", action=""):
        cid = conn.execute("INSERT INTO server_commands (server, command, reason, risk, origin, requested_by, created_at, expires_at, incident_id, undo_command, action) "
                           "VALUES (?, ?, ?, 'change', ?, ?, ?, ?, ?, ?, ?)",
                           (server, command, reason, origin, actor, now(), iso(datetime.now(timezone.utc) + timedelta(hours=1)), incident_id, undo_command, action)).lastrowid
        return {"id": cid, "server": server, "risk": "change"}

    def decide(conn, cid, decision, note, user):
        conn.execute("UPDATE server_commands SET status = ?, decided_by = ? WHERE id = ?", (decision, user, cid))
        return {}

    monkeypatch.setattr(remote, "propose", propose)
    monkeypatch.setattr(remote, "decide", decide)


def _approval(conn, incident_id, action, target):
    return conn.execute("INSERT INTO approvals (incident_id, action, target, rationale, status, requested_by, created_at, expires_at) "
                        "VALUES (?, ?, ?, 'ci', 'approved', 'triage-ai', ?, ?)",
                        (incident_id, action, target, now(), iso(datetime.now(timezone.utc) + timedelta(hours=1)))).lastrowid


@pytest.fixture()
def clean_responders(conn):
    conn.execute("DELETE FROM responders")
    yield
    conn.execute("DELETE FROM responders")


# ───────────────────────── SSH containment ─────────────────────────

def test_ssh_block_lifecycle_activates_expires_and_rolls_back(conn, corroborated_ip, fake_remote, clean_responders):
    ip, inc_id = corroborated_ip
    aid = _approval(conn, inc_id, "block_ip", ip)
    res = respond.execute_approval(conn, aid, "ci-admin", server="ci-fw", ttl_hours=2, on_expiry="rollback")
    assert res["executed"], res
    c = conn.execute("SELECT * FROM containments WHERE id = ?", (res["containment_id"],)).fetchone()
    assert c["status"] == "applying" and c["undo_command"]
    conn.execute("UPDATE server_commands SET status = 'done' WHERE id = ?", (c["command_id"],))
    respond.sweep_containments(conn)
    c = conn.execute("SELECT * FROM containments WHERE id = ?", (c["id"],)).fetchone()
    assert c["status"] == "active" and c["expires_at"] > now()
    conn.execute("UPDATE containments SET expires_at = ? WHERE id = ?", (iso(datetime.now(timezone.utc) - timedelta(minutes=1)), c["id"]))
    respond.sweep_containments(conn)
    c = conn.execute("SELECT * FROM containments WHERE id = ?", (c["id"],)).fetchone()
    assert c["status"] == "rolling_back" and c["undo_command_id"]
    conn.execute("UPDATE server_commands SET status = 'done' WHERE id = ?", (c["undo_command_id"],))
    respond.sweep_containments(conn)
    assert conn.execute("SELECT status FROM containments WHERE id = ?", (c["id"],)).fetchone()[0] == "rolled_back"


def test_aegis_refuses_uncorroborated_block(conn, ingest, fake_remote, clean_responders):
    r = ingest(source="wazuh", source_ip="203.0.113.199", severity=8, title="one sensor only")
    aid = _approval(conn, r["incident_id"], "block_ip", "203.0.113.199")
    res = respond.execute_approval(conn, aid, "ci-admin", server="ci-fw")
    assert not res["executed"] and "AEGIS" in res["note"]


# ───────────────────────── connectors ─────────────────────────

def test_responder_secrets_are_encrypted_and_hidden(conn, clean_responders):
    with pytest.raises(responders.ResponderError, match="required"):
        responders.save(conn, {"kind": "okta", "config": {"domain": "ci.okta.com"}}, "ci")
    r = responders.save(conn, {"kind": "okta", "name": "CI Okta", "config": {"domain": "ci.okta.com", "api_token": "tok-SECRET"}}, "ci")
    assert r["config"]["api_token"] == "" and r["config"]["has_api_token"] is True
    stored = conn.execute("SELECT config_json FROM responders WHERE id = ?", (r["id"],)).fetchone()[0]
    assert "tok-SECRET" not in stored
    # saving again without the secret keeps it
    r2 = responders.save(conn, {"id": r["id"], "kind": "okta", "config": {"domain": "ci2.okta.com"}}, "ci")
    assert r2["config"]["domain"] == "ci2.okta.com" and r2["config"]["has_api_token"]
    assert responders._cfg(conn.execute("SELECT * FROM responders WHERE id = ?", (r["id"],)).fetchone(), reveal=True)["api_token"] == "tok-SECRET"


def test_okta_disable_through_approval_auto_picks_connector_and_undoes(conn, monkeypatch, ingest, clean_responders):
    r = responders.save(conn, {"kind": "okta", "name": "CI Okta", "config": {"domain": "ci.okta.com", "api_token": "tok"}}, "ci")
    http = FakeHTTP(monkeypatch, [
        ("GET", r"/users/ci-mallory@example\.com$", 200, {"id": "00u1", "status": "ACTIVE", "profile": {"login": "ci-mallory@example.com"}}),
        ("POST", r"/users/00u1/lifecycle/suspend$", 200, {}),
        ("DELETE", r"/users/00u1/sessions$", 204, ""),
        ("POST", r"/users/00u1/lifecycle/unsuspend$", 200, {}),
    ])
    inc = ingest(source="wazuh", username="ci-mallory@example.com", title="Impossible travel for ci-mallory", severity=8)["incident_id"]
    aid = _approval(conn, inc, "disable_account", "ci-mallory@example.com")
    res = respond.execute_approval(conn, aid, "ci-admin", ttl_hours=4)
    assert res["executed"], res
    assert [m for m, _, _ in http.calls] == ["GET", "POST", "DELETE"]
    assert http.calls[0][2]["headers"]["Authorization"] == "SSWS tok"
    c = conn.execute("SELECT * FROM containments WHERE id = ?", (res["containment_id"],)).fetchone()
    assert (c["executor"], c["responder_id"], c["status"]) == ("okta", r["id"], "active")
    assert json.loads(c["undo_json"])["user_id"] == "00u1"
    out = respond.undo_now(conn, c["id"], "ci-admin")
    assert out["undone"] and http.calls[-1][1].endswith("/unsuspend")
    assert conn.execute("SELECT status FROM containments WHERE id = ?", (c["id"],)).fetchone()[0] == "rolled_back"


def test_connector_review_on_expiry_waits_for_a_human(conn, monkeypatch, ingest, clean_responders):
    responders.save(conn, {"kind": "okta", "config": {"domain": "ci.okta.com", "api_token": "tok", "clear_sessions": "no"}}, "ci")
    FakeHTTP(monkeypatch, [("GET", r"/users/", 200, {"id": "00u2", "status": "ACTIVE"}), ("POST", r"/suspend$", 200, {})])
    inc = ingest(username="ci-eve", title="eve suspicious", severity=7)["incident_id"]
    res = respond.execute_approval(conn, _approval(conn, inc, "disable_account", "ci-eve"), "ci-admin", ttl_hours=1, on_expiry="review")
    conn.execute("UPDATE containments SET expires_at = ? WHERE id = ?", (iso(datetime.now(timezone.utc) - timedelta(minutes=1)), res["containment_id"]))
    respond.sweep_containments(conn)
    respond.sweep_containments(conn)
    assert conn.execute("SELECT status FROM containments WHERE id = ?", (res["containment_id"],)).fetchone()[0] == "review"


def test_connector_failure_is_reported_not_raised(conn, monkeypatch, ingest, clean_responders):
    responders.save(conn, {"kind": "okta", "config": {"domain": "ci.okta.com", "api_token": "bad"}}, "ci")
    FakeHTTP(monkeypatch, [("GET", r"/users/", 401, {"errorSummary": "Invalid token provided"})])
    inc = ingest(username="ci-zed", title="zed", severity=7)["incident_id"]
    res = respond.execute_approval(conn, _approval(conn, inc, "disable_account", "ci-zed"), "ci-admin")
    assert not res["executed"] and "HTTP 401" in res["note"]
    assert conn.execute("SELECT COUNT(*) FROM containments WHERE approval_id IS NOT NULL AND target = 'ci-zed'").fetchone()[0] == 0


def test_protected_target_is_never_actioned(conn, monkeypatch, ingest, clean_responders):
    from app import aegis
    cfg = aegis.config(conn)
    aegis.save_config(conn, {**cfg, "protected_targets": "ci-ceo"}, "ci")
    responders.save(conn, {"kind": "okta", "config": {"domain": "ci.okta.com", "api_token": "tok"}}, "ci")
    http = FakeHTTP(monkeypatch, [])
    inc = ingest(username="ci-ceo", title="ceo", severity=7)["incident_id"]
    try:
        res = respond.execute_approval(conn, _approval(conn, inc, "disable_account", "ci-ceo"), "ci-admin")
        assert not res["executed"] and "protected" in res["note"] and not http.calls
    finally:
        aegis.save_config(conn, cfg, "ci")


def test_aws_nacl_block_and_unblock(conn, monkeypatch, corroborated_ip, clean_responders):
    ip, inc = corroborated_ip
    r = responders.save(conn, {"kind": "aws", "name": "CI AWS", "config": {"region": "eu-west-1", "access_key_id": "AKIDCI", "secret_access_key": "s3cr3t",
                                                                          "network_acl_id": "acl-0abc", "rule_base": "10"}}, "ci")
    acl = ("<DescribeNetworkAclsResponse xmlns='http://ec2.amazonaws.com/doc/2016-11-15/'><networkAclSet><item><entrySet>"
           "<item><ruleNumber>10</ruleNumber><egress>false</egress></item><item><ruleNumber>11</ruleNumber><egress>false</egress></item>"
           "<item><ruleNumber>12</ruleNumber><egress>true</egress></item></entrySet></item></networkAclSet></DescribeNetworkAclsResponse>")
    ok = "<R xmlns='http://ec2.amazonaws.com/doc/2016-11-15/'><return>true</return></R>"
    http = FakeHTTP(monkeypatch, [_ec2_route({"DescribeNetworkAcls": acl, "CreateNetworkAclEntry": ok, "DeleteNetworkAclEntry": ok})])
    res = respond.execute_approval(conn, _approval(conn, inc, "block_ip", ip), "ci-admin", responder_id=r["id"], ttl_hours=1)
    assert res["executed"], res
    assert http.actions() == ["DescribeNetworkAcls", "CreateNetworkAclEntry"]
    create = http.calls[1][2]
    assert "RuleNumber=12" in create["content"] and f"CidrBlock={ip}%2F32" in create["content"] and "RuleAction=deny" in create["content"]
    assert create["headers"]["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIDCI/") and "/eu-west-1/ec2/aws4_request" in create["headers"]["Authorization"]
    respond.undo_now(conn, res["containment_id"], "ci-admin")
    assert http.actions()[-1] == "DeleteNetworkAclEntry" and "RuleNumber=12" in http.calls[-1][2]["content"]


def test_aws_quarantine_restores_original_groups(conn, monkeypatch, clean_responders):
    r = responders.save(conn, {"kind": "aws", "config": {"access_key_id": "AKIDCI", "secret_access_key": "x", "quarantine_sg_id": "sg-quar"}}, "ci")
    inst = ("<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-0123456789abcdef0</instanceId>"
            "<groupSet><item><groupId>sg-web</groupId></item><item><groupId>sg-ssh</groupId></item></groupSet></item></instancesSet></item>"
            "</reservationSet></DescribeInstancesResponse>")
    http = FakeHTTP(monkeypatch, [_ec2_route({"DescribeInstances": inst, "ModifyInstanceAttribute": "<R><return>true</return></R>"})])
    out = responders.execute(conn, r["id"], "isolate_host", "10.20.0.5", "ci", "ci")
    assert out["undo"] == {"instance_id": "i-0123456789abcdef0", "groups": ["sg-web", "sg-ssh"]}
    assert "Filter.1.Name=private-ip-address" in http.calls[0][2]["content"]
    responders.undo(conn, r["id"], "isolate_host", out["undo"], "ci")
    last = http.calls[-1][2]["content"]
    assert "GroupId.1=sg-web" in last and "GroupId.2=sg-ssh" in last


def test_defender_isolate_and_test(conn, monkeypatch, clean_responders):
    r = responders.save(conn, {"kind": "defender", "config": {"tenant_id": "t", "client_id": "c", "client_secret": "s"}}, "ci")
    FakeHTTP(monkeypatch, [
        ("POST", r"login\.microsoftonline\.com/t/oauth2", 200, {"access_token": "mde-token"}),
        ("GET", r"/api/machines", 200, {"value": [{"id": "m1", "computerDnsName": "ci-web-01"}]}),
        ("POST", r"/api/machines/m1/isolate$", 201, {"id": "act1"}),
    ])
    assert responders.test(conn, r["id"], "ci")["ok"]
    out = responders.execute(conn, r["id"], "isolate_host", "ci-web-01", "ci", "ci")
    assert out["undo"]["machine_id"] == "m1"


def test_connector_actions_route_through_approval(conn, ingest, clean_responders):
    responders.save(conn, {"kind": "okta", "config": {"domain": "ci.okta.com", "api_token": "tok"}}, "ci")
    inc = ingest(username="ci-trent", title="trent", severity=7)["incident_id"]
    from app import store
    acts = {a["action"]: a for a in response.available(conn, store.get_incident(conn, inc))["actions"]}
    assert acts["disable_account"]["executable"] and acts["disable_account"]["target"] == "ci-trent"
    out = response.run_action(conn, inc, "disable_account", "", "ci-admin")
    row = conn.execute("SELECT * FROM approvals WHERE id = ?", (out["approval_id"],)).fetchone()
    assert (row["action"], row["target"], row["status"]) == ("disable_account", "ci-trent", "pending")


def test_sigv4_matches_aws_reference_vector():
    # AWS Signature V4 test suite: "get-vanilla-query-order-key-case"
    auth = responders.sign_v4("GET", "example.amazonaws.com", "/", "Param1=value1&Param2=value2", {}, "", "us-east-1", "service",
                              "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20150830T123600Z")
    assert auth.endswith("Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500")
    assert "SignedHeaders=host;x-amz-date" in auth
