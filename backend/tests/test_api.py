"""HTTP smoke tests: first-run setup, sign-in, the main pages' data endpoints and the new admin APIs."""
import time

import pytest
from fastapi.testclient import TestClient

from app.main import app
from conftest import ADMIN

PAGES = ["/api/v1/health", "/api/v1/overview", "/api/v1/dashboard", "/api/v1/incidents", "/api/v1/incidents/queue", "/api/v1/events",
         "/api/v1/approvals", "/api/v1/harness", "/api/v1/jobs", "/api/v1/response", "/api/v1/detect", "/api/v1/handover",
         "/api/v1/oncall", "/api/v1/aegis", "/api/v1/aegis/integrity", "/api/v1/audit/verify", "/api/v1/ai/quality",
         "/api/v1/ai/budget", "/api/v1/hunts", "/api/v1/reliability/config", "/api/v1/studio/detections"]


@pytest.fixture(scope="module")
def client():
    with TestClient(app, base_url="https://testserver") as c:
        state = c.get("/api/v1/auth/state").json()
        if state["setup_required"]:
            r = c.post("/api/v1/auth/setup", json={**ADMIN, "email": "ci-admin@example.com"})
            assert r.status_code == 200, r.text
        else:
            r = c.post("/api/v1/auth/login", json=ADMIN)
            assert r.status_code == 200, r.text
        yield c


def test_requires_sign_in():
    with TestClient(app, base_url="https://testserver") as anon:
        assert anon.get("/api/v1/incidents").status_code == 401
        assert anon.post("/api/v1/auth/login", json={"username": ADMIN["username"], "password": "wrong"}).status_code == 401


@pytest.mark.parametrize("path", PAGES)
def test_page_endpoints_respond(client, path):
    r = client.get(path)
    assert r.status_code == 200, f"{path}: {r.status_code} {r.text[:300]}"
    assert isinstance(r.json(), (dict, list))


def test_spa_is_served(client):
    r = client.get("/static/app.js")
    assert r.status_code == 200 and "jobStream" in r.text
    assert client.get("/").status_code == 200


def test_quality_budget_hunts_reliability_config_round_trip(client):
    q = client.put("/api/v1/ai/quality/config", json={"cases_k": 5, "use_skills": False})
    assert q.status_code == 200 and q.json()["cases_k"] == 5 and q.json()["use_skills"] is False
    client.put("/api/v1/ai/quality/config", json={"cases_k": 3, "use_skills": True})
    b = client.put("/api/v1/ai/budget", json={"daily_token_limit": 50000, "soft_pct": 70})
    assert b.status_code == 200 and b.json()["config"]["daily_token_limit"] == 50000
    client.put("/api/v1/ai/budget", json={"daily_token_limit": 0})
    h = client.put("/api/v1/hunts/config", json={"enabled": False, "per_run": 99})
    assert h.status_code == 200 and h.json()["per_run"] == 6
    r = client.put("/api/v1/reliability/config", json={"auto_resume": True})
    assert r.status_code == 200 and r.json()["auto_resume"] is True


def test_responder_crud_hides_secrets(client):
    r = client.post("/api/v1/responders", json={"kind": "okta", "name": "CI Okta", "config": {"domain": "ci.okta.com", "api_token": "tok-API-SECRET"}})
    assert r.status_code == 200, r.text
    rid = r.json()["id"]
    listing = client.get("/api/v1/response").json()
    assert any(x["id"] == rid for x in listing["responders"]) and "tok-API-SECRET" not in str(listing)
    assert {k["kind"] for k in listing["responder_kinds"]} >= {"okta", "aws", "crowdstrike", "defender", "entra"}
    assert client.post("/api/v1/responders", json={"kind": "nope"}).status_code in (400, 422)
    assert client.delete(f"/api/v1/responders/{rid}").status_code == 200


def test_disposition_via_incident_patch(client):
    from app import store
    from app.db import db, now
    with db() as conn:
        inc = store.ingest_event(conn, {"source": "wazuh", "severity": 6, "timestamp": now(), "title": "ci api disposition", "source_ip": "203.0.113.240",
                                        "source_event_id": f"api-{time.time()}"})["incident_id"]
    bad = client.patch(f"/api/v1/incidents/{inc}", json={"status": "resolved", "disposition": "whatever"})
    assert bad.status_code == 422
    ok = client.patch(f"/api/v1/incidents/{inc}", json={"status": "resolved", "disposition": "benign", "reason": "known scanner"})
    assert ok.status_code == 200, ok.text
    assert client.get(f"/api/v1/incidents/{inc}/similar").status_code == 200


def test_retro_hunt_job_can_be_polled(client):
    r = client.post("/api/v1/hunts/retro")
    assert r.status_code == 200, r.text
    body = r.json()
    if "job_id" in body:
        jid = body["job_id"]
        for _ in range(100):
            poll = client.get(f"/api/v1/jobs/{jid}?after=-1").json()
            if poll["done"]:
                break
            time.sleep(0.05)
        assert poll["done"] and poll["job"]["status"] == "completed"
