"""Test fixtures: every test session runs against a fresh, throwaway data directory.

The data directory is chosen before the app is imported (``app.db`` reads it at import time), the
background scheduler is disabled, and nothing reaches the network unless a test opts in.
"""
from __future__ import annotations

import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix="cerberus-test-")
os.environ["CERBERUS_DATA_DIR"] = _TMP
os.environ["CERBERUS_NO_SCHEDULER"] = "1"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402

from app import db as dbm  # noqa: E402

dbm.init_db()

ADMIN = {"username": "ci-admin", "password": "Ci-Test-Pass-2026!"}


def ts(**ago) -> str:
    return dbm.iso(datetime.now(timezone.utc) - timedelta(**ago))


@pytest.fixture()
def conn():
    with dbm.db() as c:
        yield c


@pytest.fixture(scope="session")
def asset_id():
    with dbm.db() as c:
        row = c.execute("SELECT id FROM assets WHERE name = 'ci-web-01'").fetchone()
        if row:
            return row["id"]
        return c.execute("INSERT INTO assets (name, ip, created_at) VALUES ('ci-web-01', '10.20.0.5', ?)", (dbm.now(),)).lastrowid


@pytest.fixture()
def ingest(conn, asset_id):
    """Insert an event through the real pipeline (dedupe, correlation, threat-intel)."""
    from app import store
    counter = {"n": 0}

    def _ingest(**kw):
        counter["n"] += 1
        ev = {"source": "wazuh", "severity": 5, "asset_id": asset_id, "timestamp": dbm.now(), "title": "test event",
              "source_event_id": f"t-{os.urandom(6).hex()}", **kw}
        return store.ingest_event(conn, ev)
    return _ingest


@pytest.fixture()
def corroborated_ip(ingest):
    """An external address seen by two sensors, so AEGIS allows containment proposals against it."""
    ip = f"198.51.100.{int.from_bytes(os.urandom(1), 'big') % 200 + 20}"
    r1 = ingest(source="wazuh", source_ip=ip, severity=8, title=f"sshd brute force from {ip}", event_type="authentication_failure", rule_id="5712")
    ingest(source="snort", source_ip=ip, severity=7, title=f"ET SCAN from {ip}", event_type="network_ids")
    return ip, r1["incident_id"]
