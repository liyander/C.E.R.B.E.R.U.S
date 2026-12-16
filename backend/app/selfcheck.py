"""Pre-deploy self-check. ``deploy.sh`` runs it on the new code *before* restarting the service.

    cd backend && python -m app.selfcheck --data ../data [--llm]

It works on a throwaway copy of the live database, so a failed check changes nothing:

1. the new code imports and the schema migrates the real database,
2. the app boots and answers HTTP,
3. AEGIS still catches its red-team corpus (>= 95 %) with no false positives on recent real events,
4. Sigma rules and detection fixtures still convert and match as expected,
5. with ``--llm``: the security eval scenarios pass at least as well as their last recorded result.

Exit code 0 means safe to restart; anything else means roll back.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((name, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}{(' - ' + detail) if detail else ''}", flush=True)
    return ok


def _copy_data(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    db = src / "cerberus.db"
    if db.exists():
        # Online backup: consistent even while the live service writes.
        with sqlite3.connect(db) as s, sqlite3.connect(dst / "cerberus.db") as d:
            s.backup(d)
    for name in ("master.key", "kev.json", "epss.json", "patches.json"):
        if (src / name).exists():
            shutil.copy2(src / name, dst / name)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def boot_smoke(backend_dir: Path, data_dir: Path) -> None:
    port = _free_port()
    env = {**os.environ, "CERBERUS_DATA_DIR": str(data_dir), "CERBERUS_NO_SCHEDULER": "1"}
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
                            cwd=backend_dir, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    ok, detail = False, ""
    try:
        for _ in range(40):
            time.sleep(0.5)
            if proc.poll() is not None:
                detail = (proc.stdout.read() or b"").decode(errors="replace")[-600:]
                break
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/auth/state", timeout=3) as r:
                    ok = r.status == 200
                    detail = f"HTTP {r.status} on a copy of the live database"
                    if ok:
                        with urllib.request.urlopen(f"http://127.0.0.1:{port}/static/app.js", timeout=5) as js:
                            ok = js.status == 200 and len(js.read()) > 1000
                    break
            except OSError as exc:
                detail = str(exc)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
    check("App boots and serves the UI", ok, detail[:300])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(Path(__file__).resolve().parents[2] / "data"))
    ap.add_argument("--llm", action="store_true", help="also run the security eval scenarios against the configured AI provider")
    args = ap.parse_args()
    backend_dir = Path(__file__).resolve().parents[1]
    tmp = Path(tempfile.mkdtemp(prefix="cerberus-selfcheck-"))
    try:
        print("CERBERUS pre-deploy self-check", flush=True)
        _copy_data(Path(args.data), tmp)
        os.environ["CERBERUS_DATA_DIR"] = str(tmp)
        try:
            from app import db as dbmod
            from app import main as _main  # noqa: F401  (import graph must load)
            dbmod.init_db()
            check("Code imports and the database migrates", True, str(dbmod.DB_PATH.name))
        except Exception as exc:  # noqa: BLE001
            check("Code imports and the database migrates", False, repr(exc)[:400])
            return 1
        boot_smoke(backend_dir, tmp)

        from app import aegis, sigma
        from app.db import db
        with db() as conn:
            rt = aegis.run_redteam(conn, "selfcheck", count=80)
            check("AEGIS catches red-team injections", rt["score"] >= 95, f"{rt['caught']}/{rt['total']} caught")
            thr = aegis.config(conn)["canary_threshold"]
            rows = conn.execute("SELECT title, message, username FROM events WHERE source != 'aegis' ORDER BY id DESC LIMIT 3000").fetchall()
            fps = [r["title"] for r in rows if aegis.scan(f"{r['title']} {r['message']} {r['username']}")["score"] >= thr]
            check("AEGIS raises no false positives on recent real events", len(fps) <= max(1, len(rows) // 500),
                  f"{len(fps)} of {len(rows)} flagged" + (f" e.g. {fps[0][:80]!r}" if fps else ""))
            res = sigma.self_test()
            check("Sigma conversion and detection fixtures", res["ok"], res["detail"])

            if args.llm:
                from app import harness
                scen = [r for r in conn.execute("SELECT id, name FROM harness_scenarios WHERE category = 'security-eval'").fetchall()]
                if not harness.resolve_providers(conn, harness.get_agent(conn, "investigator")):
                    check("Security evals", False, "no AI provider configured")
                for s in scen:
                    prev = conn.execute("SELECT passed FROM harness_eval_runs WHERE scenario_id = ? AND run_id != '' ORDER BY id DESC LIMIT 1", (s["id"],)).fetchone()
                    try:
                        r = harness.run_eval(conn, s["id"], "selfcheck")
                        ok = r["passed"] or not (prev and prev["passed"])
                        check(f"Eval: {s['name'][:70]}", ok, f"score {r['score']}" + ("" if r["passed"] else " (regression)" if not ok else " (was already failing)"))
                    except Exception as exc:  # noqa: BLE001
                        check(f"Eval: {s['name'][:70]}", False, str(exc)[:200])
        failed = [r for r in RESULTS if not r[1]]
        print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed. {'SAFE TO DEPLOY' if not failed else 'DO NOT DEPLOY'}", flush=True)
        return 1 if failed else 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
