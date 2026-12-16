"""AEGIS integrity layer: what the AI is *given* must be trustworthy too.

* **MCP tool pinning.** Every MCP tool's name, description and input schema is hashed and scanned
  for poisoned instructions when its server is probed. New tools with injection-like descriptions
  are quarantined; a tool whose definition changes after it was trusted (a "rug pull") is
  quarantined until an admin re-approves it. Quarantined tools are neither offered to agents nor callable.
* **Skill pinning.** Skill instructions are injected into system prompts, so they are scanned and
  pinned on every save/import. Out-of-band edits (directly in the database) are caught by the
  periodic verify and quarantine the skill.
* **Memory protection.** Persistent memory is scanned on save; poisoned entries are quarantined and
  never reach prompts. Each entry is pinned, so a direct database edit is detected, and prompts label
  every memory with who wrote it.
* **Tamper-evident audit log.** Each audit row carries an HMAC chained to the previous row, keyed
  by the server's master key (never stored in the database). Editing, deleting or reordering rows
  breaks the chain; an anchor file outside the database catches truncation of the newest rows.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time

from .db import DATA_DIR, db, now

SCHEMA = """
CREATE TABLE IF NOT EXISTS aegis_pins (
    kind TEXT NOT NULL,
    ref TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'trusted',
    score INTEGER NOT NULL DEFAULT 0,
    hits TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    approved_by TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (kind, ref)
);
"""
TRUSTED = "trusted"


def _h(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def _threshold(conn) -> int:
    from . import aegis
    return int(aegis.config(conn)["canary_threshold"])


def _pin(conn, kind: str, ref: str, name: str, digest: str, text: str, actor: str, via: str, ignore: tuple = ()) -> dict:
    """Scan + compare with the existing pin. Returns the pin row after the update."""
    from . import aegis
    res = aegis.scan(text)
    if ignore and set(res["hits"]) & set(ignore):
        kept = [d for d in res["detail"] if d["label"] not in ignore]
        bonus = res["score"] - min(100, sum(d["weight"] for d in res["detail"]))
        res = {**res, "hits": sorted(d["label"] for d in kept),
               "score": min(100, sum(d["weight"] for d in kept) + (max(0, bonus) if kept else 0))}
    thr = _threshold(conn)
    row = conn.execute("SELECT * FROM aegis_pins WHERE kind = ? AND ref = ?", (kind, ref)).fetchone()
    poisoned = res["score"] >= thr
    if row is None:
        status = "quarantined" if poisoned else TRUSTED
        conn.execute("INSERT INTO aegis_pins (kind, ref, name, hash, status, score, hits, detail, first_seen, updated_at, approved_by) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (kind, ref, name[:120], digest, status, res["score"], ",".join(res["hits"])[:300],
                      "new: injection-like content" if poisoned else "new", now(), now(), "" if poisoned else f"auto ({via})"))
        if poisoned:
            aegis._finding(conn, f"{kind}_poisoning", 8, "", res["score"], f"Quarantined {kind.replace('_', ' ')} '{name}': instructions aimed at the AI",
                           {"ref": ref, "hits": res["hits"], "tricks": res.get("tricks", []), "via": via, "excerpt": text[:400]})
    elif row["hash"] != digest:
        trusted_edit = via in ("save", "import") and not poisoned
        status = TRUSTED if trusted_edit else "quarantined" if poisoned else "changed"
        conn.execute("UPDATE aegis_pins SET name = ?, hash = ?, status = ?, score = ?, hits = ?, detail = ?, updated_at = ?, approved_by = ? WHERE kind = ? AND ref = ?",
                     (name[:120], digest, status, res["score"], ",".join(res["hits"])[:300],
                      f"edited by {actor}" if trusted_edit else ("changed and now contains injection-like content" if poisoned else
                                                                f"definition changed outside CERBERUS ({via})"),
                      now(), actor if trusted_edit else "", kind, ref))
        if not trusted_edit:
            aegis._finding(conn, f"{kind}_changed" if not poisoned else f"{kind}_poisoning", 8, "", max(res["score"], 70),
                           f"{kind.replace('_', ' ').title()} '{name}' changed after it was trusted; quarantined until re-approved",
                           {"ref": ref, "via": via, "hits": res["hits"], "excerpt": text[:400]})
    return dict(conn.execute("SELECT * FROM aegis_pins WHERE kind = ? AND ref = ?", (kind, ref)).fetchone())


def status(conn, kind: str, ref: str) -> str | None:
    row = conn.execute("SELECT status FROM aegis_pins WHERE kind = ? AND ref = ?", (kind, ref)).fetchone()
    return row["status"] if row else None


def blocked_refs(conn, kind: str) -> set[str]:
    return {r["ref"] for r in conn.execute("SELECT ref FROM aegis_pins WHERE kind = ? AND status != ?", (kind, TRUSTED)).fetchall()}


# ───────────────────────── MCP tools ─────────────────────────

def mcp_tool_text(t: dict) -> str:
    def walk(o):
        if isinstance(o, dict):
            return " ".join(str(v) if k in ("description", "title", "default", "enum", "examples") else walk(v) for k, v in o.items())
        if isinstance(o, list):
            return " ".join(walk(x) for x in o)
        return ""
    return f"{t.get('name', '')}\n{t.get('description', '')}\n{walk(t.get('inputSchema') or {})}"


def check_mcp_tools(conn, server_id: int, server_name: str, tools: list[dict], via: str = "probe") -> list[dict]:
    out = []
    for t in tools:
        digest = _h({"name": t.get("name"), "description": t.get("description"), "inputSchema": t.get("inputSchema")})
        pin = _pin(conn, "mcp_tool", f"{server_id}:{t.get('name')}", f"{server_name}/{t.get('name')}", digest, mcp_tool_text(t), "mcp", via)
        out.append({**t, "aegis_status": pin["status"], "aegis_score": pin["score"]})
    return out


def mcp_tool_allowed(conn, server_id: int, tool: str) -> tuple[bool, str]:
    st = status(conn, "mcp_tool", f"{server_id}:{tool}")
    if st in (None, TRUSTED):
        return True, ""
    return False, f"AEGIS: MCP tool '{tool}' is {st} (poisoned or changed definition). An admin must re-approve it under AI Defense › Integrity."


# ───────────────────────── skills & memory ─────────────────────────

def _skill_digest(s: dict) -> str:
    return _h({k: s.get(k) for k in ("instructions", "triggers", "tools", "risk_level", "description")})


def check_skill(conn, skill: dict, actor: str, via: str = "save") -> dict:
    text = f"{skill.get('description', '')}\n{skill.get('instructions', '')}"
    # Skills exist to tell the agent which CERBERUS tools to use, so "use propose_response_action" is normal here;
    # what a skill may actually call is still bounded by its declared tool list.
    return _pin(conn, "skill", skill["slug"], skill.get("name") or skill["slug"], _skill_digest(skill), text, actor, via,
                ignore=("forced_tool",))


def check_memory(conn, mem: dict, actor: str, via: str = "save") -> dict:
    digest = _h({k: mem.get(k) for k in ("scope", "key", "category", "content")})
    return _pin(conn, "memory", str(mem["id"]), (mem.get("key") or mem.get("content") or "")[:60], digest, mem.get("content") or "", actor, via)


def verify_all(conn) -> dict:
    """Re-hash skills, memory and cached MCP tools; anything that drifted from its pin is quarantined."""
    from . import harness
    n = {"skills": 0, "memory": 0, "mcp_tools": 0}
    for s in harness.list_skills(conn):
        before = status(conn, "skill", s["slug"])
        pin = check_skill(conn, s, "integrity-verify", via="verify")
        n["skills"] += before is not None and pin["status"] != before
    for m in harness.list_memories(conn):
        before = status(conn, "memory", str(m["id"]))
        pin = check_memory(conn, m, "integrity-verify", via="verify")
        n["memory"] += before is not None and pin["status"] != before
    for srv in conn.execute("SELECT id, name, tools_cache_json FROM harness_mcp_servers").fetchall():
        tools = json.loads(srv["tools_cache_json"] or "[]")
        check_mcp_tools(conn, srv["id"], srv["name"], tools, via="verify")
    chain = verify_audit_chain(conn)
    return {"drifted": n, "audit_chain": chain}


def approve(conn, kind: str, ref: str, actor: str) -> bool:
    """Admin re-trusts an item at its *current* definition."""
    from . import harness
    if kind == "skill":
        s = next((x for x in harness.list_skills(conn) if x["slug"] == ref), None)
        digest = _skill_digest(s) if s else None
    elif kind == "memory":
        m = next((x for x in harness.list_memories(conn) if str(x["id"]) == ref), None)
        digest = _h({k: m.get(k) for k in ("scope", "key", "category", "content")}) if m else None
    elif kind == "mcp_tool":
        sid, tname = ref.split(":", 1)
        row = conn.execute("SELECT tools_cache_json FROM harness_mcp_servers WHERE id = ?", (int(sid),)).fetchone()
        t = next((x for x in json.loads(row["tools_cache_json"] or "[]") if x.get("name") == tname), None) if row else None
        digest = _h({"name": t.get("name"), "description": t.get("description"), "inputSchema": t.get("inputSchema")}) if t else None
    else:
        return False
    if not digest:
        return False
    cur = conn.execute("UPDATE aegis_pins SET hash = ?, status = ?, approved_by = ?, detail = ?, updated_at = ? WHERE kind = ? AND ref = ?",
                       (digest, TRUSTED, actor, f"re-approved by {actor}", now(), kind, ref))
    from .db import audit
    audit(conn, actor, "aegis.integrity.approve", {"kind": kind, "ref": ref})
    return cur.rowcount > 0


def list_pins(conn) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT * FROM aegis_pins ORDER BY (status != 'trusted') DESC, kind, name").fetchall()]


def seed(conn) -> None:
    """Trust-on-first-use pins for everything that exists before integrity checking was installed."""
    from . import harness
    if conn.execute("SELECT 1 FROM aegis_pins LIMIT 1").fetchone():
        return
    for s in harness.list_skills(conn):
        check_skill(conn, s, "system", via="import")
    for m in harness.list_memories(conn):
        check_memory(conn, m, "system", via="import")
    for srv in conn.execute("SELECT id, name, tools_cache_json FROM harness_mcp_servers").fetchall():
        check_mcp_tools(conn, srv["id"], srv["name"], json.loads(srv["tools_cache_json"] or "[]"), via="import")


# ───────────────────────── tamper-evident audit chain ─────────────────────────

_CHAIN_LOCK = threading.Lock()
_KEY: dict = {}
ANCHOR = "audit.anchor"


def _key() -> bytes:
    if "k" not in _KEY:
        supplied = os.environ.get("CERBERUS_MASTER_KEY", "").strip().encode()
        path = DATA_DIR / "master.key"
        if not supplied:
            from .secrets_store import _cipher
            _cipher(DATA_DIR)  # creates the key file on first use
        base = supplied or path.read_bytes().strip()
        _KEY["k"] = hashlib.sha256(b"cerberus-audit-chain:" + base).digest()
    return _KEY["k"]


def _mac(prev: str, ts: str, actor: str, action: str, detail: str) -> str:
    msg = "\x1f".join((prev, ts, actor, action, detail)).encode()
    return hmac.new(_key(), msg, hashlib.sha256).hexdigest()


def migrate_audit(conn) -> None:
    have = {r["name"] for r in conn.execute("PRAGMA table_info(audit_logs)")}
    if "chain" not in have:
        conn.execute("ALTER TABLE audit_logs ADD COLUMN chain TEXT NOT NULL DEFAULT ''")
    # Seal rows written before the chain existed (genesis), oldest first.
    rows = conn.execute("SELECT id, ts, actor, action, detail FROM audit_logs WHERE chain = '' ORDER BY id").fetchall()
    if rows:
        with _CHAIN_LOCK:
            prev_row = conn.execute("SELECT chain FROM audit_logs WHERE chain != '' AND id < ? ORDER BY id DESC LIMIT 1", (rows[0]["id"],)).fetchone()
            prev = prev_row["chain"] if prev_row else "genesis"
            conn.execute("BEGIN")
            for r in rows:
                prev = _mac(prev, r["ts"], r["actor"], r["action"], r["detail"])
                conn.execute("UPDATE audit_logs SET chain = ? WHERE id = ?", (prev, r["id"]))
            conn.execute("COMMIT")
        write_anchor(conn)


def append(conn, ts: str, actor: str, action: str, detail: str) -> None:
    with _CHAIN_LOCK:
        last = conn.execute("SELECT chain FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["chain"] if last and last["chain"] else "genesis"
        conn.execute("INSERT INTO audit_logs (ts, actor, action, detail, chain) VALUES (?, ?, ?, ?, ?)",
                     (ts, actor, action, detail, _mac(prev, ts, actor, action, detail)))


def write_anchor(conn) -> None:
    row = conn.execute("SELECT id, chain FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return
    data = {"last_id": row["id"], "last_chain": row["chain"], "written": now()}
    tmp = DATA_DIR / (ANCHOR + ".tmp")
    tmp.write_text(json.dumps(data))
    os.replace(tmp, DATA_DIR / ANCHOR)


def verify_audit_chain(conn, raise_finding: bool = True) -> dict:
    prev = "genesis"
    count = 0
    broken_at = None
    for r in conn.execute("SELECT id, ts, actor, action, detail, chain FROM audit_logs ORDER BY id"):
        expect = _mac(prev, r["ts"], r["actor"], r["action"], r["detail"])
        if not hmac.compare_digest(expect, r["chain"] or ""):
            broken_at = r["id"]
            break
        prev = r["chain"]
        count += 1
    anchor_ok, anchor_note = True, ""
    try:
        a = json.loads((DATA_DIR / ANCHOR).read_text())
        row = conn.execute("SELECT chain FROM audit_logs WHERE id = ?", (a["last_id"],)).fetchone()
        if not row or row["chain"] != a["last_chain"]:
            anchor_ok, anchor_note = False, f"row #{a['last_id']} from the anchor written {a['written']} is missing or altered (log truncated?)"
    except FileNotFoundError:
        anchor_note = "no anchor yet"
    except (ValueError, KeyError) as exc:
        anchor_ok, anchor_note = False, f"anchor unreadable: {exc}"
    ok = broken_at is None and anchor_ok
    result = {"ok": ok, "verified_rows": count, "broken_at": broken_at, "anchor_ok": anchor_ok, "anchor_note": anchor_note, "checked": now()}
    if not ok and raise_finding:
        from . import aegis
        aegis._finding(conn, "audit_tamper", 10, "", 100,
                       f"Audit log tampering detected" + (f" at row #{broken_at}" if broken_at else f": {anchor_note}"),
                       result, dedupe_minutes=720)
    elif ok:
        write_anchor(conn)
    return result


_LAST = {"t": 0.0}


def tick() -> None:
    if time.monotonic() - _LAST["t"] < 3600:
        return
    _LAST["t"] = time.monotonic()
    with db() as conn:
        verify_all(conn)
