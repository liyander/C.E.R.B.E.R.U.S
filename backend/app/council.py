"""AI SOC Council — Multi-Agent Deliberation, Orchestrator Decision & Harness Execution.

Provides a separate Council workflow where an Orchestrator and specialist Agents:
1. Discuss a given SOC task among themselves (each using its own provider/model + fallback chain).
2. Finalize who owns which subtask and which model/provider tier best fits (Council-decided or User-pinned).
3. Orchestrator issues the final assignment plan (with optional user review/override before execution).
4. Each assigned agent executes its subtask through the full CERBERUS AI Harness (SOC skills, policy gates,
   untrusted fencing, injection canary, SOC memory, MCP tools, citation grounding, and waterfall traces).
5. Orchestrator synthesizes all verified findings into a unified executive report.
"""
from __future__ import annotations

import concurrent.futures
import json
import re
import secrets
import time
from typing import Any

from . import ai, db, harness, store
from .db import DATA_DIR, now
from .secrets_store import decrypt

SCHEMA = """
CREATE TABLE IF NOT EXISTS council_members (
    id INTEGER PRIMARY KEY,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member',
    agent_slug TEXT NOT NULL DEFAULT 'orchestrator',
    specialty TEXT NOT NULL DEFAULT '',
    provider_id INTEGER DEFAULT NULL,
    model_name TEXT NOT NULL DEFAULT '',
    fallback_chain_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS council_sessions (
    id TEXT PRIMARY KEY,
    task TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'deliberating',
    mode TEXT NOT NULL DEFAULT 'auto',
    routing_mode TEXT NOT NULL DEFAULT 'council_decides',
    orchestrator_slug TEXT NOT NULL DEFAULT 'orchestrator',
    final_plan_json TEXT NOT NULL DEFAULT '{}',
    final_synthesis TEXT NOT NULL DEFAULT '',
    grounding_score INTEGER NOT NULL DEFAULT 100,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    ms INTEGER NOT NULL DEFAULT 0,
    actor TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    finished_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_council_sessions_ts ON council_sessions(created_at DESC);

CREATE TABLE IF NOT EXISTS council_messages (
    id INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES council_sessions(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    phase TEXT NOT NULL,
    speaker_slug TEXT NOT NULL,
    speaker_name TEXT NOT NULL,
    speaker_role TEXT NOT NULL DEFAULT 'member',
    provider_name TEXT NOT NULL DEFAULT '',
    model_used TEXT NOT NULL DEFAULT '',
    fallback_used INTEGER NOT NULL DEFAULT 0,
    fallback_note TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    run_id TEXT NOT NULL DEFAULT '',
    latency_ms INTEGER NOT NULL DEFAULT 0,
    ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_council_messages_sess ON council_messages(session_id, seq);
"""

BUILTIN_MEMBERS: list[dict[str, Any]] = [
    {
        "slug": "orchestrator",
        "name": "Council Orchestrator",
        "role": "orchestrator",
        "agent_slug": "orchestrator",
        "specialty": "Chairs deliberation, decomposes complex SOC tasks, routes models/providers, resolves conflicts, and synthesizes final verified verdicts.",
        "enabled": True,
    },
    {
        "slug": "triage",
        "name": "L1 Triage Lead",
        "role": "member",
        "agent_slug": "triage",
        "specialty": "Rapid incident classification, severity scoring, false-positive filtering, blast-radius scoping, and SLA urgency.",
        "enabled": True,
    },
    {
        "slug": "investigator",
        "name": "L2 Forensic Hunter",
        "role": "member",
        "agent_slug": "investigator",
        "specialty": "Deep multi-source forensic hunting across Wazuh, Snort IDS, open-appsec WAF, Loki logs, and Prometheus metrics.",
        "enabled": True,
    },
    {
        "slug": "threat-intel",
        "name": "Threat Intel & Exposure",
        "role": "member",
        "agent_slug": "threat-intel",
        "specialty": "IOC pivoting, attack forecasting, CISA KEV / EPSS vulnerability prioritization, and patch urgency.",
        "enabled": True,
    },
    {
        "slug": "responder",
        "name": "Response & Containment",
        "role": "member",
        "agent_slug": "responder",
        "specialty": "Guarded containment proposals, server remediation commands, impact assessment, and rollback planning.",
        "enabled": True,
    },
    {
        "slug": "skeptic",
        "name": "Devil's Advocate (FP Skeptic)",
        "role": "member",
        "agent_slug": "triage",
        "specialty": "Adversarial false-positive challenger: tests alternative benign explanations (proxies, scanners, cron jobs, health checks), challenges weak citations, and prevents alert fatigue.",
        "enabled": True,
    },
]

_INTERJECTIONS: dict[str, list[dict]] = {}


def interject(session_id: str, text: str, actor: str) -> dict:
    """Queue a live Human-in-the-Council interjection for an active deliberation/execution session."""
    clean = store.text(text, 2000)
    if not clean:
        raise ValueError("Interjection text is required")
    item = {"text": clean, "actor": actor, "ts": now()}
    _INTERJECTIONS.setdefault(session_id, []).append(item)
    return item


def _drain_interjections(conn, session_id: str, seq: int) -> tuple[int, list[dict], str]:
    items = _INTERJECTIONS.pop(session_id, [])
    if not items:
        return seq, [], ""
    events = []
    lines = []
    for it in items:
        seq += 1
        events.append(_record_msg(
            conn,
            session_id=session_id,
            seq=seq,
            phase="human",
            speaker_slug="analyst",
            speaker_name=f"Analyst ({it['actor']})",
            speaker_role="human",
            content=it["text"],
        ))
        lines.append(f"- [{it['actor']}]: {it['text']}")
    return seq, events, "\n\nLIVE HUMAN ANALYST INTERJECTION (HIGHEST PRIORITY — FOLLOW THIS GUIDANCE):\n" + "\n".join(lines)

# Suggested model catalogs per provider kind so users can easily pick different models from the same provider
SUGGESTED_MODELS: dict[str, list[str]] = {
    "openai": ["gpt-4o", "gpt-4o-mini", "gpt-4.1", "gpt-4.1-mini", "o3-mini"],
    "anthropic": ["claude-3-7-sonnet-latest", "claude-3-5-sonnet-latest", "claude-3-5-haiku-latest"],
    "gemini": ["gemini-2.5-pro", "gemini-2.5-flash", "gemini-2.0-flash"],
    "groq": ["llama-3.3-70b-versatile", "llama-3.1-8b-instant", "mixtral-8x7b-32768"],
    "openrouter": ["anthropic/claude-3.7-sonnet", "openai/gpt-4o-mini", "google/gemini-2.5-flash", "meta-llama/llama-3.3-70b-instruct"],
    "nvidia": ["nvidia/nemotron-3.5-super-vl-120b-a12b", "openai/gpt-oss-20b", "meta/llama-3.3-70b-instruct", "qwen/qwen2.5-72b-instruct"],
    "ollama": ["llama3.1:8b", "qwen2.5:14b", "qwen2.5:32b", "deepseek-r1:14b"],
    "openai_compat": [],
}


def seed_defaults(conn) -> None:
    ts = now()
    for m in BUILTIN_MEMBERS:
        conn.execute(
            """INSERT OR IGNORE INTO council_members
               (slug, name, role, agent_slug, specialty, provider_id, model_name, fallback_chain_json, enabled, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                m["slug"], m["name"], m["role"], m["agent_slug"], m["specialty"],
                None, "", "[]", 1 if m.get("enabled", True) else 0, ts,
            ),
        )


def _load_providers_raw(conn) -> list[dict]:
    rows = conn.execute("SELECT * FROM ai_providers ORDER BY is_active DESC, id ASC").fetchall()
    return [{**dict(r), "api_key": decrypt(r["api_key"], DATA_DIR)} for r in rows]


def provider_catalog(conn) -> list[dict]:
    """Sanitized list of configured providers with selectable model suggestions (same-provider & cross-provider)."""
    rows = conn.execute(
        "SELECT id, name, kind, base_url, model, is_active FROM ai_providers ORDER BY is_active DESC, id ASC"
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["is_active"] = bool(d["is_active"])
        kind_key = (d.get("kind") or "").lower()
        base = (d.get("base_url") or "").lower()
        sugg = list(SUGGESTED_MODELS.get(kind_key, []))
        if "openrouter" in base:
            sugg = list(SUGGESTED_MODELS["openrouter"])
        elif "groq" in base:
            sugg = list(SUGGESTED_MODELS["groq"])
        elif "generativelanguage.googleapis.com" in base:
            sugg = list(SUGGESTED_MODELS["gemini"])
        elif "anthropic" in base:
            sugg = list(SUGGESTED_MODELS["anthropic"])
        elif "11434" in base or "ollama" in base:
            sugg = list(SUGGESTED_MODELS["ollama"])
        elif not sugg and "openai.com" in base:
            sugg = list(SUGGESTED_MODELS["openai"])
        models = []
        if d.get("model"):
            models.append(d["model"])
        for m in sugg:
            if m not in models:
                models.append(m)
        d["suggested_models"] = models
        out.append(d)
    return out


def list_members(conn, enabled_only: bool = False) -> list[dict]:
    sql = "SELECT * FROM council_members" + (" WHERE enabled = 1" if enabled_only else "") + " ORDER BY CASE role WHEN 'orchestrator' THEN 0 ELSE 1 END, id ASC"
    out = []
    for r in conn.execute(sql).fetchall():
        d = dict(r)
        d["enabled"] = bool(d.get("enabled", 1))
        try:
            d["fallback_chain"] = json.loads(d.pop("fallback_chain_json", "[]") or "[]")
        except Exception:
            d["fallback_chain"] = []
        out.append(d)
    return out


def get_member(conn, slug: str) -> dict | None:
    r = conn.execute("SELECT * FROM council_members WHERE slug = ?", (slug,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["enabled"] = bool(d.get("enabled", 1))
    try:
        d["fallback_chain"] = json.loads(d.pop("fallback_chain_json", "[]") or "[]")
    except Exception:
        d["fallback_chain"] = []
    return d


def save_member(conn, slug: str, data: dict) -> dict:
    existing = get_member(conn, slug)
    name = store.text(data.get("name") or (existing["name"] if existing else slug), 80)
    role = data.get("role") if data.get("role") in ("orchestrator", "member") else (existing["role"] if existing else "member")
    agent_slug = store.text(data.get("agent_slug") or (existing["agent_slug"] if existing else "orchestrator"), 60)
    specialty = store.text(data.get("specialty") if "specialty" in data else (existing["specialty"] if existing else ""), 600)
    raw_pid = data.get("provider_id")
    provider_id = int(raw_pid) if raw_pid not in (None, "", 0, "0") else None
    model_name = store.text(data.get("model_name") if "model_name" in data else (existing["model_name"] if existing else ""), 120)
    fb_raw = data.get("fallback_chain") if "fallback_chain" in data else (existing["fallback_chain"] if existing else [])
    fb_clean = []
    if isinstance(fb_raw, list):
        for item in fb_raw[:8]:
            if isinstance(item, dict):
                pid = item.get("provider_id")
                pid_int = int(pid) if pid not in (None, "", 0, "0") else None
                mname = store.text(item.get("model") or item.get("model_name"), 120)
                if pid_int or mname:
                    fb_clean.append({"provider_id": pid_int, "model": mname})
    enabled = 1 if data.get("enabled", existing["enabled"] if existing else True) else 0
    ts = now()
    if existing:
        conn.execute(
            """UPDATE council_members
               SET name=?, role=?, agent_slug=?, specialty=?, provider_id=?, model_name=?, fallback_chain_json=?, enabled=?, updated_at=?
               WHERE slug=?""",
            (name, role, agent_slug, specialty, provider_id, model_name, json.dumps(fb_clean), enabled, ts, slug),
        )
    else:
        clean_slug = re.sub(r"[^a-z0-9-]+", "-", slug.lower()).strip("-")[:48] or f"member-{secrets.token_hex(3)}"
        conn.execute(
            """INSERT INTO council_members
               (slug, name, role, agent_slug, specialty, provider_id, model_name, fallback_chain_json, enabled, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (clean_slug, name, role, agent_slug, specialty, provider_id, model_name, json.dumps(fb_clean), enabled, ts),
        )
        slug = clean_slug
    conn.commit()
    return get_member(conn, slug)


def diversified_model_pool(conn) -> list[dict]:
    """Return an ordered pool of distinct (provider, model) entries for multi-model diversity.

    Uses all configured providers first (different providers AND same-provider different models).
    If only a single provider is configured, expands using different suggested models on that same provider.
    """
    raw_providers = _load_providers_raw(conn)
    if not raw_providers:
        return []
    pool: list[dict] = []
    seen: set[tuple[int, str]] = set()
    for p in raw_providers:
        key = (p["id"], p.get("model", ""))
        if key not in seen:
            seen.add(key)
            pool.append({**p})
    # If only 1 configured provider entry exists, add same-provider alternative models
    if len(pool) == 1:
        cat = provider_catalog(conn)
        if cat:
            base = pool[0]
            for alt in (cat[0].get("suggested_models") or [])[1:5]:
                key = (base["id"], alt)
                if key not in seen:
                    seen.add(key)
                    pool.append({**base, "model": alt})
    return pool


def resolve_member_chain(
    conn,
    member: dict | None,
    *,
    recommended_provider_id: int | None = None,
    recommended_model: str = "",
    routing_mode: str = "council_decides",
    extra_fallbacks: list[dict] | None = None,
    slot_index: int | None = None,
) -> list[dict]:
    """Build ordered [primary, fallback1, fallback2, ...] provider dicts with per-entry model names.

    Supports:
    - Different models from the SAME provider (e.g. provider #1 + model A -> provider #1 + model B)
    - Different models from DIFFERENT providers (e.g. provider #1 -> provider #2 -> provider #3)
    - Automatic round-robin diversification via slot_index when seats are unpinned so every agent uses a distinct model.
    """
    raw_providers = _load_providers_raw(conn)
    if not raw_providers:
        return []
    by_id = {p["id"]: p for p in raw_providers}
    pool = diversified_model_pool(conn)
    default_prov = raw_providers[0]

    chain: list[dict] = []
    seen: set[tuple[int, str]] = set()

    def push(pid: int | None, model: str = "") -> None:
        base = by_id.get(pid) if pid in by_id else default_prov
        m = (model or "").strip() or base.get("model", "")
        key = (base["id"], m)
        if key in seen:
            return
        seen.add(key)
        chain.append({**base, "model": m})

    # 1. If council_decides and Orchestrator recommended a specific provider/model, put it first
    if routing_mode == "council_decides" and (recommended_provider_id or recommended_model):
        push(recommended_provider_id, recommended_model)

    # 2. Member's configured primary (provider_id + model_name)
    if member and (member.get("provider_id") or member.get("model_name")):
        push(member.get("provider_id"), member.get("model_name", ""))

    # 3. If no explicit primary yet and slot_index is given, assign a distinct model from the diversified pool!
    if not chain and slot_index is not None and pool:
        picked = pool[slot_index % len(pool)]
        push(picked["id"], picked.get("model", ""))

    # 4. If user_pinned and Orchestrator also had a recommendation, keep it as secondary
    if routing_mode != "council_decides" and (recommended_provider_id or recommended_model):
        push(recommended_provider_id, recommended_model)

    # 5. Member's explicit fallback chain (same-provider different models or different providers)
    if member:
        for fb in (member.get("fallback_chain") or []):
            push(fb.get("provider_id"), fb.get("model") or fb.get("model_name") or "")

    # 6. Any session-level extra fallbacks
    for fb in (extra_fallbacks or []):
        push(fb.get("provider_id"), fb.get("model") or fb.get("model_name") or "")

    # 7. Append remaining diversified pool entries as automatic failover safety net
    for p in pool:
        push(p["id"], p.get("model", ""))

    return chain


def _council_chat(
    conn,
    chain: list[dict],
    messages: list[dict],
    *,
    purpose: str,
    actor: str,
    session_id: str,
) -> tuple[str, str, str, bool, str]:
    """Call LLM with ordered fallback across same-provider models and cross-provider backups (with 60s cooldowns)."""
    from . import soc_studio
    if not chain:
        raise ai.AIError("No AI provider is active. Configure one under AI Providers first.")
    ordered = soc_studio.deprioritize_cooled_providers(list(chain))
    last_err = None
    attempts: list[str] = []
    for idx, prov in enumerate(ordered):
        try:
            with ai.usage(purpose, actor, run_id=session_id):
                msg = ai.chat_completion(prov, messages, None)
            if prov.get("id"):
                soc_studio.record_provider_success(prov["id"])
            content = (msg.get("content") or "").strip()
            fb_used = idx > 0
            fb_note = f"Fallback after {', '.join(attempts)} -> {prov['name']} ({prov['model']})" if fb_used else ""
            return content, prov.get("name", ""), prov.get("model", ""), fb_used, fb_note
        except ai.AIError as exc:
            last_err = exc
            if prov.get("id"):
                soc_studio.record_provider_error(prov["id"], prov.get("name", ""), str(exc))
            attempts.append(f"{prov.get('name', '?')}:{prov.get('model', '?')} ({str(exc)[:60]})")
            if idx + 1 < len(ordered):
                continue
            raise last_err
    raise ai.AIError("All providers in the council fallback chain failed.")


def _extract_json(text: str) -> dict | None:
    if not text:
        return None
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    candidates = [fenced.group(1)] if fenced else []
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        candidates.append(text[start : end + 1])
    for c in candidates:
        try:
            obj = json.loads(c)
            if isinstance(obj, dict):
                return obj
        except Exception:
            continue
    return None


def _record_msg(
    conn,
    *,
    session_id: str,
    seq: int,
    phase: str,
    speaker_slug: str,
    speaker_name: str,
    speaker_role: str,
    provider_name: str = "",
    model_used: str = "",
    fallback_used: bool = False,
    fallback_note: str = "",
    content: str = "",
    metadata: dict | None = None,
    run_id: str = "",
    latency_ms: int = 0,
) -> dict:
    ts = now()
    conn.execute(
        """INSERT INTO council_messages
           (session_id, seq, phase, speaker_slug, speaker_name, speaker_role, provider_name, model_used,
            fallback_used, fallback_note, content, metadata_json, run_id, latency_ms, ts)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            session_id, seq, phase, speaker_slug, speaker_name, speaker_role,
            provider_name, model_used, 1 if fallback_used else 0, fallback_note,
            content, json.dumps(metadata or {}), run_id, latency_ms, ts,
        ),
    )
    conn.commit()
    return {
        "type": "message",
        "session_id": session_id,
        "seq": seq,
        "phase": phase,
        "speaker_slug": speaker_slug,
        "speaker_name": speaker_name,
        "speaker_role": speaker_role,
        "provider_name": provider_name,
        "model_used": model_used,
        "fallback_used": fallback_used,
        "fallback_note": fallback_note,
        "content": content,
        "metadata": metadata or {},
        "run_id": run_id,
        "latency_ms": latency_ms,
        "ts": ts,
    }


def list_sessions(conn, limit: int = 30) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM council_sessions ORDER BY created_at DESC LIMIT ?", (limit,)
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["final_plan"] = json.loads(d.pop("final_plan_json", "{}") or "{}")
        except Exception:
            d["final_plan"] = {}
        out.append(d)
    return out


def get_session(conn, session_id: str) -> dict | None:
    r = conn.execute("SELECT * FROM council_sessions WHERE id = ?", (session_id,)).fetchone()
    if not r:
        return None
    d = dict(r)
    try:
        d["final_plan"] = json.loads(d.pop("final_plan_json", "{}") or "{}")
    except Exception:
        d["final_plan"] = {}
    msgs = []
    for m in conn.execute(
        "SELECT * FROM council_messages WHERE session_id = ? ORDER BY seq ASC, id ASC", (session_id,)
    ).fetchall():
        md = dict(m)
        md["fallback_used"] = bool(md.get("fallback_used", 0))
        try:
            md["metadata"] = json.loads(md.pop("metadata_json", "{}") or "{}")
        except Exception:
            md["metadata"] = {}
        msgs.append(md)
    d["messages"] = msgs
    all_text = (d.get("task") or "") + "\n" + (d.get("final_synthesis") or "") + "\n" + "\n".join(m.get("content") or "" for m in msgs)
    d["entities"] = harness.extract_entities(all_text)
    return d


def summary(conn) -> dict:
    members = list_members(conn)
    sessions = list_sessions(conn, 30)
    providers = provider_catalog(conn)
    skills = harness.list_skills(conn, enabled_only=True)
    agents = harness.list_agents(conn)
    completed = [s for s in sessions if s["status"] == "completed"]
    avg_g = round(sum(s["grounding_score"] for s in completed) / len(completed)) if completed else 100
    return {
        "members": members,
        "sessions": sessions,
        "providers": providers,
        "skills": [{"slug": s["slug"], "name": s["name"], "category": s["category"]} for s in skills],
        "agents": [{"slug": a["slug"], "name": a["name"], "risk_policy": a["risk_policy"]} for a in agents],
        "stats": {
            "total_sessions": len(sessions),
            "active_members": sum(1 for m in members if m["enabled"]),
            "total_members": len(members),
            "providers_available": len(providers),
            "avg_grounding": avg_g,
        },
    }


def _normalize_plan(raw_plan: dict | None, task: str, members: list[dict], skills: list[dict], providers: list[dict]) -> dict:
    """Validate and normalize Orchestrator's assignment plan; falls back safely if LLM output was unstructured."""
    member_by_slug = {m["slug"]: m for m in members}
    non_orch = [m for m in members if m["role"] != "orchestrator"] or members
    skill_slugs = {s["slug"] for s in skills}
    prov_ids = {p["id"] for p in providers}

    assignments = []
    if isinstance(raw_plan, dict) and isinstance(raw_plan.get("assignments"), list):
        for idx, item in enumerate(raw_plan["assignments"][:6]):
            if not isinstance(item, dict):
                continue
            mslug = str(item.get("assigned_member") or "").strip()
            m = member_by_slug.get(mslug) or non_orch[idx % len(non_orch)]
            sk = str(item.get("skill_slug") or "").strip()
            if sk not in skill_slugs:
                sk = ""
            rpid = item.get("recommended_provider_id")
            try:
                rpid = int(rpid) if rpid not in (None, "", 0, "0") else None
            except Exception:
                rpid = None
            if rpid not in prov_ids:
                rpid = None
            rmodel = store.text(item.get("recommended_model"), 120)
            assignments.append({
                "subtask_id": f"T{idx + 1}",
                "title": store.text(item.get("title") or f"Subtask {idx + 1}", 140),
                "assigned_member": m["slug"],
                "assigned_name": m["name"],
                "agent_slug": m["agent_slug"],
                "skill_slug": sk,
                "prompt": store.text(item.get("prompt") or task, 2000),
                "recommended_provider_id": rpid,
                "recommended_model": rmodel,
                "rationale": store.text(item.get("rationale"), 300),
                "parallel_group": store.text(item.get("parallel_group") or "wave-1", 40),
            })

    if not assignments:
        # Deterministic fallback plan using enabled specialist members with diversified models
        chosen = non_orch[:2] if len(non_orch) >= 2 else non_orch[:1]
        for idx, m in enumerate(chosen):
            p_pick = providers[(idx + 1) % len(providers)] if providers else None
            assignments.append({
                "subtask_id": f"T{idx + 1}",
                "title": f"{m['name']} investigation",
                "assigned_member": m["slug"],
                "assigned_name": m["name"],
                "agent_slug": m["agent_slug"],
                "skill_slug": "",
                "prompt": f"From your specialty ({m['specialty']}), investigate the following task with primary evidence:\n{task}",
                "recommended_provider_id": m.get("provider_id") or (p_pick["id"] if p_pick else None),
                "recommended_model": m.get("model_name") or (p_pick["model"] if p_pick else ""),
                "rationale": "Default specialist assignment with diverse provider/model routing.",
                "parallel_group": "wave-1",
            })

    # Enforce model diversity when multiple providers/models exist so subtasks don't all hit the exact same model
    if len(assignments) > 1 and providers:
        # Build flat list of distinct (provider_id, model) options
        diverse_opts: list[tuple[int, str]] = []
        seen_opt: set[tuple[int, str]] = set()
        for p in providers:
            key = (p["id"], p["model"])
            if key not in seen_opt:
                seen_opt.add(key)
                diverse_opts.append(key)
        if len(diverse_opts) == 1 and providers[0].get("suggested_models"):
            pid0 = providers[0]["id"]
            for sm in providers[0]["suggested_models"]:
                if (pid0, sm) not in seen_opt:
                    seen_opt.add((pid0, sm))
                    diverse_opts.append((pid0, sm))
        if len(diverse_opts) > 1:
            used_pairs: set[tuple[int | None, str]] = set()
            for idx, a in enumerate(assignments):
                pair = (a.get("recommended_provider_id"), a.get("recommended_model") or "")
                if not pair[0] or pair in used_pairs:
                    # Pick an unused (provider_id, model) from diverse_opts
                    pick = next((o for o in diverse_opts if o not in used_pairs), diverse_opts[idx % len(diverse_opts)])
                    a["recommended_provider_id"], a["recommended_model"] = pick
                    pair = pick
                used_pairs.add(pair)

    return {
        "decision_summary": store.text(
            (raw_plan or {}).get("decision_summary")
            or f"Assigned {len(assignments)} focused subtask(s) across the council based on specialist capabilities.",
            600,
        ),
        "assignments": assignments,
    }


def _execute_plan_core(
    conn,
    session: dict,
    *,
    actor: str,
    tz_minutes: int = 0,
    plan_override: dict | None = None,
    seq_start: int = 0,
):
    """Generator executing the finalized Council plan via full CERBERUS Harness + final Orchestrator synthesis."""
    session_id = session["id"]
    started = time.monotonic()
    seq = seq_start
    members = list_members(conn, enabled_only=True)
    member_by_slug = {m["slug"]: m for m in members}
    orchestrator = next((m for m in members if m["role"] == "orchestrator"), members[0])
    routing_mode = session.get("routing_mode") or "council_decides"
    plan = plan_override or session.get("final_plan") or {}
    assignments = plan.get("assignments") or []
    opts = plan.get("_options") or {}
    enable_swarm = bool(opts.get("enable_swarm", False))
    swarm_workers = max(2, min(4, int(opts.get("swarm_workers") or 2)))
    allow_subagents = bool(opts.get("allow_subagents", True))
    enable_loop = bool(opts.get("enable_loop", False))
    max_loop_rounds = max(1, min(3, int(opts.get("max_loop_rounds") or 2)))
    enable_voting = bool(opts.get("enable_voting", True))
    dry_run = bool(opts.get("dry_run", False))

    if plan_override:
        conn.execute(
            "UPDATE council_sessions SET final_plan_json = ? WHERE id = ?",
            (json.dumps(plan), session_id),
        )
    conn.execute("UPDATE council_sessions SET status = 'executing' WHERE id = ?", (session_id,))
    conn.commit()
    mode_tag = f" (Swarm ×{swarm_workers})" if enable_swarm else ""
    yield {"type": "phase", "phase": "executing", "label": f"Executing {len(assignments)} assigned task(s){mode_tag} via AI Harness…"}

    # Group assignments by parallel_group preserving order
    waves: list[tuple[str, list[dict]]] = []
    for a in assignments:
        grp = a.get("parallel_group") or "wave-1"
        if waves and waves[-1][0] == grp:
            waves[-1][1].append(a)
        else:
            waves.append((grp, [a]))

    exec_results: list[dict] = []

    def _run_one(assign_idx: int, assign: dict) -> dict:
        m = member_by_slug.get(assign["assigned_member"])
        t0 = time.monotonic()
        with db.connect() as sub_conn:
            chain = resolve_member_chain(
                sub_conn,
                m,
                recommended_provider_id=assign.get("recommended_provider_id"),
                recommended_model=assign.get("recommended_model", ""),
                routing_mode=routing_mode,
                slot_index=assign_idx + 1,
            )
            aslug = assign.get("agent_slug") or (m["agent_slug"] if m else "orchestrator")
            if enable_swarm:
                run = None
                for ev in harness.execute_swarm_stream(
                    sub_conn,
                    prompt=assign["prompt"],
                    actor=actor,
                    worker_count=swarm_workers,
                    synthesizer_slug=aslug,
                    allow_subagents=allow_subagents,
                    tz_minutes=tz_minutes,
                    providers_override=chain,
                ):
                    if ev.get("type") == "final":
                        run = ev.get("run")
            else:
                run = harness.execute_run(
                    sub_conn,
                    prompt=assign["prompt"],
                    actor=actor,
                    agent_slug=aslug,
                    skill_slug=assign.get("skill_slug") or "",
                    trigger_source="council",
                    tz_minutes=tz_minutes,
                    providers_override=chain,
                    allow_subagents=allow_subagents,
                    max_depth=2,
                    dry_run=dry_run,
                )
            children = []
            if run and run.get("id"):
                full = harness.get_run(sub_conn, run["id"])
                children = [
                    {"id": c["id"], "agent_slug": c["agent_slug"], "status": c["status"], "grounding_score": c.get("grounding_score", 100)}
                    for c in (full.get("children") or [])
                ] if full else []
        return {
            "assignment": assign,
            "member": m,
            "run": run,
            "children": children,
            "swarm": enable_swarm,
            "provider_name": chain[0]["name"] if chain else "",
            "latency_ms": int((time.monotonic() - t0) * 1000),
        }

    flat_idx = 0
    for wave_name, wave_items in waves:
        indexed_items = [(flat_idx + i, it) for i, it in enumerate(wave_items)]
        flat_idx += len(wave_items)
        if len(indexed_items) == 1:
            batch = [_run_one(indexed_items[0][0], indexed_items[0][1])]
        else:
            batch = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(indexed_items))) as pool:
                futs = [pool.submit(_run_one, idx, item) for idx, item in indexed_items]
                for fut in concurrent.futures.as_completed(futs):
                    batch.append(fut.result())

        for item in batch:
            exec_results.append(item)
            assign = item["assignment"]
            run = item["run"] or {}
            m = item["member"] or {"slug": assign["assigned_member"], "name": assign.get("assigned_name", assign["assigned_member"]), "role": "member"}
            seq += 1
            yield _record_msg(
                conn,
                session_id=session_id,
                seq=seq,
                phase="execution",
                speaker_slug=m["slug"],
                speaker_name=m["name"],
                speaker_role=m.get("role", "member"),
                provider_name=item["provider_name"],
                model_used=run.get("model", ""),
                content=run.get("reply") or run.get("error") or "(no output)",
                metadata={
                    "subtask_id": assign["subtask_id"],
                    "title": assign["title"],
                    "status": run.get("status", "unknown"),
                    "grounding_score": run.get("grounding_score", 100),
                    "tool_calls": run.get("tool_calls", 0),
                    "policy_blocks": run.get("policy_blocks", 0),
                    "skill_slugs": run.get("skill_slugs", []),
                    "wave": wave_name,
                    "swarm": item.get("swarm", False),
                    "subagents": item.get("children") or [],
                },
                run_id=run.get("id", ""),
                latency_ms=item["latency_ms"],
            )

    # Drain any live analyst interjections before Orchestrator Final Synthesis
    seq, human_evs, human_note = _drain_interjections(conn, session_id, seq)
    for he in human_evs:
        yield he

    # Phase 4: Orchestrator Final Synthesis
    conn.execute("UPDATE council_sessions SET status = 'synthesizing' WHERE id = ?", (session_id,))
    conn.commit()
    yield {"type": "phase", "phase": "synthesizing", "label": "Orchestrator synthesizing verified council findings…"}

    orch_chain = resolve_member_chain(conn, orchestrator, routing_mode=routing_mode)
    findings_blob = "\n\n".join(
        f"### [{r['assignment']['subtask_id']}] {r['assignment']['title']} — {r['assignment'].get('assigned_name', r['assignment']['assigned_member'])} "
        f"(Trace: {r['run'].get('id', '—')}, Grounding: {r['run'].get('grounding_score', 100)}%, Tools: {r['run'].get('tool_calls', 0)})\n"
        f"{(r['run'].get('reply') or r['run'].get('error') or '')[:3500]}"
        for r in exec_results
    )
    t0 = time.monotonic()
    synth_text, prov_name, model_used, fb_used, fb_note = _council_chat(
        conn,
        orch_chain,
        [
            {
                "role": "system",
                "content": (
                    "You are the CERBERUS SOC Council Orchestrator. Synthesize the verified findings from your council agents into one crisp, "
                    "executive-grade SOC verdict. Preserve exact incident/event/run IDs, highlight confirmed threats vs. benign noise, "
                    "note any disagreements resolved, and provide a prioritized action plan."
                ),
            },
            {
                "role": "user",
                "content": f"ORIGINAL TASK:\n{session['task']}{human_note}\n\nVERIFIED AGENT REPORTS:\n{findings_blob}",
            },
        ],
        purpose="council:synthesis",
        actor=actor,
        session_id=session_id,
    )
    seq += 1
    yield _record_msg(
        conn,
        session_id=session_id,
        seq=seq,
        phase="synthesis",
        speaker_slug=orchestrator["slug"],
        speaker_name=orchestrator["name"],
        speaker_role="orchestrator",
        provider_name=prov_name,
        model_used=model_used,
        fallback_used=fb_used,
        fallback_note=fb_note,
        content=synth_text,
        latency_ms=int((time.monotonic() - t0) * 1000),
    )

    # Optional Phase 5: Agent-in-the-Loop Critic Verification & Refinement
    if enable_loop:
        for lround in range(1, max_loop_rounds + 1):
            yield {"type": "phase", "phase": "critic", "label": f"Agent-in-Loop Critic verifying synthesis (round {lround}/{max_loop_rounds})…"}
            critic_member = member_by_slug.get("triage") or orchestrator
            critic_chain = resolve_member_chain(conn, critic_member, routing_mode=routing_mode, slot_index=lround + 2)
            crit = harness.evaluate_output_with_critic(
                conn,
                task=session["task"],
                candidate_reply=synth_text,
                actor=actor,
                critic_slug=critic_member["agent_slug"],
                run_id=session_id,
                providers_override=critic_chain,
            )
            passed = crit["verdict"] == "PASS" or crit["score"] >= 85
            seq += 1
            gaps_md = "\n".join(f"- {g}" for g in crit["gaps"])
            crit_body = f"**Verdict: {crit['verdict']} ({crit['score']}/100)**\n\n{crit['summary']}" + (f"\n\n**Gaps identified:**\n{gaps_md}" if gaps_md else "")
            yield _record_msg(
                conn,
                session_id=session_id,
                seq=seq,
                phase="critic",
                speaker_slug="critic",
                speaker_name=f"Agent-in-Loop Critic (Round {lround})",
                speaker_role="member",
                provider_name=critic_chain[0]["name"] if critic_chain else "",
                model_used=crit["model"],
                content=crit_body,
                metadata={"score": crit["score"], "verdict": crit["verdict"], "passed": passed, "round": lround},
                latency_ms=crit["latency_ms"],
            )
            if passed or lround >= max_loop_rounds:
                break
            # Dispatch targeted refinement pass via Harness
            yield {"type": "phase", "phase": "executing", "label": f"Agent-in-Loop refining gaps (round {lround + 1})…"}
            t_ref = time.monotonic()
            ref_run = harness.execute_run(
                conn,
                prompt=(
                    f"ORIGINAL COUNCIL MISSION:\n{session['task']}\n\n"
                    f"CURRENT SYNTHESIS (Critic Score {crit['score']}/100):\n{synth_text[:2800]}\n\n"
                    f"CRITIC GAPS TO CLOSE:\n{gaps_md or crit['summary']}\n\n"
                    f"INSTRUCTIONS:\n{crit['next_instructions'] or 'Verify missing telemetry and produce a refined, complete report.'}"
                ),
                actor=actor,
                agent_slug=orchestrator["agent_slug"],
                trigger_source="council-loop",
                tz_minutes=tz_minutes,
                providers_override=orch_chain,
                allow_subagents=allow_subagents,
                max_depth=2,
            )
            synth_text = ref_run.get("reply") or synth_text
            seq += 1
            yield _record_msg(
                conn,
                session_id=session_id,
                seq=seq,
                phase="synthesis",
                speaker_slug=orchestrator["slug"],
                speaker_name=f"{orchestrator['name']} (Refined Round {lround + 1})",
                speaker_role="orchestrator",
                provider_name=orch_chain[0]["name"] if orch_chain else "",
                model_used=ref_run.get("model", ""),
                content=synth_text,
                metadata={"grounding_score": ref_run.get("grounding_score", 100), "round": lround + 1},
                run_id=ref_run.get("id", ""),
                latency_ms=int((time.monotonic() - t_ref) * 1000),
            )

    # Optional Phase 6: Weighted Consensus Voting across Council Seats
    if enable_voting:
        voters = [m for m in members if m["role"] != "orchestrator"][:4] or [orchestrator]
        yield {"type": "phase", "phase": "voting", "label": f"Council casting weighted consensus votes ({len(voters)} seats)…"}

        def _cast_vote(slot: int, m: dict) -> dict:
            with db.connect() as v_conn:
                vchain = resolve_member_chain(v_conn, m, routing_mode=routing_mode, slot_index=slot + 1)
                raw_v, vp, vm, _, _ = _council_chat(
                    v_conn,
                    vchain,
                    [
                        {
                            "role": "system",
                            "content": (
                                f"You are {m['name']} ({m['specialty']}) casting your final Council Consensus Vote.\n"
                                "Return ONLY valid JSON:\n"
                                '{"verdict": "TRUE_POSITIVE"|"FALSE_POSITIVE"|"NEEDS_ESCALATION"|"BENIGN_ACTIVITY", '
                                '"confidence": 0-100, "rationale": "1 crisp sentence explaining your vote"}'
                            ),
                        },
                        {"role": "user", "content": f"MISSION:\n{session['task']}\n\nFINAL SYNTHESIS:\n{synth_text[:3000]}"},
                    ],
                    purpose=f"council:vote:{m['slug']}",
                    actor=actor,
                    session_id=session_id,
                )
            obj = _extract_json(raw_v) or {}
            verdict = str(obj.get("verdict") or "NEEDS_ESCALATION").upper()
            if verdict not in ("TRUE_POSITIVE", "FALSE_POSITIVE", "NEEDS_ESCALATION", "BENIGN_ACTIVITY"):
                verdict = "NEEDS_ESCALATION"
            conf = max(10, min(100, int(obj.get("confidence") or 75)))
            return {
                "member_slug": m["slug"],
                "member_name": m["name"],
                "provider_name": vp,
                "model_used": vm,
                "verdict": verdict,
                "confidence": conf,
                "rationale": store.text(obj.get("rationale") or raw_v[:160], 240),
            }

        votes: list[dict] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(voters))) as pool:
            futs = [pool.submit(_cast_vote, i, m) for i, m in enumerate(voters)]
            for fut in concurrent.futures.as_completed(futs):
                votes.append(fut.result())

        # Weighted tally by confidence
        weights: dict[str, int] = {}
        counts: dict[str, int] = {}
        for v in votes:
            weights[v["verdict"]] = weights.get(v["verdict"], 0) + v["confidence"]
            counts[v["verdict"]] = counts.get(v["verdict"], 0) + 1
        top_verdict = max(weights.items(), key=lambda kv: kv[1])[0] if weights else "NEEDS_ESCALATION"
        total_w = sum(weights.values()) or 1
        consensus_pct = round(100 * weights.get(top_verdict, 0) / total_w)
        avg_conf = round(sum(v["confidence"] for v in votes) / len(votes)) if votes else 80
        split_vote = len(counts) > 1 and consensus_pct < 70
        consensus = {
            "verdict": top_verdict,
            "agreement_pct": consensus_pct,
            "avg_confidence": avg_conf,
            "split_vote": split_vote,
            "counts": counts,
            "votes": votes,
        }
        plan["_consensus"] = consensus
        conn.execute("UPDATE council_sessions SET final_plan_json = ? WHERE id = ?", (json.dumps(plan), session_id))
        conn.commit()
        seq += 1
        vote_md = "\n".join(
            f"- **{v['member_name']}** (`{v['verdict']}`, {v['confidence']}% via `{v['model_used']}`): {v['rationale']}"
            for v in votes
        )
        yield _record_msg(
            conn,
            session_id=session_id,
            seq=seq,
            phase="vote",
            speaker_slug="consensus",
            speaker_name=f"Council Consensus ({top_verdict.replace('_', ' ')} · {consensus_pct}%)",
            speaker_role="orchestrator",
            content=vote_md,
            metadata={"consensus": consensus},
        )

    grounding_scores = [int(r["run"].get("grounding_score", 100)) for r in exec_results if r.get("run")]
    avg_g = round(sum(grounding_scores) / len(grounding_scores)) if grounding_scores else 100
    total_tokens = sum(int(r["run"].get("total_tokens", 0)) for r in exec_results if r.get("run"))
    total_ms = int((time.monotonic() - started) * 1000) + int(session.get("ms") or 0)

    conn.execute(
        """UPDATE council_sessions
           SET status = 'completed', final_synthesis = ?, grounding_score = ?, total_tokens = ?, ms = ?, finished_at = ?
           WHERE id = ?""",
        (synth_text, avg_g, total_tokens, total_ms, now(), session_id),
    )
    conn.commit()
    yield {"type": "final", "session": get_session(conn, session_id)}


def run_council_stream(
    conn,
    *,
    task: str,
    actor: str,
    mode: str = "auto",
    routing_mode: str = "council_decides",
    member_slugs: list[str] | None = None,
    enable_swarm: bool = False,
    swarm_workers: int = 2,
    allow_subagents: bool = True,
    enable_loop: bool = False,
    max_loop_rounds: int = 2,
    enable_voting: bool = True,
    dry_run: bool = False,
    tz_minutes: int = 0,
):
    """Live SSE generator: Deliberation -> Orchestrator Decision -> (Optional Pause) -> Harness Execution -> Synthesis."""
    task = store.text(task, 3000)
    if not task:
        raise ValueError("Task prompt is required")
    mode = mode if mode in ("auto", "plan_only") else "auto"
    routing_mode = routing_mode if routing_mode in ("council_decides", "user_pinned") else "council_decides"

    providers = provider_catalog(conn)
    if not providers:
        raise ai.AIError("No AI provider is active. Configure one under AI Providers first.")

    all_members = list_members(conn, enabled_only=True)
    orchestrator = next((m for m in all_members if m["role"] == "orchestrator"), all_members[0])
    if member_slugs:
        slug_set = set(member_slugs)
        specialists = [m for m in all_members if m["role"] != "orchestrator" and m["slug"] in slug_set]
    else:
        specialists = [m for m in all_members if m["role"] != "orchestrator"]
    if not specialists:
        specialists = [orchestrator]
    active_roster = [orchestrator] + [m for m in specialists if m["slug"] != orchestrator["slug"]]

    skills = harness.list_skills(conn, enabled_only=True)
    memories = harness.list_memories(conn, enabled_only=True)
    session_id = f"CNC-{secrets.token_hex(4)}"
    started = time.monotonic()
    conn.execute(
        """INSERT INTO council_sessions
           (id, task, status, mode, routing_mode, orchestrator_slug, actor, created_at)
           VALUES (?,?,?,?,?,?,?,?)""",
        (session_id, task, "deliberating", mode, routing_mode, orchestrator["slug"], actor, now()),
    )
    conn.commit()
    yield {"type": "session_start", "session_id": session_id, "mode": mode, "routing_mode": routing_mode, "members": [m["name"] for m in active_roster]}

    seq = 0
    try:
        # ── Phase 1: Council Deliberation (Specialists discuss & bid in parallel) ──
        yield {"type": "phase", "phase": "deliberating", "label": f"Council deliberating ({len(specialists)} specialist agents)…"}
        provider_menu = "\n".join(
            f"- provider_id={p['id']} | {p['name']} ({p['kind']}) | models: {', '.join(p['suggested_models'][:5])}"
            for p in providers
        )
        skill_menu = ", ".join(f"{s['slug']} ({s['name']})" for s in skills) or "none"
        mem_hint = "\n".join(f"- [{m['scope']}] {m['content']}" for m in memories[:5]) or "None"
        roster_desc = "\n".join(f"- {m['slug']} ({m['name']}): {m['specialty']}" for m in specialists)

        def _deliberate(slot: int, member: dict) -> dict:
            t0 = time.monotonic()
            with db.connect() as sub_conn:
                chain = resolve_member_chain(sub_conn, member, routing_mode=routing_mode, slot_index=slot)
                content, pname, mname, fb_used, fb_note = _council_chat(
                    sub_conn,
                    chain,
                    [
                        {
                            "role": "system",
                            "content": (
                                f"You are {member['name']} (slug: {member['slug']}) on the CERBERUS AI SOC Council.\n"
                                f"Your specialty: {member['specialty']}\n"
                                f"Other council members:\n{roster_desc}\n"
                                f"Available Harness SOC Skills: {skill_menu}\n"
                                f"Available Providers & Models:\n{provider_menu}\n\n"
                                "In 4-6 concise bullet points, discuss this task with the council:\n"
                                "1. Which exact part of the task YOU should own (or whether you should defer to another member).\n"
                                "2. Which Harness SOC skill and telemetry tools you will use.\n"
                                "3. Which model tier/provider (fast vs. deep reasoning) fits your subtask best.\n"
                                "4. Any handoff or dependency on another council member."
                            ),
                        },
                        {"role": "user", "content": f"COUNCIL TASK:\n{task}\n\nKNOWN SOC MEMORY:\n{mem_hint}"},
                    ],
                    purpose=f"council:discuss:{member['slug']}",
                    actor=actor,
                    session_id=session_id,
                )
            return {
                "member": member,
                "content": content,
                "provider_name": pname,
                "model_used": mname,
                "fallback_used": fb_used,
                "fallback_note": fb_note,
                "latency_ms": int((time.monotonic() - t0) * 1000),
            }

        discussions: list[dict] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(specialists))) as pool:
            futs = [pool.submit(_deliberate, idx + 1, m) for idx, m in enumerate(specialists)]
            for fut in concurrent.futures.as_completed(futs):
                res = fut.result()
                discussions.append(res)
                seq += 1
                yield _record_msg(
                    conn,
                    session_id=session_id,
                    seq=seq,
                    phase="discussion",
                    speaker_slug=res["member"]["slug"],
                    speaker_name=res["member"]["name"],
                    speaker_role="member",
                    provider_name=res["provider_name"],
                    model_used=res["model_used"],
                    fallback_used=res["fallback_used"],
                    fallback_note=res["fallback_note"],
                    content=res["content"],
                    latency_ms=res["latency_ms"],
                )

        # Drain any live human analyst interjection before Orchestrator Decision
        seq, human_evs, human_note = _drain_interjections(conn, session_id, seq)
        for he in human_evs:
            yield he

        # ── Phase 2: Orchestrator Final Decision (Task Allocation + Model Routing) ──
        conn.execute("UPDATE council_sessions SET status = 'deciding' WHERE id = ?", (session_id,))
        conn.commit()
        yield {"type": "phase", "phase": "deciding", "label": "Orchestrator finalizing task assignments & model routing…"}

        transcript = "\n\n".join(
            f"### {d['member']['name']} (`{d['member']['slug']}`, ran on {d['provider_name']} / {d['model_used']})\n{d['content']}"
            for d in discussions
        )
        orch_chain = resolve_member_chain(conn, orchestrator, routing_mode=routing_mode)
        t0 = time.monotonic()
        dec_raw, pname, mname, fb_used, fb_note = _council_chat(
            conn,
            orch_chain,
            [
                {
                    "role": "system",
                    "content": (
                        "You are the CERBERUS AI SOC Council Orchestrator.\n"
                        "Based on the agents' discussion, make the FINAL binding decision on who does which subtask, which Harness skill they use, "
                        "and which provider_id + model best fits each subtask.\n"
                        "MODEL DIVERSITY RULE: Assign a DIFFERENT provider_id/model to each subtask (using different providers OR different models from the same provider from Available Providers & Models) — do NOT repeat the exact same model for every subtask.\n"
                        f"Routing mode: {routing_mode}.\n"
                        f"Available Members:\n{roster_desc}\n"
                        f"Available Harness Skills: {skill_menu}\n"
                        f"Available Providers & Models:\n{provider_menu}\n\n"
                        "Return ONLY valid JSON with this exact schema:\n"
                        "{\n"
                        '  "decision_summary": "2-3 sentence summary of who owns what and why",\n'
                        '  "assignments": [\n'
                        "    {\n"
                        '      "title": "Short subtask title",\n'
                        '      "assigned_member": "exact member slug from Available Members",\n'
                        '      "skill_slug": "matching skill slug or empty string",\n'
                        '      "prompt": "Clear, self-contained investigation prompt for this agent",\n'
                        '      "recommended_provider_id": 1,\n'
                        '      "recommended_model": "model name from Available Providers",\n'
                        '      "rationale": "Why this member and model",\n'
                        '      "parallel_group": "wave-1 or wave-2"\n'
                        "    }\n"
                        "  ]\n"
                        "}\n"
                        "Keep assignments focused (1 to 4 subtasks). Do not assign duplicate work."
                    ),
                },
                {"role": "user", "content": f"TASK:\n{task}{human_note}\n\nCOUNCIL DISCUSSION:\n{transcript}"},
            ],
            purpose="council:decision",
            actor=actor,
            session_id=session_id,
        )
        plan = _normalize_plan(_extract_json(dec_raw), task, active_roster, skills, providers)
        plan["_options"] = {
            "enable_swarm": bool(enable_swarm),
            "swarm_workers": max(2, min(4, int(swarm_workers or 2))),
            "allow_subagents": bool(allow_subagents),
            "enable_loop": bool(enable_loop),
            "max_loop_rounds": max(1, min(3, int(max_loop_rounds or 2))),
            "enable_voting": bool(enable_voting),
            "dry_run": bool(dry_run),
        }
        conn.execute(
            "UPDATE council_sessions SET final_plan_json = ?, ms = ? WHERE id = ?",
            (json.dumps(plan), int((time.monotonic() - started) * 1000), session_id),
        )
        conn.commit()

        seq += 1
        yield _record_msg(
            conn,
            session_id=session_id,
            seq=seq,
            phase="decision",
            speaker_slug=orchestrator["slug"],
            speaker_name=orchestrator["name"],
            speaker_role="orchestrator",
            provider_name=pname,
            model_used=mname,
            fallback_used=fb_used,
            fallback_note=fb_note,
            content=plan["decision_summary"],
            metadata={"plan": plan},
            latency_ms=int((time.monotonic() - t0) * 1000),
        )

        if mode == "plan_only":
            conn.execute("UPDATE council_sessions SET status = 'awaiting_approval' WHERE id = ?", (session_id,))
            conn.commit()
            yield {"type": "plan_ready", "session": get_session(conn, session_id)}
            return

        # ── Phase 3 & 4: Execute via Harness + Synthesize ──
        yield from _execute_plan_core(conn, get_session(conn, session_id), actor=actor, tz_minutes=tz_minutes, seq_start=seq)
    except Exception as exc:
        conn.execute(
            "UPDATE council_sessions SET status = 'failed', error = ?, ms = ?, finished_at = ? WHERE id = ?",
            (str(exc)[:600], int((time.monotonic() - started) * 1000), now(), session_id),
        )
        conn.commit()
        yield {"type": "error", "error": str(exc)[:400]}
        raise


def execute_saved_plan_stream(
    conn,
    session_id: str,
    *,
    actor: str,
    plan_override: dict | None = None,
    tz_minutes: int = 0,
):
    """Execute a plan_only session after the user has reviewed/customized assignments and models."""
    sess = get_session(conn, session_id)
    if not sess:
        raise ValueError("Council session not found")
    seq_start = max((m["seq"] for m in sess.get("messages", [])), default=0)
    try:
        yield from _execute_plan_core(
            conn, sess, actor=actor, tz_minutes=tz_minutes, plan_override=plan_override, seq_start=seq_start
        )
    except Exception as exc:
        conn.execute(
            "UPDATE council_sessions SET status = 'failed', error = ?, finished_at = ? WHERE id = ?",
            (str(exc)[:600], now(), session_id),
        )
        conn.commit()
        yield {"type": "error", "error": str(exc)[:400]}
        raise


def export_session_pack(conn, session_id: str) -> dict:
    """Export a complete Markdown + JSON Executive Evidence Pack for a Council session."""
    s = get_session(conn, session_id)
    if not s:
        raise ValueError("Council session not found")
    ents = s.get("entities") or {}
    cons = (s.get("final_plan") or {}).get("_consensus") or {}
    md_lines = [
        f"# CERBERUS AI Council Executive Report — {s['id']}",
        "",
        f"- **Status:** `{s['status']}` | **Grounding:** `{s['grounding_score']}%` | **Routing:** `{s['routing_mode']}`",
        f"- **Actor:** `{s.get('actor') or '—'}` | **Created:** `{s.get('created_at') or '—'}` | **Duration:** `{(s.get('ms') or 0) / 1000:.1f}s`",
    ]
    if cons:
        md_lines.append(f"- **Consensus Verdict:** `{cons.get('verdict')}` ({cons.get('agreement_pct')}% weighted agreement, avg confidence {cons.get('avg_confidence')}%)")
    md_lines += [
        "",
        "## Council Mission",
        s.get("task") or "",
        "",
        "## Orchestrator Final Synthesis",
        s.get("final_synthesis") or s.get("error") or "(pending)",
        "",
        "## Extracted IOCs & Attack Entities",
        f"- **IPs:** {', '.join(ents.get('ips') or []) or 'None'}",
        f"- **CVEs:** {', '.join(ents.get('cves') or []) or 'None'}",
        f"- **MITRE ATT&CK:** {', '.join(ents.get('mitre') or []) or 'None'}",
        f"- **Referenced IDs:** {', '.join((ents.get('incidents') or []) + (ents.get('events') or []) + (ents.get('runs') or [])) or 'None'}",
        "",
        "## Council Transcript & Harness Traces",
    ]
    for m in (s.get("messages") or []):
        run_tag = f" | Trace `{m['run_id']}`" if m.get("run_id") else ""
        mod_tag = f" ({m['provider_name']} / {m['model_used']})" if m.get("model_used") else ""
        md_lines += [f"### [{m['phase'].upper()}] {m['speaker_name']}{mod_tag}{run_tag}", m.get("content") or "", ""]
    return {"id": s["id"], "entities": ents, "consensus": cons, "markdown": "\n".join(md_lines), "session": s}


def promote_session_to_incident(conn, session_id: str, actor: str) -> dict:
    """Promote a Council session's verified synthesis into a live CERBERUS incident."""
    s = get_session(conn, session_id)
    if not s:
        raise ValueError("Council session not found")
    cons = (s.get("final_plan") or {}).get("_consensus") or {}
    verdict = cons.get("verdict") or "NEEDS_ESCALATION"
    sev = 9 if verdict == "TRUE_POSITIVE" else (7 if verdict == "NEEDS_ESCALATION" else 4)
    return harness.promote_to_incident(
        conn,
        title=f"Council {s['id']}: {s['task'][:120]}",
        summary_text=s.get("final_synthesis") or s.get("task") or "",
        actor=actor,
        source_ref=s["id"],
        severity=sev,
        verdict=verdict.lower(),
        confidence=f"{cons.get('avg_confidence', 80)}%",
    )
