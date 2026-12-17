# Security Model & System Architecture

![CERBERUS AI Harness Architecture](../images/architecture-harness.jpg)

---

## 1. System Architecture
CERBERUS is engineered as a **zero-dependency, single-process Python application**:

```text
          ┌──────────── Telemetry & External Sources ────────────┐
          │ Wazuh · Grafana (Prom/Loki) · open-appsec · Snort · MCP │
          └──────────────────────────┬───────────────────────────┘
                                     │ (read-only pulls / webhook intake)
                           ┌─────────▼──────────┐
                           │  FastAPI + Uvicorn │   SQLite WAL (data/cerberus.db)
                           │  ────────────────  │   ├─ events, incidents, notes
   Browser  ◄──HTTP/SSE──► │  SafeGZip + SSE    │◄─►├─ harness_runs, steps, skills, memory
   (Vanilla SPA)           │  20s Background    │   ├─ council_members, sessions, messages
                           │  Scheduler Loop    │   ├─ approvals, server_commands, audit
                           │  Harness & Council │   └─ providers, integrations, users
                           └─────────┬──────────┘
                                     │ (admin-approved commands only)
                           ┌─────────▼──────────┐
                           │  Linux Servers SSH │
                           └────────────────────┘
```

- **Background Scheduler (`watch._loop`)**: Ticks every 20 seconds to pull Wazuh alerts, run Snort/WAF detections, detect unusual SSH logins, compute attack forecasts, auto-triage new incidents, evaluate threat alerts, run scheduled AI Watch & Harness triggers, refresh KEV/EPSS/patch caches, and send scheduled PDF reports. It also runs Sigma rules, UEBA baselines, threat-intel feeds, ticket sync, containment expiry, the run watchdog, integrity verification, shift handovers, AI-quality drift checks, threat hunts, AEGIS adversary scoring and the counter-defence cycle (families, adaptive deception, tripwire, classifier retraining, opt-in machine-speed containment). Each job runs on its own interval. Set `CERBERUS_NO_SCHEDULER=1` to disable the scheduler (tests).
- **Background Jobs**: Long AI work runs in its own thread with a persisted event log; browsers re-attach by job id, and interrupted runs resume from checkpoints after a restart.
- **Performance Optimizations**:
  - `SafeGZipMiddleware` compresses JSON/JS/CSS payloads while bypassing `/stream` SSE endpoints so real-time streams flush unbuffered.
  - SQLite runs in WAL mode with `synchronous=NORMAL`, `temp_store=MEMORY`, 16 MB page cache, and `busy_timeout=5000`.
  - Versioned static assets use immutable `Cache-Control` headers, non-blocking fonts, and client-side overview caching.

---

## 2. Defense-in-Depth Security Model
1. **Human-in-the-Loop Execution**: AI agents investigate and propose; a human approves every firewall rule, host command and account action. The single exception is AEGIS **machine-speed containment**, which is **off by default**, must be switched on by an admin, only blocks an address that hit a trap and was seen by two sensors, rolls itself back after a set time (1 hour by default) and is flagged for review. Executed actions become time-limited containments with one-click undo.
2. **5-Layer AI Guardrails**: Pre-Tool Policy Gate (least-privilege allowlists + risk tiers), Untrusted Data Fencing, Prompt-Injection Canary, Dry-Run Shadow Mode, and Citation Grounding Verification.
3. **Strict SSH Command Policy**: Destructive commands, disabling security tools, modifying accounts/keys, clearing logs, and reverse shells are blocked outright. SSH host keys are pinned on first test.
4. **Encrypted Secrets at Rest**: All API keys, integration passwords, SMTP credentials, and MFA secrets are encrypted with **Fernet** using `data/master.key` (or `CERBERUS_MASTER_KEY` env var). Passwords use **bcrypt**; sessions use signed HTTP-only cookies.
5. **AEGIS adversarial-AI defense**: Telemetry is untrusted data. Injection scanning with de-obfuscation and a local semantic classifier, run taint locks, per-run canaries and spotlighting markers, guards against targeting your own assets or acting on single-sensor evidence, a second-model check on containment proposals, MCP/skill/memory pinning, deception (traps, honeytokens, per-attacker mazes, a memory tripwire) and an agent circuit breaker. See [AEGIS: AI Defense](AEGIS-AI-Defense.md) and [AEGIS Counter-Defence](AEGIS-Counter-Defence.md).
6. **Tamper-Evident Audit Log**: Each audit row carries an HMAC chained to the previous one, keyed by the master key; an anchor file outside the database catches truncation.
7. **Complete Auditability**: Every AI tool call, guardrail block, prompt-injection alert, Council vote, incident promotion, approval, and SSH execution is permanently recorded in SQLite.

---

## 3. Backend Module Map (`backend/app/`)

| Module | Responsibility |
| :--- | :--- |
| `main.py` | FastAPI app, `SafeGZipMiddleware`, all REST & SSE streaming endpoints |
| `db.py` | SQLite WAL connection helper, PRAGMAs, schema initialization & migrations |
| `harness.py` | AI SOC Agent Harness: durable runs/steps, skills, guardrails, Swarm, Subagents, Agent-in-Loop, MCP, Evals, Arena, IOCs, Dry-Run |
| `council.py` | AI SOC Council: 6-seat deliberation, Orchestrator allocation, multi-model routing & fallbacks, live interjection, weighted voting, export |
| `soc_studio.py` | SOC Studio: MITRE heatmap, AI rule generator, IOC watchlist + Feodo sync, Attack Graph, GeoIP map, War Rooms, ChatOps, ticketing, 60s provider cooldowns, leaderboard & compliance posture |
| `ai.py` / `tools.py` | LLM provider calls, bounded SOC data tools, usage tracking, briefings |
| `wazuh.py` / `grafana.py` / `openappsec.py` / `snort.py` | Live telemetry clients & query builders |
| `store.py` / `triage.py` / `incident_ops.py` / `timeline.py` | Event ingest, correlation, priority queue, AI auto-triage, notes, merge/split |
| `dashboard.py` / `insights.py` / `predict.py` / `patches.py` / `intel.py` | Threat level, IP lookup, asset risk, KEV/EPSS, patch plan, attack forecast, GreyNoise/AbuseIPDB |
| `response.py` / `remote.py` | Approval-gated response actions, playbooks, SSH execution & command policy |
| `watch.py` / `alerting.py` / `reports.py` / `report_pdf.py` / `mailer.py` | Background scheduler, AI Watch, threshold alerts, PDF reports, email delivery |
| `auth.py` / `accounts.py` / `mfa.py` / `secrets_store.py` / `redaction.py` / `backups.py` | Auth, RBAC, TOTP MFA, Fernet encryption, cloud prompt redaction, daily backups |
| `aegis.py` / `counter.py` / `integrity.py` | AEGIS: injection firewall, taint, canaries, guards, adversary scoring, deception, red team; counter-defence (families, semantic classifier, adaptive deception, tripwire, circuit breaker, machine-speed containment, spotlighting, second-model check, provenance); MCP/skill/memory pinning and the HMAC audit chain |
| `respond.py` / `responders.py` / `tickets.py` | Approval executor, self-undoing containments, learned playbooks and approval chains, chat approvals; CrowdStrike/Defender/Entra/Okta/AWS connectors; two-way Jira/ServiceNow/GitHub ticketing |
| `sigma.py` / `ueba.py` / `threatintel.py` / `hunts.py` | Sigma & YARA-lite detection-as-code with aggregations; behaviour baselines; threat-intel feeds matched on ingest; retro-hunt and AI hunts |
| `aiquality.py` / `casebase.py` | Dispositions, verdict log, accuracy metrics, drift, benchmarks; similar-past-case retrieval |
| `jobs.py` / `reliability.py` / `selfcheck.py` | Background jobs with persisted event logs; run watchdog and auto-resume; pre-deploy self-check |
| `handover.py` / `nlquery.py` | Shift handover report; plain-English event search |
