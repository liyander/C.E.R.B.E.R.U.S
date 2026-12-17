![CERBERUS — AI SOC Agent Harness & Multi-Agent Council](docs/images/cerberus-banner.jpg)

# CERBERUS

**Autonomous AI SOC Agent Harness, Multi-Agent Council & Security Operations Console.**
CERBERUS pulls telemetry from the security tools you already run (**Wazuh**, **Grafana / Prometheus / Loki**, **open-appsec WAF**, **Snort IDS**), correlates it into incidents, and puts a full **AI SOC Agent Harness** and **Multi-Agent AI Council** on top: agents debate, divide work across diversified LLM providers/models with automatic fallbacks, run parallel **Swarms**, spawn **Subagents**, self-verify via **Agent-in-the-Loop Critics**, and propose responses — while a human approves anything that touches a machine. Everything the AI does is bounded, fenced, grounded, and audited.

**AEGIS** defends that AI against attackers who use AI: injection firewall, taint locks, deception, agent-family fingerprinting, a local semantic classifier, an agent circuit breaker and a live defence map. Approved decisions run as **time-limited, undoable containments** through SSH or EDR/identity/cloud connectors, and AI accuracy is **measured** against your analysts' own case dispositions.

Single Python process, no Node, Docker or database server required. The web UI is vanilla JavaScript served by the same process.

---

## Documentation Wiki

Complete platform documentation, how-to guides, architecture diagrams, and API references live in the **[GitHub Wiki](https://github.com/liyander/C.E.R.B.E.R.U.S/wiki)** (mirrored locally in [`docs/wiki/`](docs/wiki/Home.md)):

- [**Wiki Home**](docs/wiki/Home.md) — Platform overview and full navigation map.
- [**Getting Started & Installation**](docs/wiki/Getting-Started-and-Installation.md) — Windows/Linux install, background service, Demo Data, MFA, themes, and backups.
- [**Dashboard, Monitoring & Telemetry**](docs/wiki/Dashboard-and-Monitoring.md) — Threat Level, Grafana dashboards, Loki Log Explorer, AI Watch, Attack Forecast, Events & Assets.
- [**Investigation, Triage & Incident Workflow**](docs/wiki/Investigation-and-Incident-Workflow.md) — Enforcer Console, Priority Queue, AI Auto-Triage, Timeline, IP Lookup, Unusual SSH Logins, and Tag & Discuss.
- [**Exposure, Patching & SSH Response**](docs/wiki/Exposure-Patching-and-SSH-Response.md) — Asset Risk, CISA KEV + EPSS, Patch Plan, Approval-Gated SSH Servers, Command Policy, Promote to Incident & Evidence Packs.
- [**Detection, Visual Intel & SOC Ops**](docs/wiki/Detection-Visual-Intel-and-Ops.md) — MITRE ATT&CK Heatmap, AI Detection Rule Generator (Sigma/Wazuh/Loki/Snort), IOC Watchlist + Feodo Tracker sync, Attack Path Graph, GeoIP Threat Map, Incident War Rooms, Ticketing, ChatOps, Compliance Scorecard & Model Leaderboard.
- [**AI SOC Agent Harness**](docs/wiki/AI-Harness.md) — Durable runs, SOC Skills (`SKILL.md`), 5-layer guardrails, Dry-Run shadow mode, SOC Memory, MCP Servers, Replay Evals, and A/B Model Arena.
- [**AI SOC Council**](docs/wiki/AI-Council.md) — 6-seat deliberation chamber (including Devil's Advocate FP Skeptic), Orchestrator allocation, multi-model routing + fallbacks, live Interjection, and Weighted Consensus Voting.
- [**Swarm, Subagents & Agent-in-Loop**](docs/wiki/Swarm-Subagents-and-Loops.md) — Parallel Swarms, Subagent delegation trees, and iterative Actor ↔ Critic loops.
- [**AEGIS: AI Defense**](docs/wiki/AEGIS-AI-Defense.md) — Injection firewall, taint lock, run canaries, response guards, AI-adversary scoring, traps & honeytokens, Red vs Blue, and integrity pinning.
- [**AEGIS Counter-Defence & Live Defence**](docs/wiki/AEGIS-Counter-Defence.md) — Agent families, semantic classifier, adaptive deception, memory tripwire, circuit breaker, machine-speed containment, spotlighting, second-model check, provenance, and the live visuals.
- [**Response Loop, Connectors & Ticketing**](docs/wiki/Response-Loop-and-Connectors.md) — Approve-and-run, self-undoing containments, CrowdStrike/Defender/Entra/Okta/AWS, learned playbooks, chat approvals, On-call, two-way tickets.
- [**Detection-as-Code, UEBA, Threat Intel & Hunts**](docs/wiki/Detection-as-Code-UEBA-Intel-and-Hunts.md) — Sigma & YARA-lite with backtesting, behaviour baselines, threat-intel feeds, retro-hunt and AI hunts.
- [**AI Quality & Reliability**](docs/wiki/AI-Quality-and-Reliability.md) — Dispositions, accuracy metrics, drift, benchmarks, similar cases, token budget, background jobs, auto-resume, self-check and tests.
- [**Integrations, Alerting & Admin**](docs/wiki/Integrations-Alerting-and-Admin.md) — AI Providers, Wazuh/Grafana/WAF/Snort/Webhook setup, Threat Alerts, Scheduled PDF Reports, Users/Roles, and Audit Log.
- [**Security Model & Architecture**](docs/wiki/Security-Model-and-Architecture.md) — Single-process FastAPI + SQLite WAL architecture, Fernet encryption, and module map.
- [**API & SSE Reference**](docs/wiki/API-Reference.md) — Complete REST and Server-Sent Events (SSE) endpoint documentation.

---

## Table of contents

- [AI SOC Agent Harness](#ai-soc-agent-harness)
- [AI SOC Council](#ai-soc-council)
- [AEGIS: AI Defense](#aegis-ai-defense)
- [Response loop](#response-loop)
- [Detection-as-code, UEBA & threat hunting](#detection-as-code-ueba--threat-hunting)
- [AI quality & reliability](#ai-quality--reliability)
- [Visual Showcase](#visual-showcase)
- [What it does](#what-it-does)
- [Feature tour](#feature-tour)
- [Tech stack](#tech-stack)
- [Architecture](#architecture)
- [Module map](#module-map)
- [Integrations](#integrations)
- [Install and run](#install-and-run)
- [Configuration](#configuration)
- [Security model](#security-model)
- [Data and storage](#data-and-storage)
- [Roadmap](#roadmap)

---

## AI SOC Agent Harness

![CERBERUS AI SOC Agent Harness Architecture](docs/images/architecture-harness.jpg)

CERBERUS includes a dedicated **AI SOC Agent Harness** (`#/harness`) built for high-trust security operations:
- **Durable Run Ledger & Waterfall Trace (`RUN-xxx`)**: Live SSE streaming with mid-flight analyst steering, resumable checkpoints (`waiting_approval`), and full input/output waterfall inspection.
- **SOC Skill Playbooks (`SKILL.md`)**: 7 built-in playbooks (`incident-triage`, `ssh-brute-force`, `waf-web-attack`, `host-rca`, `malware-fim-hunt`, `patch-prioritization`, `containment-planner`) with auto-matching and portable `SKILL.md` import/export.
- **Swarm, Subagents & Agent-in-Loop (`#/harness?tab=swarm`)**:
  - **Parallel Agent Swarm**: Fan out 2–5 parallel workers across SOC lenses or custom shards with multi-model rotation and shared board synthesis.
  - **First-Class Subagents**: Any agent can dynamically spawn scoped child subagents (`delegate_to_agent`, configurable `max_depth`).
  - **Agent-in-the-Loop (Actor ↔ Critic)**: Independent cross-model Critic scores findings (`0–100`) and triggers iterative refinement rounds until `PASS`.
- **5-Layer Guardrail Middleware**: Pre-Tool Policy Gate, Untrusted Data Fence, Prompt-Injection Canary, **Dry-Run / Shadow Mode**, and Post-Run Citation Grounding Verifier.
- **A/B Model Arena (`#/harness?tab=arena`)**: Benchmark 2–3 models concurrently (same provider or cross-provider) on the exact same SOC prompt side by side.
- **Persistent SOC Memory, MCP Servers & Replay Evals**: Institutional memory (`harness_memory`), JSON-RPC 2.0 MCP tool discovery, 30s tool cache + circuit breakers, and offline deterministic evals.

---

## AI SOC Council

![CERBERUS AI SOC Council Workflow](docs/images/architecture-council.jpg)

The **AI SOC Council** (`#/council`) brings multi-agent debate and consensus to complex investigations:
- **6 Specialist Seats**: **Council Orchestrator**, **L1 Triage Lead**, **L2 Forensic Hunter**, **Threat Intel & Exposure**, **Response & Containment**, and **Devil's Advocate (FP Skeptic)**.
- **True Multi-Model Diversity + Ordered Fallbacks**: Automatically assigns **different providers and different models on the same provider** across seats (e.g., NVIDIA NIM, Groq, OpenRouter, Google Gemini) — never repeating the same model for every agent — with ordered automatic failover and user-pinnable seat settings.
- **Human-in-the-Council**: Review and edit the Orchestrator's assignment plan before execution (`plan_only`), or **interject live mid-debate** to steer the Council in real time.
- **Full Harness Power + Weighted Consensus**: Every subtask executes through the AI Harness (with optional **Swarm Fan-Out**, **Subagents**, **Agent-in-Loop Critic**, and **Dry-Run**), followed by **Weighted Consensus Voting** (`TRUE_POSITIVE` / `FALSE_POSITIVE` / `NEEDS_ESCALATION` / `BENIGN_ACTIVITY`), **Automatic IOC & MITRE ATT&CK Extraction**, 1-click **Promote to Incident**, **Evidence Pack (`.md`) Export**, and **Save to SOC Memory**.

![AI Council Multi-Agent Deliberation](docs/images/council-deliberation.jpg)

---

## AEGIS: AI Defense

**AI Defense** (`#/aegis`) protects CERBERUS's own agents from attacker-controlled AI and from instructions planted in telemetry ([details](docs/wiki/AEGIS-AI-Defense.md)):

- **Injection firewall**: de-obfuscates base64, URL, hex, HTML entities, homoglyphs, leetspeak, zero-width and split fields, then scores against multilingual signatures, with an optional LLM judge.
- **Taint lock & run canary**: a run that reads hostile text loses every state-changing tool; a secret per-run marker that leaks into a tool call or reply is blocked and redacted.
- **Response guards**: the AI may never target your own assets or protected targets, and needs two independent sensors before proposing a block.
- **AI-adversary scoring & deception**: behavioural scoring of autonomous attack agents, prompt traps, honey paths, an endless labyrinth, honeytokens and a tarpit.
- **Red vs Blue**: a mutation engine attacks the defences continuously; misses become permanent regression evals.
- **Integrity**: MCP tools, skills and memories are hashed and quarantined on poisoning or silent change; the audit log is an HMAC chain.

**Counter-defence** ([details](docs/wiki/AEGIS-Counter-Defence.md)) makes attacking with AI cost more than it gains:

| Ring | Upgrade |
| :--- | :--- |
| Detect | **Agent-family fingerprinting** (one agent behind many IPs keeps one reputation) · **semantic injection classifier** (local model for paraphrased injections; misses retrain it) |
| Deceive | **Adaptive deception** (per-attacker maze, honeytoken and growing tarpit, plus a request for the agent to declare itself) · **memory tripwire** (a fake credential in agent memory reveals context exfiltration) |
| Contain | **Agent circuit breaker** (a runaway agent pauses AI autonomy until an admin resets it) · **machine-speed containment** (opt-in, trap hit + two sensors, auto-rollback) |
| Harden | **Spotlighting** (secret per-run fence markers) + **second-model check** on every containment proposal · **provenance scan** (hostile past cases never reach prompts; tainted hunts are "inconclusive") |

The **Live defence** tab shows it all: a defence map of attacks stopped per ring, adversary campaign graphs, per-attacker attack paths, a red-vs-blue scoreboard per technique, and each agent's tool use against its circuit-breaker band. Every countermeasure runs on CERBERUS's own assets and decoys; nothing reaches out to attacker systems.

---

## Response loop

Approving an AI proposal can now carry it out ([details](docs/wiki/Response-Loop-and-Connectors.md)):

- **Approve & run** through an SSH server or a **connector**: CrowdStrike Falcon and Microsoft Defender (isolate host), Microsoft Entra ID and Okta (disable account), AWS (network-ACL block, EC2 quarantine).
- **Self-undoing containments**: every action has a time limit and rolls back, asks for review or stays on expiry; one-click undo and extend.
- **Learned playbooks** drafted from resolved incidents, run as approval chains.
- **Chat approvals** to Slack/Discord/Teams with links to a phone-friendly **On-call** page, and **two-way Jira / ServiceNow / GitHub** ticket sync.

---

## Detection-as-code, UEBA & threat hunting

([details](docs/wiki/Detection-as-Code-UEBA-Intel-and-Hunts.md))

- **Sigma & YARA-lite rules** that run every minute: import, backtest, field mapping, AI adaptation, and aggregations (`count() by … > N` over a timeframe, firing once per window).
- **UEBA**: unusual login hours, new country, impossible travel, brute force followed by success, volume spikes, new behaviour.
- **Threat-intel feeds** matched on ingest: abuse.ch, Spamhaus, Emerging Threats, CINS, blocklist.de, plus OTX and MISP with a key.
- **Threat hunts**: a retro-hunt that checks past traffic against today's indicators, and scheduled AI hunts on ATT&CK gaps and fresh UEBA/intel signals that only raise events when they find evidence.

---

## AI quality & reliability

([details](docs/wiki/AI-Quality-and-Reliability.md))

- **Measured AI**: analysts record a disposition on close; CERBERUS reports accuracy, precision, recall, a confusion matrix, calibration, misses that matter, drift alerts and per-model breakdowns, and benchmarks any model on your own labelled incidents.
- **Similar past cases** retrieved for every incident and fed into triage.
- **Daily token budget** with a fallback provider at the soft limit.
- **Reliability**: long AI work runs as background jobs that survive dropped connections; runs cut off by a restart resume from their checkpoint; a watchdog clears stuck runs; `deploy.sh` runs a pre-deploy self-check and rolls back on failure; a pytest suite and CI cover the platform.

---

## Visual Showcase

| Live Grafana Telemetry (`Node Exporter Full`) | Vulnerability Patch Plan & Remediation |
| :---: | :---: |
| ![Grafana Telemetry](docs/images/grafana-telemetry.png) | ![Patch Plan UI](docs/images/patch-plan-ui.jpg) |

---

## Detection Engineering, Visual Intelligence & SOC Ops

- **Detection & MITRE (`#/detections`)**: 12-tactic **MITRE ATT&CK Heatmap**, **AI Detection Rule Generator** (Sigma YAML, Wazuh XML, Loki LogQL, Snort) with live historical event testing, and **IOC Watchlist** with 1-click **abuse.ch Feodo Tracker C2** feed sync.
- **Attack Graph, GeoIP Map & War Rooms (`#/threat-map`, `#/war-room/{id}`)**: Clickable SVG **Attack Path Graph**, geolocated **Live GeoIP Threat Map**, and dedicated **Incident War Rooms** with **GitHub Issues / Jira / Webhook** ticket sync.
- **Compliance, ChatOps & LLM Ops (`#/compliance`)**: Live **CIS / NIST CSF / ISO 27001 Compliance Scorecard** (+ Auditor `.md` export), **60s Provider Rate-Limit Cooldowns**, **Model Accuracy, Latency & Cost Leaderboard**, **Slack / Discord / Teams ChatOps**, and **Scheduled Autonomous Council Briefings**.

---

## What it does

1. **Collects** events from Wazuh, Grafana (Prometheus + Loki), the open-appsec web firewall,
   and Snort — plus a generic webhook/intake for anything else.
2. **Correlates** events into incidents (one case per asset + source address per window).
3. **Understands** them with an AI analyst that runs read-only, audited queries against your
   data, triages each incident (verdict + MITRE technique), and forecasts attacks before they
   land.
4. **Prioritises** a work queue so analysts handle the most important case first, not the newest.
5. **Responds** with admin-approved actions over SSH (block an IP, collect evidence, run a
   patch plan) and per-incident playbooks.
6. **Reports and alerts**: a live dashboard, scheduled PDF reports, and threshold-based threat
   alerts by email.

---

## Feature tour

### Dashboard & monitoring
- **Main dashboard** — one screen with the vital signs of every connected application (Wazuh,
  Grafana/servers, web firewall, Snort, incidents/forecast, exposure/patching, AI), plus a single
  **threat level (0–100)** with a "why" breakdown. Refreshes every minute.
- **AI watch** — a scheduled analyst that checks servers, logs and the security tools themselves
  (sensors gone quiet, agents down, logs stopped, policy-reload loops) and alerts on new findings.
- **Infrastructure / Logs / Events / Assets** — live views over Prometheus, Loki and the
  normalised event store.

### Investigation
- **Enforcer console** — chat with the AI analyst. It runs bounded tool calls (search events,
  query Prometheus/Loki, read Wazuh, Snort, the WAF, SSH logins, patch status, the forecast) and
  cites its evidence. `@source` mentions focus a question on one source.
- **Incidents + Queue** — incidents correlated from events, and a **priority-ranked queue** with
  an AI verdict on each (malicious / suspicious / benign / noise), owner, status and response
  deadline.
- **IP lookup** — everything every source knows about one address, with a timeline and an AI
  verdict (malicious / suspicious / benign / internal noise).
- **Tag & discuss** — tag any row (log line, event, alert) and discuss it with the AI in a drawer.

### Triage, prioritisation & response workflow
- **AI auto-triage** — every new incident gets a verdict, a confidence, a plain-language reason
  and a MITRE ATT&CK technique, written automatically in the background.
- **Priority score (0–100)** — severity, asset importance, internet exposure, exploited
  vulnerabilities, attack-forecast likelihood and the AI verdict, with a visible breakdown.
- **Workflow** — assign to an analyst, status with reason, response deadlines (SLA) by priority,
  escalation of overdue cases, notes/timeline per incident, auto-close of stale incidents, and
  time-to-acknowledge / time-to-resolve metrics.
- **Response actions** — block/unblock an IP at a server's firewall, isolate a host or disable an
  account through an EDR/identity/cloud connector, or collect read-only evidence. Every executed
  action is a time-limited containment with a recorded undo (see [Response loop](#response-loop)).
- **Playbooks** — ordered checklists per incident type (SSH brute force, web attack, network
  scan, generic); each step is a one-click proposed command.
- **AI closure report** — a short *what happened / impact / root cause / what was done /
  recommendation* record, filed in the incident's notes.

### Prediction & posture
- **Attack forecast** — early warnings from the patterns that precede an intrusion (scanning
  turning into exploit attempts, accelerating password guessing against real accounts, a
  vulnerable internet-facing host under attack, traffic surges, a login after many failures).
  Each warning has a likelihood, the stage reached, evidence, what usually comes next, and what
  to do. Alerts admins in-app, by email and as an incident.
- **Asset risk** — every machine scored 0–100 across Wazuh, Prometheus, Snort and the WAF.
- **Vulnerability priority** — CVEs ranked by CISA KEV (exploited in the wild), FIRST EPSS
  (likelihood of exploitation) and internet exposure.
- **Patch plan** — for every vulnerability: whether a patch exists (Ubuntu archive + OSV.dev),
  the fix-by date from a published policy, and the exact command to run on each machine. Can be
  queued for approved execution over SSH.

### Response over SSH (approval-gated)
- **Servers** — register servers; CERBERUS connects over SSH with its own key (or a password),
  pins the host key, and can run commands **only after an admin approves each one**.
- **Command policy** — commands that destroy data, stop security tools, change accounts/keys,
  hide evidence or open shells are refused outright and cannot be approved. Servers default to
  read-only until changes are explicitly allowed.
- **Approvals** — every proposed command and response action is shown in full with a risk level,
  decided by an admin, executed non-interactively with a timeout, and audited.

### Reporting & alerting
- **Scheduled reports** — daily/weekly PDF security report with an AI executive summary, emailed
  to admins and extra recipients.
- **Threat alerts** — admin-defined rules that email chosen people when a measure (overall threat
  level, forecast likelihood, machine risk, or incident severity) crosses a threshold, with a
  quiet period and test sends.
- **AI usage** — tokens, calls, cost-shaped metrics, latency and failures per purpose and per user.

### Administration
- Users & roles (admin / analyst), email-verified accounts, invitations, password reset.
- Announcements, audit log, AI provider management, all integrations in one place.
- Email (Gmail app password or SMTP) for verification, reports, watch and alerts.

---

## Tech stack

| Layer | Technology |
| --- | --- |
| Language | Python 3.11+ (developed on 3.14) |
| Web framework | FastAPI |
| Server | Uvicorn (with `--reload` in dev) |
| HTTP client | httpx |
| Database | SQLite (WAL mode), single file, no server |
| SSH | Paramiko (ed25519 key, pinned host keys) |
| PDF | fpdf2 |
| Auth | bcrypt-hashed passwords, signed session cookies |
| Front end | Vanilla JavaScript SPA (no build step), hand-rolled CSS with light/dark + accent themes |
| AI | Any OpenAI-compatible `/chat/completions` endpoint (NVIDIA NIM, Ollama, LM Studio, OpenAI, OpenRouter, Groq, vLLM, …) |
| External data | CISA KEV, FIRST EPSS, Ubuntu security tracker / Launchpad, OSV.dev |

**Dependencies** (`backend/requirements.txt`): `fastapi`, `uvicorn`, `httpx`, `fpdf2`, `paramiko`, `cryptography` (Fernet secrets), `pyyaml` (Sigma rules). `pytest` for the test suite.

---

## Architecture

```
          ┌──────────── data sources ────────────┐
          │  Wazuh   Grafana(Prom/Loki)  open-appsec  Snort  webhooks │
          └───────────────────┬───────────────────┘
                              │  (read-only pulls / webhook intake)
                    ┌─────────▼──────────┐
                    │  FastAPI process   │   SQLite (data/cerberus.db)
                    │  ────────────────  │   ├─ events, incidents, notes
   browser  ◄─HTTP─►│  REST + NDJSON     │◄─►├─ approvals, server_commands
   (SPA)            │  background loop   │   ├─ ai_usage, forecasts, alerts
                    │  AI tool-loop      │   └─ settings, integrations, users
                    └─────────┬──────────┘
                              │  approved commands only
                    ┌─────────▼──────────┐
                    │  your servers (SSH) │
                    └────────────────────┘
                              │
                  AI model (OpenAI-compatible endpoint)
```

- **One process** serves the API and the static SPA, and runs a **background scheduler**
  (`watch._loop`) that ticks every 20s: pull Wazuh, run detections, forecast attacks, triage
  incidents, evaluate threat alerts, warm the dashboard, refresh patch data, send due reports, run
  AI watch.
- **The AI analyst** runs a bounded tool-calling loop (max 12 tool calls per turn) over read-only
  data tools; responses stream to the browser as NDJSON with heartbeats.
- **Everything consequential** (response actions, server commands) is proposed, approved by a
  human, then executed and audited. Long AI work runs as background jobs with persisted event
  logs, and the scheduler also runs Sigma rules, UEBA, threat-intel feeds, ticket sync,
  containment expiry, hunts, AI-quality drift checks and the AEGIS cycles.

---

## Module map

`backend/app/`

| Module | Responsibility |
| --- | --- |
| `main.py` | FastAPI app, all REST routes, NDJSON chat stream |
| `db.py` | SQLite schema, migrations, connection helper |
| `store.py` | Event ingest, correlation, incident/queue queries, triage stats |
| `auth.py` / `accounts.py` | Sessions, users, roles, invitations, email verification |
| `ai.py` | AI provider calls, tool loop, briefings, triage & closure prompts, usage accounting |
| `harness.py` | AI SOC Agent Harness: durable runs/steps, skills, guardrails, Swarm, Subagents, Agent-in-Loop, MCP, evals, Arena, IOCs |
| `council.py` | AI SOC Council: 6-seat deliberation, Orchestrator allocation, multi-model routing & fallbacks, interjections, consensus voting |
| `soc_studio.py` | SOC Studio: MITRE heatmap, AI rule generator, IOC watchlist + Feodo sync, Attack Graph, GeoIP map, War Rooms, ChatOps, ticketing, 60s cooldowns, leaderboard & compliance |
| `tools.py` | The read-only tools the AI analyst may call |
| `wazuh.py` | Wazuh dashboard/indexer client, alert pull, SCA, agents, vulnerabilities |
| `grafana.py` | Prometheus + Loki via the Grafana datasource proxy, server health, SSH-login parsing |
| `openappsec.py` | Web-firewall events from Loki, asset/agent inventory |
| `snort.py` | Snort alerts from Loki (two forwarder shapes), counts, summaries |
| `apps.py` | The per-application page system (Wazuh/Grafana/open-appsec/Snort views) |
| `insights.py` | Cross-source views: IP profile, asset risk, vulnerability priority, AI usage; KEV/EPSS |
| `dashboard.py` | Main dashboard vitals + overall threat level |
| `predict.py` | Attack forecasting engine |
| `triage.py` | Incident auto-triage, priority scoring, workflow, notes, metrics, closure reports |
| `response.py` | Response actions and playbooks (routed through approvals) |
| `remote.py` | SSH, server registry, command policy, approval-gated execution |
| `patches.py` | Patch availability and fix-by deadlines (Ubuntu + OSV) |
| `detections.py` | Turn Snort/WAF detections into correlated events |
| `watch.py` | Background scheduler + AI watch (scheduled analyst) |
| `alerting.py` | Threat-alert rules and evaluation |
| `reports.py` / `report_pdf.py` | Scheduled security reports and PDF rendering |
| `mailer.py` | Email delivery (Gmail/SMTP) and HTML templates |
| `demo.py` | Loadable, clearly-flagged sample scenario |
| `aegis.py` / `counter.py` / `integrity.py` | AEGIS AI defense, counter-defence and Live defence data, MCP/skill/memory pinning, HMAC audit chain |
| `respond.py` / `responders.py` / `tickets.py` | Approval executor, containments, learned playbooks, chat approvals; EDR/identity/cloud connectors; two-way ticketing |
| `sigma.py` / `ueba.py` / `threatintel.py` / `hunts.py` | Detection-as-code, behaviour baselines, threat-intel feeds, retro-hunt and AI hunts |
| `aiquality.py` / `casebase.py` | Dispositions, accuracy metrics, drift, benchmarks; similar past cases |
| `jobs.py` / `reliability.py` / `selfcheck.py` | Background jobs, run watchdog and auto-resume, pre-deploy self-check |
| `handover.py` / `nlquery.py` | Shift handover report; plain-English event search |

`web/`: `index.html`, `app.js` (the whole SPA), `styles.css`, `logos/`, `fonts/`.
`backend/tests/`: pytest suite (no network or AI provider needed). `.github/workflows/ci.yml`: CI.

---

## Integrations

Configured on the **Integrations** page unless noted.

| Source | Direction | How |
| --- | --- | --- |
| **AI model** | out | AI providers page; any OpenAI-compatible endpoint |
| **Grafana** | in + out | Alert webhook in; read-only service-account token out (Prometheus + Loki proxy) |
| **Wazuh** | out (pull) | Dashboard/indexer URL + credentials; nothing installed on Wazuh |
| **open-appsec** | out | Read live from the agents' output in Loki; asset/agent inventory recorded once |
| **Snort** | out | Alerts shipped to Loki (systemd-journal forwarder); read via Grafana |
| **Generic intake** | in | `POST /api/v1/ingest/events` with a bearer token |
| **Servers (SSH)** | out | Servers page; approval-gated command execution |
| **CrowdStrike / Defender / Entra ID / Okta / AWS** | out | Response → Connectors; approval-gated containment with undo |
| **Jira / ServiceNow / GitHub Issues** | in + out | Two-way ticket sync (polling + webhook) |
| **Threat-intel feeds** | out (pull) | abuse.ch, Spamhaus, ET, CINS, blocklist.de; OTX and MISP with a key |
| **Email** | out | Gmail app password or SMTP |
| **CISA KEV / FIRST EPSS / Ubuntu / OSV** | out | Public feeds, cached locally for vuln & patch data |

---

## Install and run

Requires Python 3.11+ (no Node, Docker or database server).

```powershell
.\run.ps1                      # http://127.0.0.1:8787, this PC only
.\run.ps1 -BindHost 0.0.0.0    # reachable from the LAN (needed for Grafana on another host)
```

The script creates a virtual environment, installs `backend/requirements.txt`, and starts Uvicorn
with auto-reload. First visit asks you to create the admin account. **Overview → Load demo data**
adds a flagged sample scenario to explore before connecting anything.

On Linux, `./deploy.sh` installs or updates the service. It runs the pre-deploy self-check
(`python -m app.selfcheck`) against a copy of the live database first and rolls back if it fails.

Run the tests (no network or AI provider needed):

```bash
cd backend && pip install -r requirements.txt pytest
CERBERUS_NO_SCHEDULER=1 python -m pytest -q
```

> Exposing on `0.0.0.0` serves plain HTTP — keep it on a trusted network or put a TLS reverse
> proxy (or a tunnel such as Cloudflare) in front.

---

## Configuration

- **AI providers** — add an endpoint, **Load models**, pick one, **Test**. Tool-calling models
  investigate by querying; non-tool models answer from a snapshot.
- **Grafana** — paste the webhook bearer token into a Grafana contact point; add a read-only
  service-account token and the Prometheus/Loki datasource UIDs (auto-detected on save).
- **Wazuh / open-appsec / Snort** — addresses and credentials on Integrations.
- **Servers** — add CERBERUS's SSH public key to each server, press **Test connection** (pins the
  host key), and allow changes only where you want remediation.
- **Email** — Gmail app password or SMTP; needed for verification, reports, watch and threat alerts.
- **Threat alerts / Reports / Auto-triage** — thresholds, schedules and recipients in their pages.

Secrets (provider keys, Grafana/Wazuh/SSH/email passwords) are encrypted before being stored in
SQLite and never shown again after saving.

Saved integration credentials, AI API keys and authenticator secrets are encrypted with Fernet.
The key is `data/master.key` by default; keep it with any database backup or set
`CERBERUS_MASTER_KEY` to a Fernet key before startup. Losing the key makes saved credentials
unreadable. Backups are written daily to `data/backups/` and retained for 14 days. They include
the database, key file and SSH identity, so copy them to protected storage outside this machine.

On Windows, run `./service.ps1 -Action Install` after the first launch to start CERBERUS in the
background at sign-in. Use `./service.ps1 -Action Remove` to remove the startup task. This runs
under the current user's account; it does not start before that user signs in.

---

## Security model

- **Human-in-the-loop.** The AI investigates and proposes; a human approves anything that changes
  a firewall, an account, or a host. The one exception is AEGIS machine-speed containment: **off by
  default**, enabled only by an admin, limited to addresses that hit a trap and were seen by two
  sensors, rolled back automatically (1 hour by default) and flagged for review.
- **AI defended against AI.** Telemetry is untrusted. AEGIS scans every tool result, taints runs
  that read injections, fences data with secret per-run markers, has a second model review every
  containment proposal, pins MCP tools, skills and memories, and trips a circuit breaker that
  pauses AI autonomy when an agent behaves abnormally.
- **Bounded AI.** The analyst only has read-only data tools plus the approval-gated command tool,
  a fixed tool-call budget, and audited calls. Data from your systems is treated as untrusted and
  cannot steer the model into running commands on its own.
- **Command policy.** Destructive commands, stopping security tools, account/key changes, evidence
  destruction and shell-opening are refused outright. Servers are read-only until changes are
  allowed. SSH host keys are pinned; a changed key halts execution.
- **Least privilege.** Grafana access uses a read-only service-account token; Wazuh is pulled, not
  modified; a dedicated low-privilege SSH account is recommended per server.
- **Auditing.** Proposals, approvals, executions, status changes and AI tool calls are written to
  the audit log, which is HMAC-chained so edits, deletions and truncation are detectable.
- **Roles.** Admins manage integrations, servers, users and approvals; analysts investigate and
  work the queue.

---

## Data and storage

- Everything lives in **`data/`** (git-ignored): the SQLite database (`cerberus.db`), CERBERUS's
  SSH key (`ssh/`), and cached vuln/patch feeds.
- The SSH private key grants access to every server that trusts it — protect `data/` and back it
  up out of band (it is never committed). Moving the `data/` folder moves the whole install,
  including the key and all registered servers.
- SQLite runs in WAL mode; the schema self-migrates on startup.

---

## Roadmap

Delivered: dashboard & threat level, AI triage + priority queue + workflow, response actions +
playbooks + closure reports, attack forecast, asset risk, vulnerability priority, patch plan,
approval-gated SSH, scheduled reports, threat alerts, AI-usage metrics.

Delivered in Stage 3/4: IP threat intelligence (GreyNoise without a key; AbuseIPDB with an optional
key), unusual SSH-login detection, incident merge/split, encrypted saved credentials,
authenticator-app MFA, cloud-model prompt redaction, daily backups, AI-answer feedback, and a
Windows background startup task.

Unusual-login detection reads successful SSH sign-ins from Loki every five minutes. Its first
pass establishes a baseline; later first-seen accounts or source addresses create incidents.
It does not infer successful sign-ins to web applications from access logs. Cloud AI requests
redact email addresses, IP addresses and common credential patterns before sending prompts;
this can reduce an external model's ability to investigate an exact address. Local model
endpoints receive the original evidence.

Delivered since: AEGIS adversarial-AI defense and its counter-defence layer with the Live defence
view; the response loop (approve-and-run, self-undoing containments, EDR/identity/cloud
connectors, learned playbooks, chat approvals, On-call, two-way ticketing); Sigma & YARA-lite
detection-as-code, UEBA and threat-intel feeds; retro-hunt and AI threat hunts; AI quality
metrics, drift, benchmarks, similar cases and a token budget; background jobs, auto-resume,
pre-deploy self-check, shift handover, plain-English search, and an automated test suite with CI.

See [Plan.md](Plan.md) for the original design.
