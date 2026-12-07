![CERBERUS Banner](../images/cerberus-banner.jpg)

# Welcome to the CERBERUS Wiki

**CERBERUS** is a self-hosted, single-process **AI SOC Agent Harness, Multi-Agent Council & Security Operations Console**. It unifies live telemetry from **Wazuh**, **Snort IDS**, **open-appsec WAF**, and **Grafana (Prometheus + Loki)**, correlates events into priority-ranked incidents, and layers a bounded, multi-model AI agent harness and council on top — while keeping humans in full control of every host action.

---

## Complete Platform Documentation

### Core Setup & Operations
| Page | What You'll Learn |
| :--- | :--- |
| [**Getting Started & Installation**](Getting-Started-and-Installation.md) | Windows (`run.ps1` / `service.ps1`) & Linux (`deploy.sh`) install, first-time setup, Demo Data, shortcuts, themes, MFA, and backups. |
| [**Dashboard, Monitoring & Telemetry**](Dashboard-and-Monitoring.md) | Threat Level ring, Application Vitals, native Grafana dashboards, Loki Log Explorer, AI Watch, Attack Forecast, Events & Assets. |
| [**Investigation, Triage & Incident Workflow**](Investigation-and-Incident-Workflow.md) | Enforcer Console (`@source` mentions), Priority Queue, AI Auto-Triage, Timeline, IP Lookup (GreyNoise/AbuseIPDB), Unusual SSH Logins, and Tag & Discuss. |
| [**Exposure, Patching & SSH Response**](Exposure-Patching-and-SSH-Response.md) | Asset Risk, CISA KEV + FIRST EPSS Vulnerability Priority, Patch Plan, Approval-Gated SSH Servers, Command Policy, Promote to Incident & Evidence Packs. |
| [**Detection, Visual Intel & SOC Ops**](Detection-Visual-Intel-and-Ops.md) | MITRE ATT&CK Heatmap, AI Detection Rule Generator (Sigma/Wazuh/Loki/Snort), IOC Watchlist + Feodo sync, Attack Path Graph, GeoIP Threat Map, Incident War Rooms, Ticketing, ChatOps, Compliance Scorecard & Model Leaderboard. |

### AI Agentic Platform
| Page | What You'll Learn |
| :--- | :--- |
| [**AI SOC Agent Harness**](AI-Harness.md) | Durable run ledger & waterfall traces, SOC Skills (`SKILL.md`), 5-layer guardrails, Dry-Run shadow mode, SOC Memory, MCP Servers, Replay Evals, and A/B Model Arena. |
| [**AI SOC Council**](AI-Council.md) | 6-seat deliberation chamber (including Devil's Advocate FP Skeptic), Orchestrator allocation, multi-model/cross-provider routing with fallbacks, live Human Interjection, and Weighted Consensus Voting. |
| [**Swarm, Subagents & Agent-in-Loop**](Swarm-Subagents-and-Loops.md) | Parallel Agent Swarm (lenses & shards), hierarchical Subagent delegation trees, and iterative Actor ↔ Critic verification loops in both Harness and Council. |

### Administration & Technical Reference
| Page | What You'll Learn |
| :--- | :--- |
| [**Integrations, Alerting & Admin**](Integrations-Alerting-and-Admin.md) | AI Providers, AI Usage, Wazuh/Grafana/WAF/Snort/Webhook setup, Threat Alerts, Scheduled PDF Reports, Users/Roles, Announcements & Audit Log. |
| [**Security Model & Architecture**](Security-Model-and-Architecture.md) | Single-process FastAPI + SQLite WAL architecture, 20s background scheduler, Fernet encryption, defense-in-depth security model, and backend module map. |
| [**API & SSE Reference**](API-Reference.md) | Complete REST and Server-Sent Events (SSE) endpoint specification for Harness, Council, Swarm, Loops, Arena, Interjections, Promotion, and Export. |

---

## Architecture at a Glance

![CERBERUS AI Harness Architecture](../images/architecture-harness.jpg)
