![CERBERUS Banner](../images/cerberus-banner.jpg)

# Welcome to the CERBERUS Wiki

**CERBERUS** is a self-hosted, single-process **AI SOC Agent Harness & Multi-Agent Council** platform built for modern Security Operations Centers. It unifies live security telemetry from **Wazuh**, **Snort IDS**, **open-appsec WAF**, and **Grafana (Prometheus + Loki)**, and layers a bounded, audited, multi-model AI orchestration runtime on top.

---

## Wiki Navigation

| Page | What You'll Learn |
| :--- | :--- |
| [**AI SOC Agent Harness**](AI-Harness.md) | Durable run ledger, SOC Skill playbooks (`SKILL.md`), least-privilege policies, prompt-injection canary, Dry-Run shadow mode, MCP connectors, Replay Evals, and A/B Model Arena. |
| [**AI SOC Council**](AI-Council.md) | Multi-agent deliberation chamber, Devil's Advocate FP Skeptic, Orchestrator task allocation, multi-model/cross-provider routing with fallbacks, live Human Interjection, and Weighted Consensus Voting. |
| [**Swarm, Subagents & Agent-in-Loop**](Swarm-Subagents-and-Loops.md) | Parallel fan-out Swarms across lenses/shards, hierarchical Subagent delegation trees, and iterative Actor ↔ Critic verification loops in both Harness and Council. |
| [**SOC Operations & Integrations**](SOC-Operations-and-Integrations.md) | Promote to Incident, Executive Evidence Pack export, automatic IOC & MITRE ATT&CK entity maps, 1-click SOC Memory learning, Grafana/Wazuh/Snort/WAF telemetry, KEV/EPSS patching, and approval-gated SSH. |
| [**API & SSE Reference**](API-Reference.md) | Complete REST and Server-Sent Events (SSE) endpoint specification for Harness, Council, Swarm, Loops, Arena, Interjections, Promotion, and Export. |

---

## Platform Architecture at a Glance

![CERBERUS AI Harness Architecture](../images/architecture-harness.jpg)

### Core Design Principles
1. **Evidence First, Zero Uncited Claims** — Every AI investigation runs bounded, read-only telemetry queries and scores responses through a post-run **Citation Grounding Verifier**.
2. **Defense-in-Depth Guardrails** — All telemetry is wrapped in **Untrusted Data Fences**, scanned by a **Prompt-Injection Canary**, and governed by a **Pre-Tool Policy Gate** with optional **Dry-Run / Shadow Mode**.
3. **Human-in-the-Loop Control** — Nothing mutates a production host without explicit admin approval (SSH approvals, Council plan review, live mid-debate interjection, and checkpoint pauses).
4. **True Multi-Model Resilience** — Mix different models from the **same provider** (e.g., fast vs. deep reasoning) and **different providers** (NVIDIA NIM, Groq, OpenRouter, Google Gemini, OpenAI, Anthropic, Ollama) with ordered automatic fallbacks.
5. **Single-Process Simplicity** — Runs on Python (FastAPI + SQLite WAL) with a zero-build vanilla JS/CSS frontend — no Docker, Node, or external database required.

---

## Quick Start

```powershell
# Windows (PowerShell)
.\run.ps1
```

```bash
# Linux / macOS
./deploy.sh
```

Once running, open **`http://127.0.0.1:8080`**:
1. Configure one or more LLM providers under **Administer → AI providers** (adding 2+ providers or multiple models enables automatic Council & Swarm model diversity + failover).
2. Connect your telemetry sources under **Administer → Integrations** (Wazuh, Grafana/Prometheus/Loki, open-appsec WAF, Snort).
3. Open **Investigate → AI Harness** or **Investigate → AI Council** to run your first guarded investigation!
