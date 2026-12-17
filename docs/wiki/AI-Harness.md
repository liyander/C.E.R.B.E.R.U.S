# AI SOC Agent Harness

![AI SOC Agent Harness Architecture](../images/architecture-harness.jpg)

The **CERBERUS AI SOC Agent Harness** (`#/harness`) is a production-grade, durable agent execution runtime built specifically for Security Operations. Every investigation — whether launched directly, via a DAG pipeline, a Swarm, an Agent-in-Loop run, or the AI Council — executes through this harness.

---

## 1. Durable Run Ledger & Execution Trace Waterfall
Every run receives a unique ID (`RUN-xxxxxxxx`) stored in SQLite (`harness_runs` and `harness_steps`):
- **Live SSE Streaming**: Streams skill activation, SOC memory injection, policy checks, prompt-injection canary scans, context compaction, and tool calls in real time (`POST /api/v1/harness/runs/stream`).
- **Mid-Flight Steering**: Analysts can inject live guidance into a running agent without aborting it (`POST /api/v1/harness/runs/{run_id}/guide`).
- **Resumable Checkpoints**: Enabling **Pause at checkpoint** halts execution whenever an agent proposes a response action (`waiting_approval`), letting an admin approve/deny and resume cleanly (`POST /api/v1/harness/runs/{run_id}/resume`).
- **Waterfall Inspector**: Clicking any `RUN-xxx` opens a color-coded execution waterfall showing exact inputs, outputs, latency bars, policy verdicts, grounding score, and spawned child subagents.

---

## 2. SOC Skill Playbooks (`SKILL.md` Portable)
Skills are structured, reusable SOC investigation playbooks stored in `harness_skills`:
- **Built-in Skills**:
  - `incident-triage` — Blast radius, MITRE ATT&CK mapping, true/false positive verdict, SLA priority.
  - `ssh-brute-force` — Correlates failed vs. successful SSH logins, Wazuh auth alerts, and post-login `sudo` activity.
  - `waf-web-attack` — Separates open-appsec `Prevent` vs. `Detect` hits and ignores internal proxy IPs.
  - `host-rca` — Correlates Prometheus CPU/RAM/disk/load spikes with Loki error logs.
  - `malware-fim-hunt` — Hunts Wazuh syscheck/FIM, rootkits, YARA/VirusTotal, and CIS/SCA hardening regressions.
  - `patch-prioritization` — Ranks OS package upgrades by CISA KEV, EPSS, and internet exposure.
  - `containment-planner` — Drafts approval-gated containment commands with impact & rollback steps.
- **Auto-Match or Explicit Selection**: Skills trigger automatically from prompt keywords or can be pinned manually.
- **`SKILL.md` Import & Export**: Export any skill to standard YAML-frontmatter Markdown (`SKILL.md`) or import custom team playbooks in one click.

---

## 3. Scoped Multi-Agent Profiles & Guardrails
Five built-in least-privilege agent profiles (`harness_agents`), all customizable by admins:

| Agent Profile | Role | Risk Policy | Default Budgets |
| :--- | :--- | :--- | :--- |
| **SOC Orchestrator** (`orchestrator`) | Coordinator | `guarded-exec` | 14 steps · 32k tokens · 240s |
| **L1 Triage Specialist** (`triage`) | Specialist | `read-only` | 6 steps · 12k tokens · 90s |
| **L2 Deep Investigator** (`investigator`) | Specialist | `read-only` | 16 steps · 36k tokens · 240s |
| **Threat Intel & Exposure** (`threat-intel`) | Specialist | `read-only` | 10 steps · 20k tokens · 120s |
| **Response & Containment** (`responder`) | Specialist | `propose` | 10 steps · 20k tokens · 180s |

### Five-Layer Security Middleware
1. **Pre-Tool Policy Gate**: Enforces per-agent tool allowlists and risk tiers (`read-only` < `propose` < `guarded-exec`).
2. **Untrusted Data Fence**: Wraps raw logs, alerts, and external telemetry in explicit untrusted-data boundaries.
3. **Prompt-Injection Canary**: Scans tool outputs for hostile prompt-injection signatures, logs security audits, and quarantines tainted payloads.
4. **Dry-Run / Shadow Mode**: When enabled, intercepts any mutating/proposing tool (`propose_response_action`, `run_server_command`, `send_report_to_admins`, MCP write tools) and records a simulated `dry_run` guardrail step without touching production.
5. **Citation Grounding Verifier**: Cross-checks every cited `INC-`, `EVT-`, IP, and hostname in the agent's final report against actual tool outputs to compute a `0–100%` grounding score.

### AEGIS protections inside every run
On top of the five layers, [AEGIS](AEGIS-AI-Defense.md) hooks into the run loop:
- **Provenance step** at the start of each run: what is trusted (system prompt, pinned skills and memories) and what is not (every tool result).
- **Spotlighting**: tool results are fenced with a secret per-run marker the model is told is the only valid end of the data.
- **Injection scan + semantic classifier** on every tool result; a hostile result **taints** the run and locks its state-changing tools.
- **Run canary**: a secret marker in the system prompt; if it appears in a tool call or reply, the call is blocked and redacted.
- **Context tripwire**: a fake credential in global memory; passing it to a tool blocks the call and taints the run.
- **Circuit breaker**: after each tool call the run is compared with the agent's baseline; a sharp deviation pauses AI autonomy organisation-wide.
- **Second-model check** on every containment proposal before it reaches the approvals queue.

See [AEGIS Counter-Defence](AEGIS-Counter-Defence.md) for details.

---

## 4. Resilience, Memory & External MCP Tools
- **Persistent SOC Memory (`harness_memory`)**: Store institutional knowledge (internal reverse proxies, maintenance windows, confirmed false positives, asset owners) scoped by `global`, `asset`, `ip`, or `rule`. Automatically injected into matching runs.
- **30-Second Tool Cache & Circuit Breakers**: Deduplicates identical telemetry calls and trips circuit breakers on flaky upstream sensors.
- **Background Jobs & Auto-Resume**: Runs execute as background jobs that survive dropped connections; runs cut off by a restart or deploy resume from their last checkpoint automatically. See [AI Quality & Reliability](AI-Quality-and-Reliability.md#reliability).
- **Memory Integrity**: Memory entries are scanned and pinned on save; poisoned or silently edited entries are quarantined and never reach prompts.
- **Automatic Context Compaction**: Summarizes older tool outputs when token budgets grow large so long forensic runs never truncate mid-investigation.
- **MCP Tool Servers (JSON-RPC 2.0)**: Dynamically discover and expose external tools (Velociraptor, Jira, Slack, VirusTotal, PagerDuty) behind CERBERUS's policy gate.

---

## 5. Offline Replay Evals & A/B Model Arena
- **Replay & Evals (`#/harness?tab=evals`)**: Run deterministic offline scenarios (including adversarial prompt-injection tests) against recorded fixtures with zero live mutation. Capture any production `RUN-xxx` into a reusable regression scenario with one click.
- **A/B Model Arena (`#/harness?tab=arena`)**: Benchmark **2–3 models concurrently** (different models on the same provider OR different providers) on the exact same SOC prompt in safe Dry-Run mode, comparing **Grounding Score**, **Latency**, **Tool Calls**, **Policy Blocks**, **Tokens**, and full outputs side by side.
