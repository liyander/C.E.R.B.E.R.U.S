# AI SOC Council

![AI SOC Council Workflow](../images/architecture-council.jpg)

The **AI SOC Council** (`#/council`) is a dedicated multi-agent deliberation and consensus engine built on top of the CERBERUS AI Harness. Instead of relying on a single LLM prompt, a roster of specialist SOC agents **debates the mission**, the **Orchestrator decides who owns which subtask and which model/provider fits best**, each agent executes through the **full AI Harness**, and the Council casts a **weighted consensus vote**.

---

## Live Deliberation Chamber

![AI Council Multi-Agent Deliberation](../images/council-deliberation.jpg)

---

## The 6 Council Seats

| Seat | Role | Linked Harness Profile | Specialty |
| :--- | :--- | :--- | :--- |
| **Council Orchestrator** (`orchestrator`) | Chair | `orchestrator` | Decomposes tasks, allocates subtasks & models, resolves conflicts, synthesizes final verdict. |
| **L1 Triage Lead** (`triage`) | Member | `triage` | Severity scoring, blast-radius scoping, deduplication, SLA urgency. |
| **L2 Forensic Hunter** (`investigator`) | Member | `investigator` | Deep multi-source correlation across Wazuh, Snort, open-appsec WAF, Loki, and Prometheus. |
| **Threat Intel & Exposure** (`threat-intel`) | Member | `threat-intel` | IOC pivoting, attack forecasting, CISA KEV / EPSS vulnerability prioritization. |
| **Response & Containment** (`responder`) | Member | `responder` | Guarded containment proposals, remediation commands, impact & rollback plans. |
| **Devil's Advocate (FP Skeptic)** (`skeptic`) | Member | `triage` | Actively challenges assumptions, checks for internal proxies/scanners/cron jobs, and prevents false positives. |

---

## The 6-Phase Council Lifecycle

1. **Phase 1 — Parallel Deliberation**: Selected specialist seats analyze the mission concurrently (each on its own diversified provider/model). They propose ownership, Harness skills, dependencies, and model tiers.
2. **Human-in-the-Council (Live Interjection)**: Analysts can type live guidance (`Interject as analyst mid-debate…`) into the active stream (`POST /api/v1/council/sessions/{id}/interject`). Interjections are logged as `Analyst Interjection` cards and immediately steer the Orchestrator's decision and synthesis.
3. **Phase 2 — Orchestrator Final Decision**: The Orchestrator resolves overlaps and emits a binding JSON assignment plan specifying subtask prompts, assigned members, Harness skills, parallel waves, and provider/model routing.
   - In **`Review plan before execution`** (`plan_only`) mode, the Council pauses at `awaiting_approval` so you can edit any assignment, skill, provider, or model before clicking **Approve & Execute via AI Harness**.
4. **Phase 3 — Harness-Powered Execution**: Assigned subtasks execute in parallel waves through `harness.execute_run(...)` (or `execute_swarm_stream` when **Swarm Fan-Out** is enabled). Every subtask gets full Harness skills, policy gates, untrusted fencing, injection canary, SOC memory, MCP tools, and a clickable `RUN-xxx` trace link.
5. **Phase 4 & 5 — Orchestrator Synthesis + Optional Agent-in-Loop Critic**: The Orchestrator merges all verified findings into an executive verdict. If **Agent-in-Loop Critic** is enabled, an independent cross-model verifier scores the verdict (`0–100`) and triggers a targeted refinement round if gaps are found.
6. **Phase 6 — Weighted Consensus Voting**: Each participating seat casts a structured verdict (`TRUE_POSITIVE`, `FALSE_POSITIVE`, `NEEDS_ESCALATION`, `BENIGN_ACTIVITY`) + confidence score (`0–100%`). CERBERUS computes weighted agreement, renders the **Council Weighted Consensus Meter**, and highlights **Split Votes** for human review.

---

## Multi-Model Diversity & Fallback Chains

Under **AI Council → Seats, Models & Fallbacks** (`#/council?tab=seats`), you have full control over how models are selected:
- **Automatic Diversity (Default)**: When seats are unpinned (`Council decides best model/provider`), CERBERUS automatically distributes seats across **different configured providers** (e.g., NVIDIA NIM, Groq, OpenRouter, Google Gemini) AND **different models on the same provider** (e.g., `nemotron-3.5-super-vl-120b` vs. `openai/gpt-oss-20b`), never repeating the same model across every agent.
- **User-Pinned Routing**: Switch to `User-pinned seat models only` to strictly enforce your exact provider + model configuration per seat.
- **Ordered Fallback Chains**: Configure per-seat fallbacks (one per line: `provider_id:model_name`, e.g. `1:gpt-4o-mini` followed by `2:gemini-2.5-flash`). If any primary model rate-limits, times out, or errors, the Council seamlessly fails over to the next model and displays an amber **Fallback** badge with the exact failover reason.
