# Swarm, Subagents & Agent-in-the-Loop

CERBERUS supports three advanced multi-agent execution patterns across **both** **AI Harness** (`#/harness?tab=swarm`) and **AI Council** (`#/council`).

---

## 1. Parallel Agent Swarm (`Swarm`)

Swarm mode fans out a complex SOC investigation across **2–5 parallel workers** concurrently, collects their verified findings on a **Shared Swarm Board**, and synthesizes a deduplicated executive verdict.

### How It Works
- **Lens Mode (Default)**: Automatically assigns each worker a distinct SOC lens (`L1 Triage & Blast Radius`, `L2 Deep Forensics`, `Threat Intel & Exposure`, `Containment & Hardening`).
- **Shard Mode**: Supply comma-separated targets (e.g., `172.16.3.99, sietlms, open-appsec`) to dedicate one worker per host, IP, or security engine.
- **Multi-Model Worker Rotation**: Each parallel worker automatically rotates onto a distinct configured `(provider, model)` with the remaining pool as fallback.
- **Durable Trace Tree**: Every worker creates its own `RUN-xxx` trace nested under a parent `[SWARM xN]` coordinator run.

### Where to Use It
- **AI Harness**: Open **`#/harness?tab=swarm`** → **Parallel Agent Swarm** (`POST /api/v1/harness/swarm/stream`).
- **AI Council**: Check **Swarm Fan-Out (`2× / 3× / 4× workers`)** in the Council Chamber launcher so every assigned subtask fans out into a parallel swarm.

---

## 2. First-Class Subagents (`Subagents`)

Any agent run (not just the top-level coordinator) can dynamically spawn scoped child subagents via `delegate_to_agent` when it discovers a secondary lead — for example, an L2 Forensic Hunter discovering a suspicious IP in Loki logs and delegating a Threat Intel subagent to pivot on that IP.

### Key Controls
- **`allow_subagents` Toggle**: Enabled by default in Harness Runs, Swarm, Agent-in-Loop, and Council Chamber.
- **Depth Guard (`max_depth=2`)**: Prevents runaway recursion while allowing multi-hop specialist delegation.
- **Provider Chain Inheritance**: Spawned subagents inherit the parent's model/fallback chain and full guardrail middleware.
- **Clickable Subagent Links**: Every spawned `RUN-xxx` child subagent appears directly on the parent Harness run detail page and on Council execution cards.

---

## 3. Agent-in-the-Loop (`Actor ↔ Critic / Verifier`)

Agent-in-the-Loop pairs an **Actor** agent with an independent **Critic / Verifier** agent (automatically routed to a **different provider/model** when multiple are configured) to eliminate shallow or incomplete investigations.

```mermaid
flowchart LR
    M["SOC Mission"] --> A["Actor Agent (Harness Run)"]
    A --> C["Independent Critic / Verifier (Different Model)"]
    C -->|"PASS (Score >= Threshold)"| F["Final Verified Verdict"]
    C -->|"ITERATE (Gaps Found)"| R["Inject Critique & Missing Evidence"]
    R --> A
```

### How It Works
1. The **Actor** investigates the mission using full Harness tools, skills, and memory.
2. The **Critic** audits the Actor's report for primary evidence, exact IDs, false-positive awareness, and actionable steps, returning a `0–100` score, `PASS`/`ITERATE` verdict, and concrete gaps.
3. If `ITERATE` and `iteration < max_iterations`, the loop automatically feeds the Critic's gaps back to the Actor for a targeted refinement run.
4. Stops early the moment `PASS` or `score >= min_score` is achieved.

### Where to Use It
- **AI Harness**: Open **`#/harness?tab=swarm`** → **Agent-in-the-Loop (Actor ↔ Critic)** (`POST /api/v1/harness/loop/stream`).
- **AI Council**: Check **Agent-in-Loop (`2 / 3 rounds`)** in the Council Chamber to audit and refine the Orchestrator's synthesis before final consensus voting.
