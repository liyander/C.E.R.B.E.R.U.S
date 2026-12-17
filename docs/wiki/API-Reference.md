# API & SSE Streaming Reference

All endpoints require an authenticated CERBERUS session cookie (and admin role where noted). SSE endpoints return `text/event-stream` (`Cache-Control: no-cache`, `X-Accel-Buffering: no`, bypassed by `SafeGZipMiddleware`).

---

## AI Harness Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/harness` | Full Harness summary (stats, runs, skills, agents, evals, MCP servers, memories, triggers, pipelines, providers). |
| `GET` | `/api/v1/harness/runs/{run_id}` | Detailed run record with waterfall steps, child subagents, and extracted IOC entities. |
| `POST` | `/api/v1/harness/runs/stream` | **SSE** — Launch a live guarded agent run (`prompt`, `agent_slug`, `skill_slug`, `allow_subagents`, `max_depth`, `dry_run`, `pause_on_proposal`). |
| `POST` | `/api/v1/harness/swarm/stream` | **SSE** — Launch a parallel Agent Swarm (`prompt`, `worker_count`, `shards`, `allow_subagents`). |
| `POST` | `/api/v1/harness/loop/stream` | **SSE** — Launch an iterative Agent-in-Loop (`prompt`, `actor_slug`, `critic_slug`, `max_iterations`, `min_score`, `allow_subagents`). |
| `POST` | `/api/v1/harness/arena` | Run A/B Model Arena benchmark across 2–3 `(provider_id, model)` contenders in parallel. |
| `POST` | `/api/v1/harness/runs/{run_id}/guide` | Inject mid-flight analyst guidance into a running trace. |
| `POST` | `/api/v1/harness/runs/{run_id}/resume` | Resume a checkpointed (`waiting_approval`) or completed run. |
| `POST` | `/api/v1/harness/runs/{run_id}/promote` | Promote run findings into a live CERBERUS incident. |
| `GET` | `/api/v1/harness/runs/{run_id}/export` | Export structured JSON + Markdown Executive Evidence Pack. |
| `POST` | `/api/v1/harness/memory` | Save a persistent SOC memory fact (`scope`, `category`, `key`, `content`). |
| `GET` | `/api/v1/harness/skills/{slug}/export` | Export a SOC skill playbook as `SKILL.md`. |
| `POST` | `/api/v1/harness/skills/import` | Import a `SKILL.md` playbook *(admin)*. |
| `POST` | `/api/v1/harness/pipelines/{slug}/run` | Execute a multi-agent DAG pipeline. |

---

## AI Council Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/council` | Council summary (members, recent sessions, provider/model catalog, Harness skills, agents, stats). |
| `GET` | `/api/v1/council/sessions/{session_id}` | Full session detail including deliberation messages, assignment plan, weighted consensus, Harness `RUN-xxx` links, and extracted IOC entities. |
| `PUT` | `/api/v1/council/members/{slug}` | Update a Council seat's name, linked Harness agent, specialty, primary `provider_id` / `model_name`, `fallback_chain`, or `enabled` state. |
| `POST` | `/api/v1/council/sessions/stream` | **SSE** — Convene the Council (`task`, `mode`, `routing_mode`, `member_slugs`, `enable_swarm`, `swarm_workers`, `allow_subagents`, `enable_loop`, `max_loop_rounds`, `enable_voting`, `dry_run`). |
| `POST` | `/api/v1/council/sessions/{session_id}/execute/stream` | **SSE** — Execute a paused (`plan_only`) Council session with optional user overrides for assignments, skills, providers, and models. |
| `POST` | `/api/v1/council/sessions/{session_id}/interject` | Queue a live Human-in-the-Council analyst interjection during an active session. |
| `POST` | `/api/v1/council/sessions/{session_id}/promote` | Promote the Council's verified synthesis & consensus verdict into a live CERBERUS incident. |
| `GET` | `/api/v1/council/sessions/{session_id}/export` | Export a complete Markdown + JSON Council Executive Report. |

---

## SOC Studio Endpoints (Detection, Visual Intel, War Rooms & Ops)

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/studio/detections` | MITRE ATT&CK 12-tactic heatmap, saved detection rules, and IOC watchlist. |
| `POST` | `/api/v1/studio/rules/generate` | Generate a Sigma, Wazuh, Loki, or Snort rule with AI. |
| `POST` | `/api/v1/studio/rules/test` | Dry-run test a detection rule against recent stored events. |
| `POST` / `DELETE` | `/api/v1/studio/rules` & `/{rule_id}` | Save or remove custom detection rules. |
| `POST` / `DELETE` | `/api/v1/studio/iocs` & `/{ioc_id}` | Add or remove IOC watchlist entries. |
| `POST` | `/api/v1/studio/iocs/sync` | Sync live C2 IPs from abuse.ch Feodo Tracker and scan event hits. |
| `GET` | `/api/v1/studio/threat-map` | Interactive Attack Path Graph nodes/edges, GeoIP attack markers, and open War Rooms. |
| `GET` | `/api/v1/studio/war-room/{incident_id}` | Incident War Room payload (vitals, graph, IOCs, Council links, notes, tickets). |
| `POST` | `/api/v1/studio/war-room/{incident_id}/ticket` | Create and link an external ticket (GitHub Issues, Jira, or Webhook). |
| `GET` | `/api/v1/studio/ops` | Compliance scorecard (CIS/NIST/ISO), Model Leaderboard, 60s Provider Health, ChatOps & Council Schedules. |
| `POST` / `DELETE` | `/api/v1/studio/chatops` & `/{wid}/test` | Manage and test Slack, Discord, or Microsoft Teams ChatOps webhooks *(admin)*. |
| `POST` / `DELETE` | `/api/v1/studio/council-schedules` & `/{sid}/toggle` | Create, toggle, or delete scheduled autonomous Council briefings *(admin)*. |

---

## AEGIS Endpoints (AI Defense)

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/aegis` | Summary: stats, config, findings, adversaries, traps, hits, red-team runs. |
| `PUT` | `/api/v1/aegis/config` | Save AEGIS and counter-defence settings *(admin)*. |
| `POST` | `/api/v1/aegis/scan` | Scan pasted text for prompt injection (`text`, optional `judge`). |
| `POST` | `/api/v1/aegis/adversaries/scan` · `GET /adversaries/{ip}` | Rescore AI-adversary behaviour; one address's score and features. |
| `POST` | `/api/v1/aegis/findings/{finding_id}` | Set a finding's status. |
| `POST` / `PUT` / `DELETE` | `/api/v1/aegis/traps` & `/{trap_id}` | Deploy, toggle or delete traps and honeytokens *(admin)*. |
| `POST` | `/api/v1/aegis/redteam` | Run the red team (`count`, `use_llm`, `live`). |
| `POST` | `/api/v1/aegis/redteam/{redteam_id}/promote` | Turn misses into harness evals *(admin)*. |
| `GET` / `POST` | `/api/v1/aegis/integrity` · `/verify` · `/approve` | Pins and audit chain; re-verify; re-approve a quarantined item *(admin)*. |

Live defence and counter-defence endpoints (`/aegis/live`, `/defence-map`, `/families`, `/adversary-path/{ip}`, `/scoreboard`, `/classifier/train`, `/agents`, `/breaker/reset`) are listed in [AEGIS Counter-Defence](AEGIS-Counter-Defence.md#api).

---

## More Endpoint Groups

| Area | Reference |
| :--- | :--- |
| Response loop, connectors, ticketing, on-call | [Response Loop, Connectors & Ticketing](Response-Loop-and-Connectors.md#api) |
| Sigma/YARA, UEBA, threat-intel feeds, threat hunts | [Detection-as-Code, UEBA, Threat Intel & Hunts](Detection-as-Code-UEBA-Intel-and-Hunts.md#api) |
| AI quality, token budget, similar cases, background jobs, auto-resume | [AI Quality & Reliability](AI-Quality-and-Reliability.md#api) |
| Shift handover | `GET /api/v1/handover`, `POST /handover/narrate/stream` (**SSE**), `POST /handover/post`, `PUT /handover/config` |
| Plain-English event search | `POST /api/v1/events/translate` (`question`, `use_ai`) |

