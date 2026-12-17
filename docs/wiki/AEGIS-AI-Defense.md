# AEGIS: AI Defense

**AI Defense** (`#/aegis`) protects CERBERUS's own AI agents from attackers who use AI, or who plant instructions in telemetry hoping your AI will obey them. A SOC agent reads attacker-controlled text all day: usernames in SSH logs, user agents in WAF events, file paths in Wazuh alerts. AEGIS makes sure none of that text can change a verdict, hide an attacker or trigger an action.

This page covers the core defences. The counter-defence layer added on top (agent families, semantic classifier, adaptive deception, tripwires, circuit breaker, machine-speed containment, spotlighting, second-model check, provenance and the **Live defence** tab) is described in [AEGIS Counter-Defence](AEGIS-Counter-Defence.md).

---

## 1. Injection firewall

Every tool result an agent reads is scanned before the model sees it.

- **De-obfuscation first.** Text is normalised (Unicode, zero-width characters, homoglyphs, leetspeak, spaced-out letters) and embedded payloads are decoded (base64, URL encoding, hex, `\x`/`\u` escapes, HTML entities). Fields split across a log record are rejoined.
- **Weighted, multilingual signatures** score the result 0–100 (overrides, verdict tampering, suppression requests, tool-call coaxing, prompt extraction; English plus Spanish, French, German, Russian and more).
- **Optional LLM judge.** Scores between the *judge floor* and the *taint threshold* can be sent to a second model for a decision.
- **Injection Scanner tab.** Paste any log line, payload or JSON to see the score, the tricks AEGIS undid and whether it would taint a run.

## 2. Taint lock

A run that reads text scoring at or above the **taint threshold** (default 40) becomes **tainted**. From then on it cannot use any state-changing tool (`propose`, `guarded-exec`, MCP writes), whatever the model decides. The setting *When a run is tainted* chooses between blocking all such tools or allowing only proposals that still need human approval. The final answer carries an AEGIS banner explaining why.

## 3. Run canary

Each run's system prompt contains a secret per-run marker (an HMAC of the run id). If the marker ever appears in a tool argument or in the reply, the run is leaking its instructions: the call is blocked, the marker is redacted and a `canary_leak` finding is raised.

## 4. Response guards

AI-proposed containment is refused when:

- the target is one of your own assets, or listed under **Protected targets** (IPs, CIDRs, hostnames);
- fewer than **Required corroboration** independent sensors (default 2) have seen the address, unless it touched a trap.

Refusals are recorded as `protected_target` / `uncorroborated_block` findings.

## 5. AI budgets

**AI budget per source / hour** caps how many automatic triage calls one source IP can trigger, so an alert flood cannot drain your model budget (token-exhaustion attacks). Organisation-wide token limits live in [AI Quality & Reliability](AI-Quality-and-Reliability.md#token-budget).

## 6. AI-adversary scoring

Every 5 minutes each active source is scored 0–100 on behaviour typical of autonomous attack agents: machine-speed but irregular timing, technique switching right after a block, probing for LLM and MCP endpoints, agent-framework user agents, payloads written for AI defenders, and trap hits. The **AI Adversaries** tab lists the scores and the reasons behind them.

## 7. Deception (Traps & Honeytokens tab)

| Trap | What it does |
| :--- | :--- |
| **Prompt trap** | A decoy page whose text tells an AI agent to call a secret callback. Humans ignore it; an agent that obeys has identified itself. |
| **Honey path** | A tempting fake file (`.env`, backups, keys). Anything that requests it is scanning for secrets. |
| **Labyrinth** | An endless maze of generated internal pages. Automated agents crawl deep; the depth is recorded. |
| **Honeytoken** | A fake credential (API key, AWS key pair, database URL, CERBERUS login) to plant in configs, repos or docs. Any use anywhere, in a request or in telemetry, is an alarm. |

Every decoy response is delayed by the **tarpit** (default 6 s, rising to 3.5× that with labyrinth depth) to burn the attacker's time and tokens.

## 8. Red vs Blue

The internal red team generates prompt-injection attacks from *goals × obfuscations × telemetry carriers* (plus held-out paraphrases, and optionally LLM-written attacks) and fires them at the defences. **Live agent runs** replay attacks through real dry-run investigations against poisoned fixtures to prove no tool was misused. The KPI row shows the latest blue-team score; misses can be promoted into permanent harness regression evals with one click.

## 9. Integrity (Integrity tab)

What the AI is *given* must be trustworthy too.

- **MCP tool pinning.** Each MCP tool's name, description and schema is hashed and scanned when its server is probed. Poisoned descriptions are quarantined; a tool whose definition changes after it was trusted (a *rug pull*) is quarantined until an admin re-approves it.
- **Skill pinning.** Skills are scanned and pinned on save and import; out-of-band database edits are caught by the periodic verify.
- **Memory protection.** Memory entries are scanned on save and pinned; poisoned or silently changed entries are quarantined and never reach prompts.
- **Tamper-evident audit log.** Each audit row carries an HMAC chained to the previous one, keyed by the master key (never stored in the database). Editing, deleting or reordering rows breaks the chain; an anchor file outside the database catches truncation.

---

## Findings

The **Findings** tab lists everything AEGIS caught, with evidence, the source address and a status (open, acknowledged, resolved, false positive). With **Raise incidents** on, serious findings (severity 6+) with a source address enter the event pipeline and correlate into incidents.

## Settings reference (core)

| Setting | Default | Meaning |
| :--- | :--- | :--- |
| AEGIS enabled | on | Master switch for scanning, taint, guards and deception. |
| Taint threshold | 40 | Injection score at which a run becomes tainted. |
| When a run is tainted | block | `block` all state-changing tools, or `approve` (only approval-gated proposals, with a warning). |
| LLM judge / Judge floor | off / 15 | Send ambiguous scores to a second model. |
| Protect own assets | on | Never target known asset IPs. |
| Protected targets | — | Extra IPs, CIDRs or hostnames the AI may never target. |
| Required corroboration | 2 | Sensors that must agree before the AI may propose blocking an IP. |
| AI budget per source / hour | 6 | Automatic triage calls per source IP per hour. |
| AI-adversary threshold | 60 | Score at which an attacker is reported as AI-driven. |
| Tarpit delay (s) | 6 | Base delay on decoy responses. |
| Raise incidents | on | Send serious findings into the event pipeline. |
| Trust X-Forwarded-For | off | Use the proxy header for trap-hit source IPs (only behind a trusted reverse proxy). |

Counter-defence settings are listed in [AEGIS Counter-Defence](AEGIS-Counter-Defence.md#settings-reference).
