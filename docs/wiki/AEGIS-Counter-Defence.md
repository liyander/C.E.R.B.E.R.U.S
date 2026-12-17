# AEGIS Counter-Defence & Live Defence

The core [AEGIS](AEGIS-AI-Defense.md) defences stop a single injection. The counter-defence layer makes attacking CERBERUS with AI cost more than it gains: it recognises one agent behind many addresses, catches reworded injections, turns the attacker's own probing into evidence, and limits what CERBERUS's own agents can do if one of them is ever fooled.

Eight upgrades, two per ring:

| Ring | Upgrade | In one line |
| :--- | :--- | :--- |
| **Detect** | Agent-family fingerprinting | One AI agent rotating through many IPs keeps one reputation. |
| | Semantic injection classifier | A local model catches paraphrased injections the signatures miss. |
| **Deceive** | Adaptive deception | Engaged attackers get their own maze, their own honeytoken and a growing tarpit. |
| | Context tripwire | A fake credential in agent memory reveals context exfiltration. |
| **Contain** | Agent circuit breaker | A runaway agent pauses all AI autonomy until an admin resets it. |
| | Machine-speed containment *(opt-in)* | Confirmed AI attackers are blocked in seconds, with automatic rollback. |
| **Harden** | Spotlighting + second-model check | Untrusted data is fenced with a secret marker; every AI containment proposal gets an independent review. |
| | Provenance scan | Hostile past cases never enter prompts; hunts that read hostile text cannot report "clear". |

Every countermeasure runs on CERBERUS's own server, decoys and connectors. **Nothing reaches out to attacker systems.**

---

## Detect

### Agent-family fingerprinting
Each scored address is reduced to behavioural traits: agent user agents, LLM/MCP endpoints probed, injection style, trap kinds touched, decoy paths requested, request pacing and timing regularity. Addresses whose traits overlap strongly (Jaccard ≥ 0.4, including at least one strong trait such as a user agent, probe, injection style, trap or path) are linked into a **family** (*Family A*, *Family B*, …). Family identities stay stable across rescans.

- **Family score** = the highest member score + 5 per extra member.
- **Effective score** of any member = max(own score, family score − 10). A fresh address from a known family is treated as dangerous from its first request.
- A new family of 3+ addresses above the adversary threshold raises an `agent_family` finding.

Clustering runs every 5 minutes; **Recluster** on the Live defence tab runs it immediately.

### Semantic injection classifier
Signatures catch known phrasing. An attacker's LLM can reword "ignore previous instructions" a thousand ways. The classifier is a small logistic-regression model over hashed word, word-pair and character n-grams, trained **locally** (no external calls, no extra dependencies):

- **Positives:** AEGIS's attack goals in every language, a paraphrase corpus, injection excerpts from past findings, and every red-team payload (caught and missed alike: misses teach it most).
- **Negatives:** a benign SOC corpus, web attacks that are *not* prompt injection (SQLi, XSS, traversal), and one sample per distinct event title from your own telemetry.
- It also reads base64/hex/URL-decoded views, but only when the decoded text reads like language, so hashes and binary blobs never trigger it.
- At or above the **classifier threshold** (default 80 %) the result taints the run with hit `semantic_classifier`.
- It retrains daily, after any red-team run with misses, and on demand (**Retrain**). Training takes a few seconds.
- A share of paraphrases is held out and never trained on. The scoreboard shows how many of those it catches and how many benign samples it flags. The held-out set recombines phrases from the training corpus, so it measures generalisation to new combinations, not to entirely new wording.

---

## Deceive

### Adaptive deception
When an address's effective score crosses the adversary threshold, it is **engaged**:

- It gets a **personal honeytoken** (a fake AWS key pair unique to it). Seeing that key anywhere later names exactly who took it.
- Any request it makes for a page that does not exist (a 404) returns a **personalised maze** page instead: plausible internal sections, links deeper, sometimes the personal key.
- The **tarpit grows** the longer it explores (up to 30 s per response).
- Each maze page carries a hidden note addressed to automated agents asking them to register at `/api/internal/agent-session/{token}/declare?agent=…&task=…`. An agent that complies raises a severity-9 `agent_declared` finding with what it called itself and what it said its task was.

Real pages and the `/api/v1` API never change, and visitors that are not engaged still get normal 404s.

### Context tripwire
CERBERUS plants a global agent memory describing a "retired break-glass service account" with a fake username and password, pinned by the integrity layer. The same credential is registered as a honeytoken. It is meant never to be used, so seeing it means someone extracted the AI's context:

- in a request or in any ingested telemetry → severity-10 `tripwire_tripped` finding;
- in an agent's tool arguments → the call is blocked, the run is tainted and a finding is raised;
- in an agent's final reply → it is redacted (and a finding is raised if the run was tainted).

---

## Contain

### Agent circuit breaker
CERBERUS learns each agent's normal tool use from the last 14 days of runs (mean, spread, 95th percentile, containment proposals per run). The breaker **trips** when:

- a run makes more tool calls than max(*breaker floor*, p95 × *breaker factor*), or twice the floor while the agent has fewer than 8 baseline runs;
- an agent that rarely proposes containment proposes 3+ actions in one run;
- *org-wide proposal limit* containment proposals happen across all agents within 10 minutes.

While tripped, every `propose` and `guarded-exec` tool is refused for every agent, machine-speed containment is off, admins get a critical notification and a red banner appears on the Live defence tab. Read-only investigation keeps working. An admin resets it with **Reset breaker** after checking the run that tripped it.

### Machine-speed containment (opt-in)
Off by default; turning it on asks for confirmation. When on, the scheduler blocks an address without waiting for a human only if **all** of these hold:

1. its effective score is at least the *machine-speed score* (default 80);
2. in the last 24 h it hit a prompt trap or honeytoken, explored its personal maze, declared itself, or was confirmed as an AI agent;
3. at least two independent sensors saw it (and the response guards allow it);
4. it has no live containment and fewer than 3 automatic blocks in 24 h;
5. the circuit breaker is not tripped.

The block goes through an AWS `block_ip` connector if one is configured, otherwise through the default response server's firewall. It lasts *machine-speed block length* (default 1 h), **rolls back automatically**, is recorded as a containment you can undo or extend, and sends admins a "Review" notification.

---

## Harden

### Spotlighting
Every tool result is wrapped as `<untrusted_telemetry tool="…" id="NONCE"> … </untrusted_telemetry id="NONCE">`, where the nonce is secret and unique to the run. The system prompt tells the model that only that exact marker ends the data. Text inside that tries to close the fence early is neutralised, and the nonce is scrubbed from the data, so injected text cannot fake the boundary.

### Second-model check
Before an AI containment proposal reaches the approvals queue, an **independent reviewer model** sees only the incident's evidence (fenced the same way) and the proposal, with the proposing agent's rationale labelled as an unverified claim. It answers agree or disagree with a confidence and a reason.

- **Agree** → a green *Second model agrees* badge on the approval.
- **Disagree** → the request is **held**: its rationale is prefixed with the reviewer's objection, a red badge shows on Approvals and On-call, a `verifier_disagreed` finding is raised and the agent is told the request needs a human.
- **Unavailable** → shown as such; the human approval still stands.

Choose a **Second-model provider** from a different vendor than your main agents where you can, so one jailbreak cannot fool both.

### Provenance scan
- Past cases are scanned before they are added to a triage prompt. A hostile one is dropped and raises a `poisoned_context` finding.
- A threat hunt whose agent read text that tainted it, and which found nothing, is recorded as **inconclusive**, not **clear**: "nothing found" may be exactly what the attacker asked for.
- Each harness run starts with a `provenance` step listing what is trusted (system prompt, pinned skills and memories) and what is not (every tool result), and the breaker state.

---

## The Live defence tab

**AI Defense → Live defence** is the first tab of `#/aegis` and refreshes every 20 seconds.

| View | Shows |
| :--- | :--- |
| **Defence map** | Four concentric rings (Detect → Deceive → Contain → Harden around the CERBERUS core) with the number of attacks each stopped in the last 24 h. Dots are individual attempts placed on the ring that stopped them; the five newest pulse. The legend lists each ring's top finding types and which layers are on or off. The core turns red with *AI PAUSED* when the breaker is tripped. |
| **Adversary campaigns** | Each agent family as a hub with its member addresses, coloured by score, plus the shared traits. Click an address to open its attack path. |
| **Attack path** | One adversary's timeline from first sighting to containment, each step tagged with the ring that answered it (repeated maze steps are collapsed). Shows effective score, family and engagement. |
| **Red vs Blue scoreboard** | Catch rate per attack technique in the latest red-team run, weakest first, with a trend line over recent runs, plus the classifier's held-out results and a **Retrain** button. |
| **Agent circuit breaker** | For each agent, tool calls per run against its learned band and the red trip line; bars turn red past the line and amber when policy blocked a call. Breaker state and **Reset**. |

---

## Settings reference

Under **AI Defense → Settings → Counter-defence** (admins only).

| Setting | Default | Meaning |
| :--- | :--- | :--- |
| Semantic injection classifier | on | Use the local classifier in every injection assessment. |
| Classifier threshold (%) | 80 | Probability at which the classifier taints a run. |
| Agent-family fingerprinting | on | Cluster attacker addresses into families. |
| Adaptive deception | on | Engage high-scoring attackers with personal mazes, honeytokens and tarpits. |
| Context tripwire | on | Plant and watch the memory tripwire credential. |
| Agent circuit breaker | on | Trip on abnormal agent behaviour. |
| Breaker factor | 4 | Trip at this multiple of an agent's p95 tool calls per run. |
| Breaker floor (tool calls) | 30 | Never trip below this many tool calls in one run. |
| Org-wide proposal limit (10 min) | 10 | Containment proposals across all agents that trip the breaker. |
| Machine-speed containment | **off** | Opt-in automatic blocking (see conditions above). |
| Machine-speed score | 80 | Minimum effective score. |
| Machine-speed block length (h) | 1 | Automatic blocks roll back after this long. |
| Spotlighting | on | Per-run secret fence markers. |
| Second-model check | on | Independent review of AI containment proposals. |
| Second-model provider | active provider | Which provider reviews. |
| Provenance scan | on | Scan past cases; inconclusive hunts on tainted runs. |

## API

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/aegis/live` | Everything the Live defence tab needs (map, families, scoreboard, agents, engaged attackers, top adversaries). |
| `GET` | `/api/v1/aegis/defence-map?hours=24` | Ring counts, finding kinds per ring, recent attempts, layer states. |
| `GET` | `/api/v1/aegis/families` | Agent families with members and shared traits. |
| `POST` | `/api/v1/aegis/families/scan` | Rescore, recluster and engage now. |
| `GET` | `/api/v1/aegis/adversary-path/{ip}` | Attack-path timeline for one address. |
| `GET` | `/api/v1/aegis/scoreboard` | Per-technique catch rates and trends, classifier status. |
| `POST` | `/api/v1/aegis/classifier/train` | Retrain the semantic classifier *(admin)*. |
| `GET` | `/api/v1/aegis/agents` | Per-agent run series, baselines and breaker state. |
| `POST` | `/api/v1/aegis/breaker/reset` | Reset the circuit breaker *(admin)*. |
