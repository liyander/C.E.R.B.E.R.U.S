# AI Quality & Reliability

Two things a SOC needs before it can lean on AI: proof that the AI is right often enough, and confidence that long AI work survives restarts, deploys and flaky networks.

- **AI quality** (`#/ai-quality`): accuracy against analyst ground truth, drift alerts, benchmarks on your own incidents, similar-case retrieval and a daily token budget.
- **Reliability**: background jobs, checkpoints, automatic resume, a run watchdog, a pre-deploy self-check and an automated test suite.

---

## AI quality

### Ground truth: dispositions
When analysts close an incident (on the incident page, the queue or On-call) they record a **disposition**:

| Disposition | Meaning |
| :--- | :--- |
| True positive | Real attack or policy violation |
| Benign | Expected or authorised activity |
| False positive | The detection was wrong |
| Noise | Background scanning, no impact |
| Duplicate | Duplicate of another incident |

Closes made by machines (auto-close, suppressions) are labelled `system` and left out of accuracy by default, so the AI is not graded on its own echo.

### Verdict log and metrics (Accuracy tab)
Every AI triage verdict is stored with the provider, model, prompt version, and the skill and past cases that informed it. The Accuracy tab shows:

- accuracy, precision and recall on "is this a real threat?" (malicious/suspicious vs the rest), plus exact agreement;
- a confusion matrix and calibration by stated confidence;
- a weekly trend, and breakdowns by model, prompt version and skill;
- **the misses that matter most**: the AI said benign or noise and an analyst confirmed an attack.

### Drift
Once a day the last 7 days are compared with the 30 days before. A drop of more than *drift threshold* points (default 15, minimum 10 labelled samples) notifies admins.

### Similar past cases
A TF-IDF index over closed incidents (title, AI reason, close reason, notes, rule, technique) is rebuilt every few minutes. For a new incident it returns the closest past cases and how analysts closed them; shared rule ids, source IPs and assets add a bonus. These appear as a **Similar cases** card on the incident page and, when enabled, are added to the triage prompt (the closest 3 by default) together with the best-matching trusted skill. Past cases are scanned for injections first; hostile ones are dropped (see [provenance scan](AEGIS-Counter-Defence.md#provenance-scan)).

### Benchmarks (Benchmarks tab)
Replay triage on labelled incidents with any provider/model and compare results on **your** data. Past-case retrieval during a benchmark only sees cases closed *before* each incident, so there is no hindsight. Each benchmark run can be opened to see every incident, the expected and predicted verdicts, and the score.

### Token budget
Under **AI quality → Budget** (admin):

| Setting | Default | Behaviour |
| :--- | :--- | :--- |
| Daily token limit | 0 (off) | Tokens per UTC day across all providers. |
| Soft limit (%) | 80 | From this share of the limit, calls switch to the fallback provider. |
| Fallback provider | none | A cheaper or local provider used after the soft limit (its own usage does not count toward the limit). |
| Block background work | on | At the limit with no fallback, refuse automatic work (triage, watch, hunts, reports). |
| Block interactive work | off | At the limit with no fallback, also refuse chat, harness and council. |

The budget resets at 00:00 UTC; the tab shows usage against the limit.

| Quality setting | Default |
| :--- | :--- |
| Use matching skill in triage | on |
| Use similar past cases in triage | on |
| Past cases per prompt | 3 |
| Drift alert / threshold / minimum samples | on / 15 points / 10 |

---

## Reliability

### Background jobs
Long AI work (harness runs, swarms, loops, council sessions, pipelines, benchmarks, hunts) runs in its own thread, independent of the HTTP request that started it. The browser only watches the job's event log over SSE, with keep-alive comments every few seconds so proxies don't close idle streams. If a proxy cuts the connection, the page reloads or the laptop sleeps, the work carries on and the browser re-attaches by job id. Jobs and their events are stored in SQLite, so the log is still readable after a restart.

### Checkpoints, watchdog and auto-resume
- Harness runs checkpoint after every tool round.
- On startup nothing can be in flight, so runs still marked running become **interrupted** (resumable) and transitional council sessions become failed.
- Every two minutes, runs with no new step for 15 minutes that no live job owns are marked interrupted.
- Runs a person started that a restart or deploy cut off are **resumed automatically** from their checkpoint (at most twice per run). The old job points to its continuation, so a watching browser follows it and shows a short notice. Turn this off under **AI quality → Settings → Auto-resume**.

### Pre-deploy self-check
`deploy.sh` runs the self-check on the new code **before** restarting the service, against a throwaway copy of the live database:

```bash
cd backend && python -m app.selfcheck --data ../data [--llm]
```

1. the code imports and the schema migrates the real database;
2. the app boots and answers HTTP;
3. AEGIS catches at least 95 % of its red-team corpus (including held-out paraphrases) with no false positives on recent real events;
4. Sigma rules and detection fixtures still convert and match;
5. with `--llm`: the security eval scenarios pass at least as well as last time.

Exit code 0 means safe to restart; anything else makes `deploy.sh` roll back to the previous version.

### Automated tests and CI
`backend/tests/` holds a pytest suite covering detection (Sigma, aggregations, YARA-lite, threat intel, UEBA, NL search), the response loop (SSH lifecycle, every connector against a fake HTTP layer, AWS SigV4 test vector), AI quality, jobs and hunts, the HTTP API, integrity and the AEGIS counter-defence. It needs no network and no AI provider:

```bash
cd backend
pip install -r requirements.txt pytest
CERBERUS_NO_SCHEDULER=1 python -m pytest -q
```

`.github/workflows/ci.yml` runs the suite, the self-check on an empty data directory and a JavaScript syntax check on every push to `main` and on every pull request.

## API

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` / `PUT` | `/api/v1/ai/quality` & `/config` | Metrics, drift, benchmarks, dispositions; quality settings. |
| `POST` | `/api/v1/ai/quality/benchmark/stream` | **SSE**: run a benchmark. |
| `GET` | `/api/v1/ai/quality/benchmarks/{run_id}` | One benchmark's per-incident results. |
| `GET` / `PUT` | `/api/v1/ai/budget` | Budget status and settings *(PUT: admin)*. |
| `GET` | `/api/v1/incidents/{incident_id}/similar` | Closest past cases. |
| `GET` | `/api/v1/jobs` · `/{job_id}` · `/{job_id}/stream` | List jobs, poll events (`?after=N`), or follow over SSE. |
| `GET` / `PUT` | `/api/v1/reliability/config` | Auto-resume setting. |
