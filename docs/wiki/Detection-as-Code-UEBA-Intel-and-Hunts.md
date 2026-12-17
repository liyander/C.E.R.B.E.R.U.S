# Detection-as-Code, UEBA, Threat Intel & Threat Hunts

Four detection layers that run continuously and feed the same event pipeline as Wazuh, Snort and the WAF. Their matches become events, so they correlate into incidents, get AI triage and appear in the queue like any other sensor.

| Layer | Where | Runs |
| :--- | :--- | :--- |
| Sigma & YARA-lite rules | **Detection & MITRE → Sigma & YARA** | every minute on new events |
| Behaviour baselines (UEBA) | **Detection & MITRE → Behaviour (UEBA)** | every 15 minutes |
| Threat-intel feeds | **Detection & MITRE → Threat-intel feeds** | on ingest, feeds refresh on their own schedule |
| Retro-hunt and AI hunts | **Threat hunts** (`#/hunts`) | retro-hunt daily, AI hunts on a schedule (off by default) |

---

## 1. Sigma and YARA-lite rules

Rules that actually run, not just stored text.

- **Import** Sigma YAML (one or many documents, or a raw URL) and YARA-style text rules.
- **Backtest before go-live** against stored events: matches, sample hits and a field **coverage report** showing how each Sigma field was resolved.
- **Field mapping.** Sigma field names map to CERBERUS fields through aliases (`src_ip`/`IpAddress` → `source_ip`, `TargetUserName` → `username`, …). Fields your data does not have fall back to the event text, so most keyword rules work out of the box.
- **AI adaptation.** One click asks the AI to rewrite a rule for your local field names; the result is backtested before you save it.
- **Modifiers and conditions:** `contains`, `startswith`, `endswith`, `re`, `cidr`, `all`, `base64`/`base64offset`, `windash`, `lt/lte/gt/gte`, `exists`; conditions with `1 of`, `N of`, `all of`, `and/or/not` and parentheses.
- **Aggregations:** `selection | count() > 5`, `count(username) by source_ip > 10`, and `sum/avg/min/max(field) by … <op> N`, evaluated over a sliding `timeframe` window (default 1 h). A group fires **at most once per window**, so a sustained brute force is one alert, not hundreds.

A match becomes a `sigma` event with the rule's level and tags.

## 2. Behaviour baselines (UEBA)

Learns what is normal per user and per host from stored telemetry:

| Finding | Raised when |
| :--- | :--- |
| `ueba_unusual_hour` | A successful login in an hour holding under 3 % of that account's 30-day history. |
| `ueba_new_country` | First successful login from a new country (IP geolocation, cached; can be turned off). |
| `ueba_impossible_travel` | Two countries too far apart for the time between logins. |
| `ueba_bruteforce_success` *(critical)* | Repeated failures from an address, then a success for the same account from it within an hour. |
| `ueba_volume_spike` | A host's hourly event count jumps more than *spike z* (default 4) standard deviations above its 14-day profile (and at least 3× normal). |
| `ueba_new_behavior` | A host produces an event type never seen in its baseline. |

The tab shows per-user profiles (`/api/v1/ueba/profile/{username}`) and the thresholds.

## 3. Threat-intel feeds

Built-in public feeds need no key: **abuse.ch** Feodo, SSLBL, URLhaus and ThreatFox, **Spamhaus DROP**, **Emerging Threats** compromised hosts, **CINS Army** and **blocklist.de**. **AlienVault OTX** and **MISP** are added with an API key.

- Indicators land in the IOC watchlist with their feed, confidence and expiry; indicators that drop out of a feed age out.
- Matching happens **on ingest**: an event whose source address, or a domain/URL in its text, is a known indicator produces one `threatintel` event per indicator per day. It correlates into the same incident and raises its severity.
- The IP lookup page lists every feed that knows an address.

## 4. Threat hunts

**Retro-hunt (no AI, cheap).** Ingest matching only sees *new* events. When a feed lists an address *today* that was already talking to you last week, nothing would alert. The retro-hunt checks the last 14 days of history against the current indicators and raises what was missed. It runs daily and on demand (**Run retro-hunt**).

**AI hunts.** On a schedule (off by default), CERBERUS picks hypotheses from where it is blind or where something just changed:

- MITRE ATT&CK techniques with no rule and no incident;
- addresses threat intel just matched;
- accounts UEBA just flagged.

Each hypothesis runs as a read-only investigator agent that must end with a structured `HUNT_RESULT` verdict. Only hunts that found concrete evidence raise an event; clean hunts are recorded quietly, and a technique is not re-hunted within a week. A hunt whose agent read hostile text is recorded as **inconclusive** rather than clear (see [provenance scan](AEGIS-Counter-Defence.md#provenance-scan)). **Hunt this** on any candidate runs it immediately.

| Hunt setting | Default |
| :--- | :--- |
| AI hunts enabled | off |
| Interval | 24 h |
| Hypotheses per run | 2 |
| Agent | investigator |
| Look-back | 7 days |
| Retro-hunt enabled / look-back | on / 14 days |
| Minimum severity to raise | 5 |

## API

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/detect` | Rules, UEBA settings and findings, feeds. |
| `POST` | `/api/v1/detect/rules/import` · `/backtest` | Import Sigma/YARA rules; backtest a rule. |
| `PUT` / `DELETE` | `/api/v1/detect/rules/{rule_id}` | Enable, edit or delete a rule. |
| `POST` | `/api/v1/detect/rules/{rule_id}/adapt` | AI-adapt a rule to local fields. |
| `POST` | `/api/v1/detect/run` | Run rules now. |
| `PUT` | `/api/v1/ueba/config` | UEBA thresholds. |
| `POST` / `PUT` / `DELETE` | `/api/v1/intel/feeds` & `/{fid}` | Manage feeds; `/{fid}/sync` refreshes one. |
| `GET` | `/api/v1/intel/ip/{ip}` | Feeds that list an address. |
| `GET` / `PUT` | `/api/v1/hunts` & `/config` | Hunt history, candidates and settings. |
| `POST` | `/api/v1/hunts/run/stream` | **SSE**: run an AI hunt. |
| `POST` | `/api/v1/hunts/retro` | Run the retro-hunt now. |
