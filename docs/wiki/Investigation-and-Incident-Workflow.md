# Investigation, Triage & Incident Workflow

CERBERUS streamlines L1–L3 investigations from initial alert correlation all the way to AI-assisted closure reports.

---

## 1. Enforcer Console (`#/console`)
Interactive chat with the CERBERUS AI SOC Analyst:
- **How to use**:
  - Ask any question in plain language (e.g., *"Did any IP with failed SSH logins also succeed in the last 24h?"*).
  - Use **`@source` mentions** (e.g., `@wazuh`, `@snort`, `@openappsec`, `@loki`) to focus the analyst on a specific telemetry engine.
  - Expand **Evidence queries** below any answer to audit the exact bounded tool calls and arguments executed.
  - Use **Copy**, **👍 / 👎 Feedback**, or **Email to admins** on any response.

## 2. Priority Queue (`#/queue`) & Incidents (`#/incidents`)
Events sharing the same target asset and source IP within a correlation window are automatically grouped into **Incidents**.
- **AI Auto-Triage**: Every new incident automatically receives an AI **Verdict** (`malicious` / `suspicious` / `benign` / `noise`), **Confidence**, **Plain-Language Reason**, and **MITRE ATT&CK Technique**.
- **Priority Score (0–100)**: Ranks your **Queue** so analysts work the most dangerous case first — factoring in severity, asset criticality, internet exposure, CISA KEV/EPSS vulnerabilities, Attack Forecast likelihood, and AI verdict.
- **Case Workflow**:
  - **Assign** an owner, update status (`open`, `investigating`, `contained`, `resolved`, `false_positive`) with a reason, and track **SLA response deadlines** (with automatic escalation of overdue cases).
  - **Merge / Split** related incidents, add analyst **Notes**, and monitor **MTTA / MTTR** metrics.
  - **Per-Incident Playbooks**: Ordered response checklists tailored to the incident type (SSH brute force, web attack, network scan, generic) with one-click proposed commands.
  - **AI Closure Report**: One-click generation of a structured *What happened / Impact / Root cause / What was done / Recommendation* summary saved directly into the incident notes.

## 3. Timeline (`#/timeline`)
Unified chronological view of security events, detections, incident state changes, and response actions — searchable and filterable by host, IP, or severity.

## 4. IP Lookup (`#/ip`)
Investigate everything CERBERUS knows about any IP address on one page:
- Aggregates all **Wazuh**, **Snort**, **open-appsec WAF**, **Loki**, and **Incident** history for that IP.
- Enriches public IPs with **GreyNoise** (works out of the box without a key) and optional **AbuseIPDB** reputation data.
- Generates an AI verdict distinguishing targeted attackers from benign internet background noise or internal reverse proxies.

## 5. Unusual SSH-Login Detection
Runs automatically every 5 minutes against Loki SSH sign-in logs:
- First pass builds a baseline of normal `(user, source_ip, host)` pairs.
- Subsequent **first-seen accounts or source IPs** logging in successfully automatically generate an incident for immediate verification.

## 6. Tag & Discuss (Global Evidence Tray)
On **Events**, **Logs**, **Alerts**, and **Timeline**, click the **Tag** button on any rows of interest. The floating **Tag Tray** at the bottom lets you open a side drawer and ask the AI analyst to correlate all tagged items together.
