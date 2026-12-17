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
  - **Disposition on close**: Closing records a disposition (true positive, benign, false positive, noise, duplicate). This is the ground truth AI accuracy is measured against; see [AI Quality & Reliability](AI-Quality-and-Reliability.md).
  - **Similar past cases**: Each incident shows the closest incidents your analysts already closed and how they ended.
  - **Response**: Approved containments run with a time limit and one-click undo; see [Response Loop, Connectors & Ticketing](Response-Loop-and-Connectors.md).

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

## 7. Plain-English Event Search
On **Events**, type a question such as *"critical ssh events from 45.9.1.2 in the last 6 hours"*. CERBERUS turns it into the exact event filter (and a LogQL query when Loki is connected) and shows it to you **before** anything runs, so you can edit it. The AI is used when available and a deterministic parser covers common phrasing as a fallback. Whatever the AI returns is validated against an allow-list of fields and values, so it can only ever produce a read-only filter.

## 8. Shift Handover (`#/handover`)
A report of what happened, what is still open and what is waiting on a human, built from the database for the last 12 hours (always available). An optional AI pass adds a short narrative and the three things the incoming shift should do first. It can be posted to ChatOps automatically at configured shift-change hours (default 06:00 and 18:00 UTC).

## 9. On-call (`#/oncall`)
A phone-friendly page with pending AI approvals, server commands and urgent incidents as large cards with one-tap decisions. Chat approval links open it directly. See [Response Loop, Connectors & Ticketing](Response-Loop-and-Connectors.md#5-chat-approvals-and-on-call).
