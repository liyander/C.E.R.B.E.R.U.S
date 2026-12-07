# Integrations, Alerting, Reporting & Administration

Everything required to wire CERBERUS into your environment, automate notifications, and manage users securely.

---

## 1. AI Providers (`#/providers`) & AI Usage (`#/ai-usage`)
- **Supported Endpoints**: Any OpenAI-compatible `/chat/completions` API — including **NVIDIA NIM**, **Groq**, **OpenRouter**, **Google Gemini**, **OpenAI**, **Anthropic**, **Ollama**, **LM Studio**, and **vLLM**.
- **How to configure**:
  1. Go to **Administer → AI providers → Add provider**.
  2. Enter Provider Name, Kind, Base URL, and API Key (encrypted with Fernet at rest).
  3. Click **Load models**, choose a default model, click **Test**, and set one provider as **Active**.
  4. **Pro Tip**: Add multiple providers (or multiple models on the same provider) to unlock automatic multi-model diversity and failover in **AI Council**, **Swarm**, **Agent-in-Loop**, and **A/B Model Arena**.
- **Cloud Prompt Redaction**: Requests to external cloud providers automatically redact emails, IPs, and common credential patterns when enabled; local endpoints (Ollama/LM Studio) receive full evidence.
- **AI Usage (`#/ai-usage`)**: Tracks token usage, request counts, latency, errors, and cost-shaped metrics broken down by purpose (`chat`, `triage`, `harness:*`, `council:*`) and by user.

---

## 2. Telemetry Integrations (`#/integrations`)

| Integration | How to Connect |
| :--- | :--- |
| **Grafana (Prometheus + Loki)** | Paste the CERBERUS webhook bearer token into a Grafana contact point; provide Grafana URL + a **read-only service-account token** (datasource UIDs auto-detect on save). |
| **Wazuh SIEM** | Provide Wazuh Dashboard / Indexer URL and read-only credentials; CERBERUS pulls alerts, agents, SCA, and vulnerabilities without modifying Wazuh. |
| **open-appsec WAF** | Read live from agent logs shipped to Loki; asset/agent inventory is recorded automatically. |
| **Snort IDS** | Read live from Snort alerts shipped to Loki (supports both standard and systemd-journal forwarder formats). |
| **Generic Event Intake** | Push JSON events from any custom tool to `POST /api/v1/ingest/events` using the bearer token shown on Integrations. |
| **Threat Intel** | **GreyNoise** works without an API key; optionally add an **AbuseIPDB** key for deeper IP enrichment. |
| **Email (SMTP / Gmail)** | Configure a Gmail App Password or SMTP server to enable email verification, Threat Alerts, AI Watch alerts, and Scheduled PDF Reports. |

---

## 3. Threat Alerts (`#/threat-alerts`) & Scheduled Reports (`#/reports`)
- **Threat Alerts**: Create threshold rules watching **Overall Threat Level**, **Attack Forecast Likelihood**, **Asset Risk**, or **New Incident Severity**. Set the threshold slider, cooldown window (`1h`–`72h`), and verified email recipients. Use **Send test** to verify delivery.
- **Scheduled Reports**: Enable daily or weekly **PDF Security Reports** complete with an AI executive summary, key metrics, and top incidents, emailed automatically to admins and extra recipients.

---

## 4. Users, Roles, Announcements & Audit Log
- **Users & Roles (`#/users`)**: Manage **Admin** (full control over integrations, servers, approvals, users, and skills) and **Analyst** (investigate, run Harness/Council, work queue) accounts. Supports email invitations, verification, password resets, account disabling, and TOTP MFA.
- **Announcements (`#/announcements`)**: Broadcast operational banners (maintenance windows, active incident notices) to all signed-in SOC analysts.
- **Audit Log (`#/audit`)**: Immutable chronological ledger of every sign-in, configuration change, prompt-injection detection, incident promotion, approval decision, and SSH command execution.
