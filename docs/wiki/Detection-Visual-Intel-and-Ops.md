# Detection Engineering, Visual Intelligence & SOC Ops

CERBERUS includes a dedicated **SOC Studio** suite (`soc_studio.py`) that adds MITRE ATT&CK coverage, AI detection rule generation, IOC threat feeds, interactive attack graphs, GeoIP threat mapping, Incident War Rooms, ChatOps, external ticketing, LLM Ops, and compliance posture scoring.

---

## 1. Detection Engineering & MITRE ATT&CK (`#/detections`)

### Interactive MITRE ATT&CK Heatmap
- Maps all correlated incidents (`ai_technique` + automatic classification) and saved custom rules across all **12 Enterprise Tactics** (Reconnaissance → Impact).
- Color-codes cells by incident volume and maximum severity, with a green indicator dot wherever custom detection rules provide coverage.

### AI Detection Rule Generator (`Sigma` · `Wazuh` · `Loki` · `Snort`)
1. Open **Investigate → Detection & MITRE → AI Detection Rule Generator**.
2. Choose a rule format (**Sigma YAML**, **Wazuh XML**, **Loki LogQL**, or **Snort Signature**).
3. Optionally pick a source incident (`INC-xxx`) and describe the threat behavior, then click **Generate rule**.
4. Click **Test against events** to dry-run the generated rule against the last 500 stored events, then click **Save rule to library**.

### IOC Watchlist & Threat Feed Sync
- Add custom **IPv4**, **Domain**, **Hash**, or **CVE** indicators with confidence scores and tags.
- Click **Sync Feodo Tracker C2 Feed** to import live botnet C2 IPs from `abuse.ch` (no API key required) and automatically scan your event store for matches.

---

## 2. Attack Path Graph, GeoIP Map & War Rooms (`#/threat-map` & `#/war-room/{id}`)

### Interactive SVG Attack Path Graph
- Renders a clickable node-link graph connecting **Attacker IPs → Incidents → Target Assets / CVEs ← Council Sessions**.
- Click any node to pivot directly into **IP Lookup**, **Incident War Room**, **Assets**, **Vulnerabilities**, or **AI Council**.

### Live GeoIP Threat Map
- Aggregates public external attacker IPs across events and plots geolocated attack markers sized by volume and colored by severity.
- Hover over any marker to see IP, city, country, event count, and ISP; click any marker to open **IP Lookup**.

### Incident War Room (`#/war-room/{id}`)
- Dedicated collaboration workspace per incident combining:
  - Incident vitals, severity, MITRE technique, and extracted IOCs.
  - Scoped **Attack Path Graph** and linked **AI Council** verdicts.
  - **External Ticketing Sync**: Push the incident straight to **GitHub Issues**, **Jira**, or a **Custom Webhook** and track the external ticket link in the War Room.

---

## 3. Compliance, ChatOps & LLM Ops (`#/compliance`)

### CIS / NIST CSF / ISO 27001 Compliance Scorecard
- Computes live organizational readiness (`0–100%`) across 6 controls: **MFA Adoption**, **SSH Host-Key Pinning**, **Continuous Audit Logging**, **AI Citation Grounding**, **Detection & IOC Coverage**, and **Critical Incident SLA Hygiene**.
- Click **Export Auditor Report (`.md`)** to download a ready-to-share compliance table.

### Provider Rate-Limit Cooldowns & Model Leaderboard
- **60-Second Cooldowns**: Whenever an LLM provider returns `429`, timeout, or `5xx`, CERBERUS automatically places it on a 60-second cooldown and routes Harness & Council traffic around it to healthy fallbacks.
- **Model Accuracy, Latency & Cost Leaderboard**: Compares every configured model across total calls, **Avg Grounding %**, **Avg Latency**, **Fallback Count**, **Total Tokens**, and **Estimated Cost**.

### ChatOps (`Slack` · `Discord` · `Microsoft Teams`) & Scheduled Council Briefings
- Connect incoming webhooks for **Slack**, **Discord**, **Microsoft Teams**, or generic JSON with native formatting and a 1-click **Send test** button.
- Create **Scheduled Autonomous Council Briefings** (Daily UTC or On Critical Incident) with enable/pause switches.
