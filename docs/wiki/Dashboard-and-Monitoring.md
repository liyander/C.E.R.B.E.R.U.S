# Dashboard, Monitoring & Telemetry

CERBERUS gives your SOC a unified operational picture across endpoints, network IDS, web firewalls, metrics, and logs.

---

## 1. Main Dashboard (`#/dashboard`)
The **Dashboard** refreshes every minute and summarizes your entire security posture on one screen:
- **Overall Threat Level (0–100)**: A live ring gauge combining your worst Attack Forecast likelihood, recent high-severity incidents, Detect-mode web attacks let through, and highest Asset Risk score — with a clickable **"Why"** driver breakdown.
- **Application Vital Signs**: Health cards for every connected tool (**Wazuh**, **Grafana / Servers**, **open-appsec WAF**, **Snort IDS**, **Incidents & Forecast**, **Exposure & Patching**, and **AI Engine**).

## 2. Overview (`#/overview`)
Your executive landing view showing open incident counts, recent alerts, quick actions, and the **Load demo data** toggle for evaluation.

## 3. Infrastructure & Live Grafana Dashboards (`#/infrastructure`)
![Grafana Node Exporter Telemetry](../images/grafana-telemetry.png)

- **Native Grafana Rendering**: Renders your Grafana dashboards (including `Node Exporter Full`, stat/gauge/timeseries/table panels) directly inside CERBERUS with variable selectors (`JOB`, `NODENAME`, `INSTANCE`), time-range pickers, panel search, and auto-refresh.
- **How to use**:
  1. Select a dashboard from the **All applications** switcher or **Infrastructure** page.
  2. Filter panels by keyword or section tabs (`Quick CPU / Mem / Disk`, `Memory Meminfo`, etc.).
  3. Click **Summarize this page** in the top-right to have the AI explain current spikes or anomalies.

## 4. Logs (`#/logs`)
Live Loki log explorer built for fast SOC hunting:
- Filter by source, host, severity, or free-text/LogQL query over customizable time windows (`15m`, `1h`, `6h`, `24h`).
- Switch between **Raw Stream**, **Facets**, and **Log Patterns** (automatic clustering of repetitive noise).
- **Tag & Discuss**: Click the tag button on any log line to collect evidence into the bottom **Tag Tray**, then discuss all tagged lines with the AI analyst in one click.

## 5. AI Watch (`#/watch`)
A scheduled background analyst that continuously monitors your servers, logs, and security sensors:
- Detects **silent sensors**, **disconnected Wazuh agents**, **stopped log pipelines**, **WAF policy-reload loops**, and **CPU/RAM/disk saturation**.
- **How to configure**: Open **Monitor → AI watch**, set the check interval (e.g., every 15–60 minutes), toggle individual checks, adjust CPU/RAM/disk thresholds, and click **Run now** to test immediately.

## 6. Attack Forecast (`#/forecast`)
Predictive early-warning engine that spots multi-stage intrusions *before* compromise:
- Tracks patterns such as reconnaissance turning into exploitation, accelerating password guessing against valid accounts, internet-facing vulnerable hosts under active probing, and successful logins after heavy failures.
- Each forecast displays **Likelihood (%)**, **Stage Reached**, **Primary Evidence**, **What Usually Comes Next**, and **Recommended Actions**, and can automatically alert admins or open an incident.

## 7. Events (`#/events`) & Assets (`#/assets`)
- **Events**: Normalized cross-source event ledger from Wazuh, Snort, open-appsec, and webhook intake. Click any row to inspect raw JSON or tag it for AI discussion.
- **Assets**: Discovered inventory of hosts/servers with criticality, internet-exposure flags, linked Wazuh agent, and recent event counts.
