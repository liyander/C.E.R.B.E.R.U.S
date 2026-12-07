# SOC Operations & Integrations

CERBERUS connects your AI agents directly to real SOC workflows, live telemetry dashboards, vulnerability management, and approval-gated server remediation.

---

## 1. SOC Operational Superpowers (Harness & Council)

Every completed **AI Council** session (`#/council/CNC-xxx`) and **AI Harness** run (`#/harness/RUN-xxx`) includes built-in operational actions:

- **Promote to Incident**: One-click conversion of an AI verdict into a live CERBERUS Incident (`incidents` table), automatically populated with severity, extracted attacker IP, MITRE ATT&CK technique, confidence, and audit back-link.
- **Executive Evidence Pack Export (`.md`)**: Generates a clean, board-ready Markdown report bundling the mission, consensus vote, extracted IOCs, MITRE techniques, agent findings, and step-by-step execution trace.
- **Automatic IOC & Attack Entity Map**: Automatically extracts **IPv4 addresses** (with clickable `#/ip?q=...` pivot links), **CVEs**, **MITRE ATT&CK IDs (`T1xxx`)**, and referenced **`INC-`/`EVT-`/`RUN-`** IDs from every investigation.
- **1-Click Save to SOC Memory**: Persist any verified fact, internal proxy IP, or confirmed false-positive pattern directly into `harness_memory` so every future agent run remembers it permanently.

---

## 2. Live Telemetry & Grafana Integration

![Grafana Node Exporter Telemetry](../images/grafana-telemetry.png)

- **Wazuh SIEM**: Agent health, high-severity alerts, FIM/syscheck, rootkit alerts, and CIS/SCA compliance assessments.
- **Grafana (Prometheus + Loki)**: Native rendering of Grafana dashboards (including scalar/stat/gauge/timeseries panels), instant PromQL/LogQL queries, and time-range correlation.
- **open-appsec WAF**: Separates `Prevent` (blocked) vs. `Detect` (reached origin) web attacks across SQLi, XSS, path traversal, and scanners.
- **Snort IDS**: Network-layer signature alerts correlated with endpoint and web telemetry.

---

## 3. Vulnerability Exposure & Patch Plan

![CERBERUS Patch Plan](../images/patch-plan-ui.jpg)

- **CISA KEV + FIRST EPSS Prioritization**: Ranks CVEs across your fleet by active exploitation, exploitation probability, and internet-facing exposure.
- **Actionable Patch Plan**: Groups fixes by machine and by OS package, flags pending reboots and overdue SLA dates, and generates exact upgrade commands.
- **Approval-Gated SSH Execution**: Register Linux servers under **Administer → Servers** with host-key pinning. AI agents can propose commands or patch plans, **dangerous/destructive commands are blocked outright**, and nothing executes until an admin explicitly clicks **Approve**.
