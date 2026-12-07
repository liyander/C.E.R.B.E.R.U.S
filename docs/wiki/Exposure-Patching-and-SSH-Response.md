# Exposure, Patching & Approval-Gated SSH Response

CERBERUS bridges vulnerability management and safe, human-approved host remediation — plus operational superpowers for every AI Harness and AI Council investigation.

---

## 1. Asset Risk (`#/risk`) & Vulnerability Priority (`#/vulns`)
- **Asset Risk**: Scores every machine `0–100` by combining Wazuh vulnerabilities, Prometheus health, Snort IDS hits, open-appsec WAF attacks, and internet exposure.
- **Vulnerability Priority**: Ranks CVEs across your fleet using live **CISA KEV** (Known Exploited Vulnerabilities), **FIRST EPSS** (exploitation probability), and asset exposure so you patch what attackers are actually exploiting first.

---

## 2. Actionable Patch Plan (`#/patches`)
![CERBERUS Patch Plan](../images/patch-plan-ui.jpg)

- Checks patch availability against **Ubuntu Security Tracker / Launchpad** and **OSV.dev**.
- **What to run on each machine**: Shows packages to upgrade, total CVEs fixed, overdue counts, first due date, and whether a **reboot is needed**.
- **Fixes by package**: Lists every upgradeable package with exact target version and fix-by SLA.
- **How to use**: Click any machine to inspect exact `apt` upgrade commands, or click **Queue patch plan** to send the upgrade to **Approvals** for admin-approved SSH execution.

---

## 3. Servers & Approval-Gated SSH (`#/servers` & `#/approvals`)
CERBERUS can investigate and remediate Linux hosts over SSH **only after an admin approves every single command**.

### How to Connect a Server
1. Open **Administer → Servers** and expand **How to connect a server**.
2. Create a dedicated `cerberus` account on your Linux host (or use an existing admin account) and install CERBERUS's ed25519 public key into `~/.ssh/authorized_keys`.
3. Register the server (`name`, `host`, `port`, `username`, optional Wazuh agent link) and click **Test connection** — this verifies connectivity and **pins the SSH host key** (any future host-key change halts execution).
4. Leave **Analyst may** set to **Investigate only** (read-only) unless you explicitly want to allow approved remediation (**Investigate and fix**).

### Built-In Command Safety Policy
- Commands that destroy data (`rm -rf /`, `mkfs`, `dd`), disable security tools (`systemctl stop wazuh-agent`), modify accounts/SSH keys, wipe logs, or open reverse shells are **refused outright** and cannot even be approved.
- Every proposed command or response action (IP firewall block/unblock, evidence collection, patch plan) lands in **Investigate → Approvals** (`#/approvals`), showing the full command, target server, risk badge (`read-only`, `changes`, `disruptive`), and rationale.
- Admins click **Approve and run** or **Deny**; execution runs non-interactively with a strict timeout, captures exit code + output, and writes a permanent audit log entry.

---

## 4. SOC Operational Superpowers (From Harness & Council)
Every completed **AI Council** session (`#/council/CNC-xxx`) and **AI Harness** run (`#/harness/RUN-xxx`) provides one-click operational actions:
- **Promote to Incident**: Converts the AI verdict directly into a live CERBERUS incident pre-filled with severity, extracted attacker IP, MITRE ATT&CK technique, confidence, and back-link.
- **Evidence Pack (`.md`)**: Downloads a board-ready Markdown report with mission, consensus vote, extracted IOCs, MITRE techniques, findings, and execution trace.
- **Automatic IOC & Attack Entity Map**: Automatically extracts clickable **IPs** (`#/ip?q=...`), **CVEs**, **MITRE ATT&CK IDs (`T1xxx`)**, and **`INC-`/`EVT-`/`RUN-`** references.
- **Save to SOC Memory**: Persists any verified fact or false-positive rule into `harness_memory` so all future agents remember it.
