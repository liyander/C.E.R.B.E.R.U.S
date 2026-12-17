# Getting Started & Installation

CERBERUS runs as a **single Python process** with a zero-build vanilla JavaScript frontend and an embedded SQLite (WAL) database — no Docker, Node.js, or external database server required.

---

## 1. Prerequisites
- **Python 3.11+** (tested on Python 3.11–3.14)
- Network access to the telemetry tools you want to connect (Wazuh, Grafana/Prometheus/Loki, open-appsec, Snort) and at least one OpenAI-compatible LLM endpoint (cloud or local Ollama/LM Studio).

---

## 2. Install & Launch

### Windows (PowerShell)
```powershell
# Localhost only (default: http://127.0.0.1:8787)
.\run.ps1

# Expose on LAN (required if Grafana/Wazuh webhooks push from another host)
.\run.ps1 -BindHost 0.0.0.0
```
`run.ps1` automatically creates `.venv/`, installs `backend/requirements.txt`, initializes `data/cerberus.db`, generates `data/master.key` and `data/ssh/cerberus_ed25519`, and starts Uvicorn.

### Run as a Background Service on Windows
After completing your first launch and creating an admin account:
```powershell
# Start CERBERUS automatically in the background at user sign-in
./service.ps1 -Action Install

# Remove the startup task
./service.ps1 -Action Remove
```

### Linux / macOS
```bash
chmod +x deploy.sh
./deploy.sh
```

`deploy.sh` runs the **pre-deploy self-check** (`python -m app.selfcheck`) on the new code against a throwaway copy of the live database before restarting the service, and rolls back automatically if any check fails. See [AI Quality & Reliability](AI-Quality-and-Reliability.md#pre-deploy-self-check).

### Running the tests
```bash
cd backend
pip install -r requirements.txt pytest
CERBERUS_NO_SCHEDULER=1 python -m pytest -q
```
The suite needs no network and no AI provider. CI runs it on every push to `main` and every pull request.

> **Security Note:** Binding to `0.0.0.0` serves plain HTTP. Always place CERBERUS behind a TLS reverse proxy (Nginx, Caddy, Traefik) or a secure tunnel (Cloudflare Tunnel / Tailscale) when exposing outside localhost.

---

## 3. First-Time Setup Walkthrough
1. **Create Admin Account**: Your first visit prompts you to register the initial administrator account.
2. **Explore with Demo Data (Optional)**: Open **Overview → Load demo data** to populate a clearly-flagged sample SOC scenario so you can test dashboards, incidents, AI Harness, and AI Council before connecting live tools.
3. **Connect an AI Provider**: Go to **Administer → AI providers**, add your endpoint URL + API key, click **Load models**, pick a model, and click **Test**. *(Tip: Add 2+ providers or multiple models so AI Council and Swarm automatically diversify models and fail over cleanly!)*
4. **Connect Telemetry Sources**: Go to **Administer → Integrations** to link Grafana (Prometheus + Loki), Wazuh, open-appsec WAF, Snort, and Email (Gmail app password or SMTP).
5. **Enable MFA (Recommended)**: Click your avatar in the bottom-left corner → **My account** to enroll an authenticator app (TOTP).

---

## 4. Navigation, Shortcuts & Themes
- **Quick Jump (`/` or `Ctrl+K`)**: Click the sidebar search box or press `/` to jump directly to any page, incident, or server.
- **Collapsible Sidebar**: Click the sidebar toggle icon next to the CERBERUS logo to switch between the full sidebar and the compact icon rail.
- **Light / Dark Mode & Accent Themes**: Toggle dark mode from the topbar moon/sun icon, and customize accent colors under **My account**.
- **Backups & Disaster Recovery**: CERBERUS writes automatic daily backups to `data/backups/` (14-day retention) containing `cerberus.db`, `master.key`, and the SSH keypair. Copy `data/` to off-host encrypted storage — moving `data/` moves your entire installation.
