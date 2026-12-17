# Response Loop, Connectors & Ticketing

The **Response** page (`#/response`) closes the loop from "the AI recommends a block" to "the block is in place, time-limited, undoable and tracked in your ticketing system". A human still approves every action. The only exception is AEGIS's opt-in [machine-speed containment](AEGIS-Counter-Defence.md#machine-speed-containment-opt-in), which is off by default.

---

## 1. Approve and execute

When an agent proposes `block_ip`, `unblock_ip`, `isolate_host` or `disable_account`, the request appears on **Approvals** and **On-call** with the evidence, the AI's rationale and, when the [second-model check](AEGIS-Counter-Defence.md#second-model-check) is on, an independent reviewer's opinion.

**Approve & run** opens a dialog where you choose **Run via**:

- an **SSH server** (for IP blocks): the block is queued through the audited, policy-checked server-command system;
- a **connector** (CrowdStrike, Defender, Entra ID, Okta, AWS): the action runs through the vendor's API.

AEGIS still refuses blocks on your own infrastructure, protected targets or single-sensor evidence.

## 2. Self-undoing containment

Every executed action becomes a **containment** with a time limit (default 24 h). When it expires, CERBERUS does one of three things:

| On expiry | Behaviour |
| :--- | :--- |
| `rollback` *(default)* | Undo the action automatically. |
| `review` | Keep it and ask a human to decide. It stays in place until someone does. |
| `keep` | Leave it permanently. |

Any containment can be **undone** or **extended** with one click on the Response page. Undo uses the exact reverse command or API call recorded when the action ran.

## 3. Response connectors

Containment beyond the server firewall. Configure them under **Response → Connectors** (admin). Each connector has a **Test** button; secrets are encrypted at rest with the same master key as every other credential.

| Connector | Actions | Undo |
| :--- | :--- | :--- |
| **CrowdStrike Falcon** | `isolate_host` (network containment) | lift containment |
| **Microsoft Defender for Endpoint** | `isolate_host` (Full or Selective) | unisolate |
| **Microsoft Entra ID** | `disable_account` (optionally revoke sign-in sessions) | re-enable |
| **Okta** | `disable_account` (suspend, optionally clear sessions) | unsuspend |
| **AWS** | `block_ip` (network ACL deny entry), `isolate_host` (swap an EC2 instance's security groups for a quarantine group) | remove the entry / restore the original groups |

AWS requests are signed with SigV4 by CERBERUS itself (no SDK needed). A connector action only runs after an admin approves it.

## 4. Learned playbooks and approval chains

When an incident is resolved, CERBERUS drafts a reusable **playbook** from what was actually done (optionally refined by the AI). After an admin approves it, matching incidents are offered the playbook. Running it walks an **approval chain**: each step is proposed only after the previous one finished. Runs can be cancelled at any time.

## 5. Chat approvals and On-call

Anything waiting for approval is posted to your ChatOps channels (Slack, Discord, Teams) with **Approve / Review** links that open the **On-call** page (`#/oncall`). On-call is built for phones: pending approvals, server commands and urgent incidents as large cards with one-tap decisions. Decisions are posted back to the channel.

## 6. Two-way ticketing

Jira, ServiceNow and GitHub Issues, with encrypted credentials:

- create a ticket from an incident;
- every 5 minutes open tickets are polled; when one is closed externally, CERBERUS records it and (optionally) resolves the incident;
- providers can push changes instantly to `/api/v1/tickets/webhook?token=…`;
- resolving an incident in CERBERUS comments on and (optionally) closes its tickets.

## Settings

| Setting | Default | Meaning |
| :--- | :--- | :--- |
| Default time limit (h) | 24 | Lifetime of a new containment. |
| On expiry | rollback | `rollback`, `review` or `keep`. |
| Default server | — | Server used when an AI approval is executed without choosing one (also used by machine-speed containment when no AWS connector exists). |
| Learn playbooks | on | Draft playbooks from resolved incidents. |
| AI-refine playbooks | on | Let the AI tidy drafted playbooks. |
| Chat approvals | on | Post pending approvals to ChatOps. |
| Close incident on ticket close | on | Resolve the incident when its ticket closes. |
| Close ticket on incident resolve | on | Close linked tickets when the incident is resolved. |

## API

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` / `PUT` | `/api/v1/response` & `/config` | Containments, playbooks, runs and settings. |
| `POST` | `/api/v1/response/containments/{cid}/undo` · `/extend` | Undo or extend a containment. |
| `POST` | `/api/v1/response/playbooks/learn/{incident_id}` | Draft a playbook from a resolved incident. |
| `PUT` / `DELETE` | `/api/v1/response/playbooks/{pid}` | Approve, edit or delete a playbook. |
| `POST` | `/api/v1/response/playbook-runs/{run_id}/cancel` | Cancel a running approval chain. |
| `POST` / `DELETE` | `/api/v1/responders` & `/{rid}` | Create, update or delete a connector *(admin)*. |
| `POST` | `/api/v1/responders/{rid}/test` | Test a connector's credentials. |
| `PUT` | `/api/v1/tickets/config` | Ticketing credentials and sync options *(admin)*. |
| `POST` | `/api/v1/tickets/sync` · `/webhook` | Poll now / receive provider webhooks. |
| `GET` | `/api/v1/oncall` | Mobile on-call payload. |
