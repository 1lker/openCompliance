# Snyk setup

> **Snyk Enterprise plan required:** Snyk's REST API, Service Accounts, and custom roles require a **Snyk Enterprise** plan. **Free and Team plans are out of scope** (tokens from Free or Team plans return HTTP `401 Unauthorized`).

The Snyk connector reads accessible Snyk organizations, imported repository targets, active projects, latest scan timestamps, and open project issues from Snyk REST API (`2024-10-15`) through a read-only Enterprise Service Account API token (`Authorization: token <API_TOKEN>`). Each run evaluates **In-scope repositories actively scanned by Snyk** (`snyk.repositories-monitored@1`, requiring **every** active monitored Snyk project on a repository to have been scanned within `scan_window_days` and naming any stale projects on the repository row) and **Critical and high Snyk findings fixed within deadline** (`snyk.critical-high-within-sla@1`), syncs active-project open vulnerability findings (excluding license issues with `type: license` and `info` severity) into Open Compliance's single vulnerabilities register (`vulnerabilities`), and stores an offline-replayable receipt. A Snyk ignore is informational only — findings ignored in Snyk (including before the first sync) enter `/vulnerabilities` as `open` (marked as ignored in Snyk with dedicated history entries) and still count in `snyk.critical-high-within-sla@1` until accepted or marked false positive through Open Compliance's dual-control workflow; ignore reason, actor, and expiry are not fetched because reading them requires an additional Snyk permission (`org.project.ignore.read`) outside this read-only role. It issues strictly HTTP `GET` requests with redirects disabled and writes nothing to Snyk. Like the other enterprise connectors it refuses to start in public demo mode. See [Snyk setup](../snyk-setup.md) for the complete Enterprise plan, regional host, permission, cross-SCM scope, vulnerabilities register, and live verification guide.

## Connect Snyk step by step

The **Connect Snyk** form asks for **Region**, **Service account token** and an optional **Organization ID**. Snyk Enterprise is needed.

1. **Region:** `SNYK-US-01` for `app.snyk.io`, `SNYK-US-02` for `app.us.snyk.io`, `SNYK-EU-01` for `app.eu.snyk.io`, or `SNYK-AU-01` for `app.au.snyk.io`.
2. A **Group Admin** can create a [service account](https://docs.snyk.io/platform-administration/service-accounts/service-accounts) for either a group or an organization. A **Group Member** who is also an **Org Admin** can create one for that organization. In the group or organization, open **Settings** > **Service accounts** > **Create a service account**. Enter a unique name.
3. For a group, choose **Group Viewer**. For one organization, select a custom role with only **View Organization**, **View Projects** and **View Project history**. Choose **Create** and copy the API token before closing. Snyk shows it only once.
4. **Organization ID** (optional): in the organization's **Settings** > **General**, copy **Organization ID** to read only that organization.
5. In Open Compliance, open **Connectors** > **Snyk**, choose **Connect Snyk**, fill the values and choose **Save and connect**.

Connected looks like this: the **Snyk** row on **Connectors** reads **Connected** and the checks show results. Set **scan window** under **Tests** > **Settings**.

## Enterprise plan, regional hosts, and narrowest read-only token

- **Snyk Enterprise plan required (Free and Team out of scope):** Snyk restricts REST API access, service accounts, and custom roles exclusively to **Snyk Enterprise** plans. Free and Team plans are out of scope because their API tokens return HTTP `401`.
- **Narrowest read-only role:** Create either a **Group-level service account** with **`Group Viewer`**, or an **Organization-level service account** with a custom role limited strictly to:
  - `View Organization` (`org.read`) — read a pinned organization (`GET /orgs/{org_id}`) and list its issues. Without an ID the client discovers accessible organizations via `GET /orgs`.
  - `View Projects` (`org.project.read`) — list targets including empty targets (`GET /orgs/{org_id}/targets?exclude_empty=false`) and active project scan metadata (`GET /orgs/{org_id}/projects`).
  - `View Project history` (`org.project.snapshot.read`) — together with both permissions above, read open vulnerability issues and Snyk ignore IDs (`GET /orgs/{org_id}/issues?status=open`, filtered client-side to project-scoped non-license issues; HTTP `400` is treated as an invalid response).
- **Never grant `Organization Collaborator`**, `Organization Admin`, `Group Admin`, or any write permission.

## Snyk settings

| Setting | Required | Value |
| --- | --- | --- |
| `OPEN_COMPLIANCE_SNYK_WORKSPACE` | Yes (when enabled) | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_SNYK_REGION` | Yes (when enabled) | Official Snyk region: `SNYK-US-01` (`api.snyk.io`), `SNYK-US-02` (`api.us.snyk.io`), `SNYK-EU-01` (`api.eu.snyk.io`), or `SNYK-AU-01` (`api.au.snyk.io`) — wrong region returns HTTP `401` |
| `OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE` | Yes (when enabled) | Path to the regular server-side file holding the Snyk Enterprise Service Account API token (`<= 64 KiB`, read fresh per run, wiped on drop, never logged or returned to browsers) |
| `OPEN_COMPLIANCE_SNYK_ORG_ID` | Optional | Canonical Snyk organization UUID to pin one organization; omit to discover all accessible organizations |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/snyk.yaml` mounts the token file read-only at `/run/secrets/snyk_api_token`. Open Compliance stores test settings independently per rule, so configure `scan_window_days` (and optional `in_scope_repositories`, if overriding automatic discovery) on **both** `snyk.repositories-monitored` and `snyk.critical-high-within-sla`, plus `critical_days` and `high_days` on `snyk.critical-high-within-sla`, under **Tests** > **Settings** (all start unset; when `in_scope_repositories` is unset, Open Compliance discovers selected repositories from connected GitHub, Azure DevOps, Bitbucket Cloud, and GitLab connectors, or falls back to all discovered Snyk targets). Operators run checks on demand (`POST /api/connectors/snyk/runs`), configure the 1–168 hour schedule (`POST /api/connectors/snyk/schedule`), inspect runs and triage trails (`GET /api/connectors/snyk`), verify `snyk_connection` and `snyk_workspace` in **Setup check**, and disconnect or reconnect via **Connectors**.
