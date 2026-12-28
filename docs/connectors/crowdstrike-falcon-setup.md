# CrowdStrike Falcon setup

The CrowdStrike Falcon connector connects to one Falcon tenant through a read-only OAuth2 API client and runs six read-only checks:

- **CrowdStrike Falcon sensor coverage of managed computers** (`crowdstrike-falcon-sensor-coverage@1`) — joins Falcon hosts against the workspace's composed fleet device roster.
- **CrowdStrike Falcon alerts are triaged within the operator's SLA** (`crowdstrike-falcon-alerts-triaged@1`, `ISM-1228`) — checks that currently open (`status != 'closed'`) Falcon alerts at or above the operator's minimum severity do not remain untriaged (`new`, `in_progress`, or `reopened`) beyond operator per-severity triage SLAs.
- **CrowdStrike Falcon Discover and Network Scan perform automated asset discovery at least fortnightly** (`crowdstrike-falcon-discover-asset-discovery@1`, `ISM-1807`) — checks that Falcon Discover is actively discovering managed and unmanaged assets within the discovery cadence (default 14 days) and optionally verifies completed recurring scheduled Falcon Network Scan runs.
- **Managed workstations and servers stream healthy EDR telemetry to CrowdStrike Falcon** (`crowdstrike-falcon-edr-telemetry-coverage@1`, starter controls only — no direct framework mappings) — checks healthy, non-RFM Falcon sensor telemetry across enrolled workstations, internet-facing servers, and non-internet-facing servers alongside self-attested Falcon Insight XDR entitlement (with optional MDM workstation reconciliation).
- **Every Falcon host has sensor uninstall and maintenance protection enabled** (`crowdstrike-falcon-sensor-uninstall-protection@1`, starter controls only — no direct framework mappings) — verifies that every in-scope active Falcon host (excluding mobile and pod sensors) enforces an applied, non-exempt, enabled sensor update policy with `uninstall_protection = ENABLED`.
- **CrowdStrike Falcon Spotlight actively evaluates host vulnerabilities against its cloud vulnerability database** (`crowdstrike-falcon-spotlight-scanner-active@1`, `ISM-1808`, `CC7.1`, `A.8.8`, `CIR-6.10.1`, `RTS-1774-ART-10`, `RTS-1774-ART-34`) — verifies continuous Falcon Spotlight vulnerability assessment across active Falcon hosts within the evaluation-age window.

It calls only read endpoints (`POST /oauth2/token`, `GET /devices/combined/devices/v1`, `GET /alerts/queries/alerts/v2`, `POST /alerts/entities/alerts/v2` [read-only entity hydration], `GET /discover/combined/hosts/v1`, `GET /netscan/queries/scans/v1`, `GET /netscan/entities/scans/v1`, `GET /netscan/queries/scan-runs/v1`, `GET /netscan/entities/scan-runs/v1`, `GET /policy/combined/sensor-update/v2`, and `GET /spotlight/combined/vulnerabilities/v1`) and writes nothing to CrowdStrike. The connector is unavailable in public demo mode.

## Connect CrowdStrike Falcon step by step

The **Connect CrowdStrike Falcon** form asks for **API address**, **Client ID** and **Client secret**.

1. **API address:** the API host of your Falcon cloud: `https://api.crowdstrike.com` (US-1), `https://api.us-2.crowdstrike.com` (US-2), `https://api.eu-1.crowdstrike.com` (EU-1) or `https://api.laggar.gcw.crowdstrike.com` (US-GOV-1).
2. In the Falcon console, go to **Support and resources** > **API clients and keys** > **Create API client**.
3. Name it `open-compliance-read-only` and tick only the **Read** scopes in [Create the API client](#create-the-api-client). Never tick a **Write** scope. Choose **Create**.
4. Copy the **Client ID** and **Secret** (shown once).
5. In Open Compliance, open **Connectors** > **CrowdStrike Falcon**, choose **Connect CrowdStrike Falcon**, fill the values and choose **Save and connect**.

Connected looks like this: the **CrowdStrike Falcon** row on **Connectors** reads **Connected** and the checks show results.

## Create the API client

1. In the CrowdStrike Falcon console, go to **Support and resources** > **API Clients and Keys** and choose **Create API client**.
2. Give the client a name such as `open-compliance-read-only` and grant only the following read scopes:

   | Scope | Required by | What it lets the connector read |
   | --- | --- | --- |
   | `Hosts: READ` | Sensor coverage, EDR telemetry coverage, Sensor uninstall protection, Spotlight scanner active | Lists every host in the Falcon tenant with its `device_id`, `serial_number`, `hostname`, `platform_name`, `os_version`, `agent_version`, `last_seen`, `status`, `reduced_functionality_mode`, `product_type_desc`, `internet_exposure`, `groups`, `tags`, and `device_policies.sensor_update` (`GET /devices/combined/devices/v1`). |
   | `Alerts: READ` | Alerts triaged | Queries non-closed alert IDs (`GET /alerts/queries/alerts/v2?filter=status:!'closed'`, clamping page 2+ `limit` to stay within `offset + limit <= 10,000`) and hydrates allowlisted alert metadata (`composite_id`, `severity`, `severity_name`, `status`, `product`, `tactic`, `technique`, `agent_id`, `device`, `created_timestamp`, `updated_timestamp`) via `POST /alerts/entities/alerts/v2` (never deserializes raw command lines or process arguments). |
   | `Assets: READ` | Discover asset discovery | Lists Falcon Discover hosts (`id`, `entity_type`, `last_seen_timestamp`, `first_discoverer_aid`, `last_discoverer_aid`) via `GET /discover/combined/hosts/v1` with the required FQL `filter` (`entity_type:['managed','unmanaged','unsupported']`). |
   | `Network scanning: READ` *(optional)* | Discover asset discovery (only when `require_network_scans = true`) | Lists Falcon Network Scan `nvaapi.Scan` schedules (`frequency`, `type`, `scheduling`, `next_run_timestamp`) and `nvaapi.ScanRun` runs (`status` including `done`, `trigger_type`, `start_timestamp`, `end_timestamp`) via `GET /netscan/queries/scans/v1`, `GET /netscan/entities/scans/v1`, `GET /netscan/queries/scan-runs/v1`, and `GET /netscan/entities/scan-runs/v1` (never deserializes scan credentials). |
   | `Sensor update policies: READ` | Sensor uninstall protection | Lists sensor update policies (`id`, `name`, `platform_name`, `enabled`, `settings.build`, `settings.uninstall_protection`) via `GET /policy/combined/sensor-update/v2` (never reads or stores maintenance tokens). |
   | `Vulnerabilities: READ` | Spotlight scanner active | Queries Falcon Spotlight active (`open`, `reopen`) vulnerabilities and a bounded single-page newest-first `closed` probe (`limit=100`, `sort=updated_timestamp.desc`) with only the `host_info` facet (`GET /spotlight/combined/vulnerabilities/v1`; never sends `facet=cve` or queries `status:'expired'`), storing a compact per-host summary. |

   Never grant any `WRITE` scope (such as `Hosts: WRITE`, `Alerts: WRITE`, `Sensor update policies: WRITE`, or `Real time response`). Maintenance token endpoints (`/policy/combined/reveal-uninstall-token/v1`) are never called.
3. Choose **Create**. Copy the **Client ID**, the **Secret** (shown once), and the **Base URL** for your Falcon cloud.

Each run exchanges the client ID and client secret for a short-lived OAuth2 bearer token (30-minute token lifetime). Tokens stay in memory for that run only. Neither the client secret nor the bearer token is stored in PostgreSQL, written to logs, returned in HTTP responses, or recorded in receipts or checks. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

## Connect the server

Store only the client secret in a file on the server readable by the app container's UID 10001 (mode `0400` or `0600`) and mount it read-only. The file is read fresh at the start of each run, so rotating the secret by replacing the file needs no restart.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE` | The workspace that owns the connector (never `demo`). |
| `OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL` | One of the official CrowdStrike Falcon HTTPS cloud origins, with no path: `https://api.crowdstrike.com` (`us-1`), `https://api.us-2.crowdstrike.com` (`us-2`), `https://api.eu-1.crowdstrike.com` (`eu-1`), or `https://api.laggar.gcw.crowdstrike.com` (`us-gov-1`). |
| `OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID` | The Falcon API client ID. |
| `OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE` | The container path of the file holding the Falcon API client secret. With Docker Compose and `deploy/compose/crowdstrike-falcon.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/crowdstrike_falcon_client_secret`. |

An operator starts a manual run with `POST /api/connectors/crowdstrike-falcon/runs` and saves a recurring schedule of 1 to 168 hours with `POST /api/connectors/crowdstrike-falcon/schedule`. Connected in the app, the server reads right after the save and then every 24 hours, and an operator can change that or turn it off. Connected with server settings, nothing runs on a schedule until an operator enables it. Disconnecting `crowdstrike_falcon` in the connector inventory (`POST /api/connectors/inventory/crowdstrike_falcon/disconnect`) stops manual and scheduled runs immediately while preserving all historical runs, checks, and receipts; `POST /api/connectors/inventory/crowdstrike_falcon/reconnect` allows runs again.

## Device roster prerequisite and test settings

This connector reads no device management system directly. For `crowdstrike-falcon-sensor-coverage@1` (and optional MDM reconciliation in `crowdstrike-falcon-edr-telemetry-coverage@1`), each run reads the composed fleet device roster across every active (non-disconnected) device connector that has recorded a roster for the workspace (Rippling, Microsoft Intune, Jamf Pro, Kandji (Iru), JumpCloud MDM, and Fleet; see [Rippling setup](rippling-setup.md#rippling-setup), [Microsoft Intune setup](../microsoft-intune-setup.md), [Jamf Pro setup](../jamf-pro-setup.md), [Kandji (Iru) setup](../kandji-setup.md), [JumpCloud setup](jumpcloud-setup.md#jumpcloud-setup), and [Fleet setup](fleet-setup.md)), deduplicating dual-enrolled computers across providers by normalized serial number or Entra device ID while never merging keys repeated within one provider across providers. Without any active recorded roster, or when any active contributing connector's latest roster is incomplete (for example, an incomplete Kandji (Iru) run marks its row incomplete while retaining its prior stored `devices` array in PostgreSQL, and the composed fleet roster fails closed), `crowdstrike-falcon-sensor-coverage@1` records `insufficient_evidence` naming the incomplete connector(s) and active connectors. Disconnecting a device connector removes its `device_rosters` row so it contributes again only after completing a new run after reconnect.

Managed computers (`macos`, `windows`, `linux`) are matched against deduplicated Falcon hosts by normalized serial number first, falling back to exact normalized hostname when no serial match exists. Non-computer mobile and ChromeOS devices are out of scope; computers with an unknown platform or ambiguous matches stay undecided (`insufficient_evidence`).

Configure each check's parameters on its **Settings** page under **Tests**:

- **`crowdstrike-falcon-sensor-coverage@1`** (all three start unset because CrowdStrike states no default thresholds):

| Setting | Parameter name | Meaning | Default |
| --- | --- | --- | --- |
| Last-seen window | `maxDaysSinceLastSeen` (`max_days_since_last_seen`) | Longest whole days since a Falcon host's `last_seen` timestamp for its sensor to count as reporting. A timestamp in the future leaves the computer undecided. | None (unset until an operator sets it) |
| Computers without a serial number allowed | `maxComputersWithoutSerial` (`max_computers_without_serial`) | Maximum number of managed computers lacking a serial number before the join stays undecided (`0` allows none; non-negative integer count). | None (unset until an operator sets it) |
| Excluded serial numbers | `excludedSerialNumbers` (`excluded_serial_numbers`) | Serial numbers of managed computers approved as out of scope or exempt. | None (unset until an operator sets it or confirms none) |

- **`crowdstrike-falcon-alerts-triaged@1`** (`minimum_severity`, `critical_triage_sla_hours`, `high_triage_sla_hours`, `medium_triage_sla_hours`, `low_triage_sla_hours`, and `informational_triage_sla_hours` all start unset; only SLAs at or above `minimum_severity` are required).
- **`crowdstrike-falcon-discover-asset-discovery@1`** (`max_discovery_age_days` defaults to `14` days per ASD Essential Eight `ISM-1807`; `require_network_scans` starts unset until the operator chooses `true` or `false`).
- **`crowdstrike-falcon-edr-telemetry-coverage@1`** (`max_last_seen_staleness_hours`, `falcon_insight_xdr_confirmed`, `internet_facing_host_groups`, and `internet_facing_host_tags` all start unset; operator confirms Falcon Insight XDR entitlement and exposure grouping, or confirms none when no servers are internet-facing).
- **`crowdstrike-falcon-sensor-uninstall-protection@1`** has no operator parameters; every in-scope active Falcon host (excluding non-computer mobile and pod sensors) must enforce an applied (`applied = true`), non-exempt, enabled sensor update policy with `uninstall_protection = ENABLED`.
- **`crowdstrike-falcon-spotlight-scanner-active@1`** (`max_evaluation_age_days` starts unset; `internet_facing_max_seen_hours` defaults to `24` hours per `ISM-1701`; `internal_max_seen_days` defaults to `14` days per `ISM-1702`; `internet_facing_host_groups` and `internet_facing_host_tags` start unset).

## Partial-coverage boundaries

- `crowdstrike-falcon-alerts-triaged@1` (`ISM-1228`) evaluates currently open (`status != 'closed'`) Falcon alerts against operator SLAs only; it does not verify detection-rule enablement, historical triage timeliness on closed alerts, or remediation action.
- `crowdstrike-falcon-discover-asset-discovery@1` (`ISM-1807`) covers assets on internal network segments visible to Falcon sensors and configured Network Scan zones only; it does not verify asset ownership, full inventory completeness reconciliation, or change recording, and external internet-facing asset discovery requires external attack surface management (ASM) or a dedicated external scanner.
- `crowdstrike-falcon-sensor-uninstall-protection@1` (starter controls only; no direct framework mappings) evidences Falcon endpoint sensor uninstall protection on in-scope enrolled hosts only; it does not inspect OS local event-log ACLs or centralised SIEM archive immutability, nor does it reconcile managed device-roster completeness or anti-malware prevention policies.
- `crowdstrike-falcon-spotlight-scanner-active@1` (`ISM-1808`) evidences continuous sensor-based vulnerability assessment on Falcon-monitored hosts only; it does not verify external perimeter/unauthenticated network scanning or CVE remediation SLAs.
- `crowdstrike-falcon-edr-telemetry-coverage@1` (starter controls only; no direct framework mappings) verifies Falcon sensor health and self-attested XDR entitlement on enrolled hosts (segmenting servers via `product_type_desc` and operator-configured Falcon host groups/tags, with optional MDM workstation reconciliation); it does not verify timely event-log analysis or reconcile an external cloud-provider server inventory.

## Errors, health and replay

- A missing required scope (HTTP `403` on `Hosts: READ`, `Alerts: READ`, `Assets: READ`, `Sensor update policies: READ`, `Vulnerabilities: READ`, or `Network scanning: READ` when `require_network_scans = true`) records `insufficient_evidence` for the affected check(s) naming the missing scope, leaves unaffected checks to evaluate independently, and marks connection health degraded (`missing_permission`). When `require_network_scans = false`, non-`401` Network Scan failures (including HTTP `403`, `404`, `429`, `5xx`, or pagination errors on `/netscan/*`) do not degrade connection health or fail `crowdstrike-falcon-discover-asset-discovery@1`; HTTP `401` still marks connection health revoked.
- Invalid, expired, or revoked client credentials (HTTP `401` or OAuth client refusal) mark connection health revoked and never report a missing permission.
- HTTP `429` responses retry using `Retry-After` when present or exponential backoff within the run's retry budget; throttling beyond the budget, mid-pagination failures, missing or null `meta.pagination`, repeated cursors, full pages omitting both a cursor and `total`, or truncated totals (`items < total`) record `insufficient_evidence` for the affected check(s), never a pass.
- Each run keeps a full unified receipt (including the device roster snapshot, allowlisted read-endpoint inputs, and a compact per-host Spotlight summary) and records portable connector checks mapped to their starter controls (`malware-protection`, `logging-and-monitoring`, `incident-response`, `asset-inventory`, `vulnerability-management`, `endpoint-management`, and `configuration-management`). Every check replays offline to the same outcome (see [Replay a connector check](google-workspace-setup.md#replay-a-connector-check)).
