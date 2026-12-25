# Jamf Pro setup

The Jamf Pro connector reads managed Mac inventory from one Jamf Pro server through an OAuth2 client-credentials API client bound to a dedicated read-only API role. Each run evaluates two critical checks — FileVault disk encryption on every managed Mac's boot volume (`jamf-pro.filevault-enabled`) and approved anti-malware or EDR application presence (`jamf-pro.antimalware-installed`) — and stores a receipt that replays offline. It writes nothing to Jamf Pro and never requests recovery keys or passwords.

## Requirements

- **Jamf Pro version:** Jamf Pro **11.30.0 or later** (cloud or on-premises). API roles and API clients started in Jamf Pro 10.49.0 (at `/api/oauth/token`), `POST /api/v1/oauth/token` starts in Jamf Pro 11.12.0 ([Jamf Pro v11.12.0 `postoauthtoken`](https://developer.jamf.com/jamf-pro/v11.12.0/reference/postoauthtoken)), and `GET /api/v4/computers-inventory` starts in Jamf Pro 11.30.0 ([Jamf Pro v11.30.0 `get_v4-computers-inventory`](https://developer.jamf.com/jamf-pro/v11.30.0/reference/get_v4-computers-inventory)). Open Compliance does not fall back to deprecated endpoints; a server below 11.30.0 returns HTTP `404`, degrades connection health, and records a reason naming the Jamf Pro 11.30.0+ requirement. No add-on licence is stated for `GET /api/v4/computers-inventory`.
- **Public demo:** Because the connector holds provider credentials, the server refuses to start it in public demo mode.

## Create a dedicated read-only API role and API client

A Jamf Pro administrator performs these steps once in the Jamf Pro console:

1. Go to **Settings** > **System** > **API roles and clients** > **API Roles** and create a new role (for example `Open Compliance Read-Only`).
2. Grant **only** the read privilege listed below. Do **not** grant any `Create`, `Update`, `Delete`, send-command, or recovery-key / password privilege.

| Privilege | Why the connector needs it |
| --- | --- |
| `Read Computers` | Reads managed Mac inventory via `GET /api/v4/computers-inventory` (`GENERAL`, `DISK_ENCRYPTION`, `USER_AND_LOCATION`, `HARDWARE`, `GROUP_MEMBERSHIPS`, `APPLICATIONS`, `SECURITY` sections) to check boot-volume FileVault encryption state (`partitionFileVault2State`), inventory report freshness (`general.reportDate`), computer group exclusions, assigned user email, serial number, installed anti-malware or EDR applications, and whether the application firewall is on (`firewallEnabled`), shown in **People > Devices**. Jamf Pro has no value for a firewall it did not collect, so "off" counts only when `sipStatus` or `gatekeeperStatus` of the same Mac was collected. Never calls FileVault recovery-key endpoints. |

3. Go to **API Clients** and create a new API client bound only to that API role.
4. Set the **Access Token Lifetime** in seconds on the API Client (for example `1200` seconds for 20 minutes; Jamf Pro sets no universal default for OAuth2 API Clients, and the connector exchanges client credentials at `POST /api/v1/oauth/token`, honours `expires_in`, and refreshes automatically once if a token expires mid-run).
5. Enable the API client, generate its **Client Secret**, and copy the **Client ID** and **Client Secret**.

> **Important — rotating the secret after role changes:** In Jamf Pro, adding or removing an API role on an existing API client does **not** take effect until you rotate the API client secret and update the secret file on the server. Privilege changes within an existing role take effect on newly issued tokens.

If the API role lacks `Read Computers`, Jamf Pro returns HTTP `403`, the run records `insufficient_evidence` (never a pass), and both the connection status and check observations explicitly name `Read Computers`.

### Error classification

- **Refused credentials (`revoked`):** HTTP `400` or `401` from `POST /api/v1/oauth/token` (per RFC 6749 §5.2 and Jamf's `postoauthtoken` reference), or a persistent HTTP `401` on `GET /api/v4/computers-inventory` after one token refresh.
- **Server below Jamf Pro 11.30.0 (`degraded`):** HTTP `404` from `POST /api/v1/oauth/token` or `GET /api/v4/computers-inventory`. Connection health is degraded (not revoked) with a reason naming the Jamf Pro 11.30.0+ version requirement.
- **Unreadable local secret file (`degraded`):** When `OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE` is missing, unreadable, empty, or contains control characters, the server makes zero HTTP calls to Jamf Pro, degrades health, and records that the secret file could not be read on the server.
- **Transient or transport errors (`degraded`):** Other non-refusal `4xx` responses (such as `403` on the token endpoint, `405`, `408`, `415`, `429`) and `5xx` responses degrade health without marking credentials revoked. `GET /api/v4/computers-inventory` backs off on HTTP `429` (`Retry-After` or exponential backoff within the run lease) and fails immediately without retrying on `5xx`.

## Connect the server

Put only the Jamf Pro client secret in a server-side file readable by the app container (UID `10001`), mounted read-only outside the checkout. The secret is read from the file at the start of each run, so rotating the file needs no restart. Neither the client secret nor any issued bearer token is stored in PostgreSQL, returned in API responses, logged, or written into receipts. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE` | The private workspace ID that owns the connector. |
| `OPEN_COMPLIANCE_JAMF_PRO_URL` | The Jamf Pro server's `https://` origin with a DNS hostname and no path, query, fragment, or credentials (for example `https://northwind.jamfcloud.com` or `https://jamf.northwind.example:8443`). Plain HTTP, `localhost`, and IP literals are refused. |
| `OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID` | The Jamf Pro API client ID. |
| `OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE` | Path to the file holding the Jamf Pro API client secret. |

### Docker Compose secret overlay

`compose.yaml` forwards all four `OPEN_COMPLIANCE_JAMF_PRO_*` variables. Use `deploy/compose/jamf-pro.yaml` to mount the host file named by `OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE` read-only at `/run/secrets/jamf_pro_client_secret`:

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/jamf-pro.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/jamf-pro.yaml up -d
```

`check-deployment` reports `jamfPro: configured` when the settings are valid and the secret file is readable; `check-deployment --live` and **Setup check** probe `jamf_pro_connection` and `jamf_pro_workspace` without printing the secret.

### Schedule and disconnect

- Connected in the app, the server reads right after the save and then every 24 hours, and an operator can change that or turn it off. Connected with server settings, nothing runs on a schedule until an operator enables the schedule (`POST /api/connectors/jamf-pro/schedule`, interval 1 to 168 hours). Following Jamf Pro's scalability guidance, a full inventory sync is typically scheduled no more than once every 24 hours unless fresher data is needed.
- **Run now** (`POST /api/connectors/jamf-pro/runs`) runs both checks on demand.
- The connector reads computer inventory sequentially (1 active connection, within Jamf's advised maximum of 5 concurrent connections), paging 100 computers per request sorted by `id:asc`, spacing consecutive pages by measured response time, and backing off on HTTP `429`.
- Disconnecting Jamf Pro in the connector inventory (`POST /api/connectors/inventory/jamf_pro/disconnect`) immediately stops manual runs, scheduled runs, and schedule activation until reconnected.

## Configure operator test settings

Jamf Pro and the connector research state no universal defaults for these parameters, so each starts unset under **Tests** > **Settings**:

| Rule | Setting key | Meaning | When unset |
| --- | --- | --- | --- |
| `jamf-pro.filevault-enabled` | `max_days_since_inventory_report` | Maximum age in whole days of `general.reportDate` before a Mac's FileVault state is treated as undecided. | `insufficient_evidence` |
| `jamf-pro.filevault-enabled` | `excluded_computer_group_ids` | Jamf Pro computer group IDs left out of scope (such as lab or loaner Macs). | No groups excluded |
| `jamf-pro.antimalware-installed` | `max_days_since_inventory_report` | Maximum age in whole days of `general.reportDate` before a Mac's application list is treated as undecided. | `insufficient_evidence` |
| `jamf-pro.antimalware-installed` | `approved_antimalware_applications` | Approved anti-malware or EDR application names or bundle identifiers (matched case-insensitively, e.g. `CrowdStrike Falcon.app` or `com.crowdstrike.falcon.App`). | `insufficient_evidence` |
| `jamf-pro.antimalware-installed` | `excluded_computer_group_ids` | Jamf Pro computer group IDs left out of scope. | No groups excluded |

## What the checks decide

Only managed Macs (`general.remoteManagement.managed = true`) outside `excluded_computer_group_ids` are in scope. Unmanaged computers and members of excluded groups are marked out of scope.

- **`jamf-pro.filevault-enabled`:**
  - **Pass:** Every in-scope Mac has an inventory report within `max_days_since_inventory_report` and reports `partitionFileVault2State = ENCRYPTED` on its boot volume, with complete inventory coverage (`totalCount` reached).
  - **Fail:** Any in-scope Mac with a fresh inventory report reports `UNENCRYPTED`, `DECRYPTED`, `DECRYPTING`, `DECRYPTING_PAUSED`, or `INELIGIBLE`.
  - **Insufficient evidence:** `Read Computers` is missing, credentials or token are rejected, a page fails or `totalCount` is not reached, `max_days_since_inventory_report` is unset, no managed Mac is in scope, an inventory report is missing, stale or dated in the future, or any Mac reports `UNKNOWN`, `ENCRYPTING`, `ENCRYPTING_PAUSED`, `OPTIMIZING`, `RESTART_NEEDED`, or no FileVault state (in-progress or unknown states never pass).
- **`jamf-pro.antimalware-installed`:**
  - **Pass:** Every in-scope Mac has a fresh inventory report and lists at least one application from `approved_antimalware_applications` (matched by `name` or `bundleId`), with complete coverage.
  - **Fail:** Any in-scope Mac with a fresh inventory report lists none of the approved applications.
  - **Insufficient evidence:** Missing `Read Computers`, refused credentials/token, failed page or `totalCount` mismatch, unset `max_days_since_inventory_report` or unset/empty `approved_antimalware_applications`, an inventory report that is stale or dated in the future, missing `APPLICATIONS` section, or zero managed Macs in scope.
  - Note: This check verifies application **installation presence** only, not that the agent is running or that signatures are current. When an EDR connector is connected, prefer its sensor coverage check.

## Offline receipts and replay

Each run stores a per-computer receipt containing the Jamf Pro ID, serial number, computer name, assigned user email, boot partition name, FileVault state and percentage, encryption configuration name, last inventory report time, and matched anti-malware application metadata (name, bundle ID, version) — never recovery keys, passwords, tokens, or secrets. Both the stored run receipt and exported connector check records (`POST /api/checks/{id}/connector-record`) replay offline against the recorded settings to the exact same outcomes.

## Verify against a consenting Jamf Pro test server

1. Create the read-only API role (`Read Computers` only) and API client in a consenting Jamf Pro 11.30.0+ test server.
2. Configure the four `OPEN_COMPLIANCE_JAMF_PRO_*` settings and verify `GET /api/connectors/jamf-pro` as a workspace operator.
3. Configure `max_days_since_inventory_report`, `approved_antimalware_applications`, and any `excluded_computer_group_ids` on each test's Settings endpoint.
4. Trigger `POST /api/connectors/jamf-pro/runs`, verify both recorded checks and offline export replay, and confirm that removing `Read Computers` from the role produces `insufficient_evidence` naming `Read Computers` (after rotating the client secret if the role assignment itself changed).
