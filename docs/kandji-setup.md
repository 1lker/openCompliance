# Kandji (Iru) setup

The Kandji (Iru Endpoint Management) connector reads managed device inventory and macOS FileVault encryption status from one Kandji (Iru) tenant through a read-only Bearer API token. Each run evaluates **FileVault disk encryption enabled on managed Macs** (`kandji.filevault-enabled@1`), records the workspace's shared managed device roster for endpoint EDR checks, and stores a receipt that replays offline. It issues strictly HTTP `GET` requests with redirects disabled, writes nothing to Kandji (Iru), and never requests FileVault recovery keys, bypass codes, or recovery passwords.

## Requirements

- **API and Prism access:** Some Kandji (Iru) accounts require API or Prism access to be enabled on the tenant by your Customer Success Manager or Iru support. If Prism endpoints return HTTP `404`, contact your Customer Success Manager to confirm API and Prism enablement on the tenant.
- **Official tenant API origin:** One of the official HTTPS API origins with no path, query, fragment, credentials, or explicit port:
  - US: `https://{subdomain}.api.kandji.io` or `https://{subdomain}.api.iru.com`
  - EU: `https://{subdomain}.api.eu.kandji.io` or `https://{subdomain}.api.eu.iru.com`
- **Public demo:** Because the connector holds provider credentials, the server refuses to start it in public demo mode.

## Create a dedicated read-only API token

A Kandji (Iru) administrator performs these steps once in the Kandji (Iru) web app:

1. **Use a dedicated service admin account:** Deleting the Kandji (Iru) administrator user who created an API token immediately deletes all API tokens created by that user. Create the token under a dedicated service admin account rather than an individual staff member's account.
2. Go to **Settings** > **Access** > **API tokens** (or **Access** > **API tokens**) and choose **Add Token**.
3. Give the token a descriptive name such as `Open Compliance Read-Only`, copy the token immediately (it is shown only once), and click **Configure** to set its permissions.
4. Grant **only** the read-only (`GET`) permissions listed below. Confirm the exact toggle labels shown on your tenant under **Access** > **API tokens**:

| Permission label | Endpoint | Why the connector needs it |
| --- | --- | --- |
| `Device information` (Prism read-only `GET`) | `GET /api/v1/prism/device_information` | Lists every device with MDM enrollment (`mdm_enabled`), device family (`Mac`, `Windows`, `iPhone`, `iPad`, `Android`, etc.), serial number, OS version, blueprint ID/name, assigned user email, and check-in timestamps to scope managed Macs and record the shared device roster. |
| `FileVault` (Prism read-only `GET`) | `GET /api/v1/prism/filevault` | Reads macOS FileVault encryption status (`status`), key type (`key_type`), and recovery-key escrow status (`key_escrowed`) without reading any recovery key value. |
| `Application firewall` (Prism read-only `GET`, optional) | `GET /api/v1/prism/application_firewall` | Shows in **People > Devices** whether the firewall of each Mac is on (`status`). No check uses it: without this permission the firewall reads as not reported and the connection stays healthy. |

> **Security warning — NEVER grant recovery-key or write permissions:**
> - **Never grant** `Device FileVault recovery key` (`GET /api/v1/devices/{device_id}/secrets/filevaultkey`), `Device bypass code` (`GET /api/v1/devices/{device_id}/secrets/bypasscode`), or `Device recovery password` (`GET /api/v1/devices/{device_id}/secrets/recoverypassword`). Open Compliance never requests those endpoints and never stores recovery keys.
> - **Never grant** any `POST`, `PATCH`, `PUT`, or `DELETE` permission.

If the token lacks either read-only permission, Kandji (Iru) returns HTTP `403`, the run records `insufficient_evidence` (never a pass), connection health becomes `degraded` (`missing_permission`), and both the connection screen and check observations name the missing permission.

### Rate limits and error classification

- **Rate limit:** Kandji (Iru) enforces **10,000 requests per hour per tenant**, shared across all API tokens on the tenant. Open Compliance pages Prism endpoints at the documented maximum of 300 devices per page (`limit=300`, sorted by `device_id`) and honors `Retry-After` and `Ratelimit-Reset` headers within the run lease on HTTP `429`.
- **Refused token (`revoked`):** HTTP `401` marks connection health `revoked` with no missing-permission reason (keeping revoked tokens distinct from missing permissions).
- **Missing permission (`degraded`):** HTTP `403` marks connection health `degraded` (`missing_permission`) naming `Device information` and/or `FileVault`.
- **Unreadable local token file (`degraded`):** When `OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE` is missing, not a regular file (such as a symlink, directory, or FIFO), exceeds 64 KiB, is unreadable, or holds whitespace/control characters, the server makes zero HTTP calls to Kandji (Iru), degrades health, and records `secret_unreadable`.
- **Unavailable or redirect (`degraded`):** HTTP `404` (API or Prism not enabled on the tenant), `5xx`, timeouts, or `3xx` redirects (refused so the Bearer token is never forwarded cross-origin) degrade health without marking the token revoked.

## Connect the server

Store only the Kandji (Iru) Bearer API token in a regular server-side file readable by the app container (UID `10001`, mode `0400` or `0600`), mounted read-only outside the checkout. The token is read fresh at the start of each run and wiped from memory on drop, so rotating the token by updating the file requires no restart. The token is never stored in PostgreSQL, logged, returned in HTTP responses, or written into receipts or portable exports. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_KANDJI_WORKSPACE` | The private workspace ID that owns the connector (never `demo`). |
| `OPEN_COMPLIANCE_KANDJI_URL` | Official Kandji (Iru) tenant API origin (`https://{subdomain}.api.kandji.io`, `https://{subdomain}.api.eu.kandji.io`, `https://{subdomain}.api.iru.com`, or `https://{subdomain}.api.eu.iru.com`), with no path, query, fragment, or explicit port. |
| `OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE` | Path to the regular file holding the Kandji (Iru) Bearer API token (<= 64 KiB). |

### Docker Compose secret overlay

`compose.yaml` forwards all three `OPEN_COMPLIANCE_KANDJI_*` variables. Use `deploy/compose/kandji.yaml` to mount the host file named by `OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE` read-only at `/run/secrets/kandji_api_token`:

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/kandji.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/kandji.yaml up -d
```

`check-deployment` reports `kandji: configured` when the settings are valid and the token file is a readable regular file; `check-deployment --live` and **Setup check** probe `kandji_connection` and `kandji_workspace` without printing the token.

### Schedule, shared device roster, and disconnect

- Connected in the app, the server reads right after the save and then every 24 hours, and an operator can change that or turn it off. Connected with server settings, nothing runs on a schedule until an operator enables the schedule (`POST /api/connectors/kandji/schedule`, interval 1 to 168 hours).
- **Run now** (`POST /api/connectors/kandji/runs`) runs the check on demand.
- Every complete run also records managed devices (macOS, Windows, Linux, iOS, iPadOS, Android, ChromeOS; excluding unmanaged devices and Apple non-computer appliances such as Apple TV / tvOS / visionOS / watchOS) into the workspace's shared `device_rosters` table. Open Compliance composes every active (non-disconnected) device connector's latest roster into one fleet for CrowdStrike Falcon and Microsoft Defender for Endpoint sensor-coverage checks (failing closed if any contributing connector is incomplete, namespacing provider-local IDs, and deduplicating dual-enrolled computers by normalized serial number or Entra device ID). An incomplete run marks Kandji (Iru)'s `device_rosters` row incomplete (`complete = false`, updating `asOf`) while keeping the previously recorded healthy `devices` list in PostgreSQL (or writing an empty incomplete row on a first-ever failure), and the composed fleet roster fails closed (`complete = false`, empty `devices`) so stale device lists never decide EDR checks.
- Disconnecting Kandji (Iru) in the connector inventory (`POST /api/connectors/inventory/kandji/disconnect`) immediately stops manual runs, scheduled runs, and schedule activation until reconnected, and removes Kandji (Iru)'s `device_rosters` row so a reconnected connector contributes again only after its next run records a roster.

## Configure operator test settings

Neither Kandji (Iru) nor the connector research states a universal default check-in age window, so both parameters start unset under **Tests** > **Settings** for `kandji.filevault-enabled`:

| Setting key | Meaning | When unset |
| --- | --- | --- |
| `max_days_since_last_checkin` | Maximum age in whole days of a managed Mac's last Kandji (Iru) check-in before its FileVault state is treated as undecided. | `insufficient_evidence` (`setting_not_set`) |
| `excluded_blueprint_ids` | Kandji (Iru) blueprint IDs left out of scope (such as lab or loaner Macs, matched case-insensitively). | No blueprints excluded |

## What the check decides (`kandji.filevault-enabled@1`)

Only managed Macs (`mdm_enabled = true`, `device__family = Mac`) outside `excluded_blueprint_ids` are in scope for FileVault. Unmanaged devices, excluded blueprints, Windows/Linux/mobile devices, and Apple appliances (Apple TV, tvOS, visionOS, watchOS) are marked out of scope for FileVault (while managed non-Mac computers still land in `device_rosters`).

- **Pass:** At least one managed Mac is in scope, both Prism listings completed cleanly, every in-scope Mac has a non-empty serial number and a check-in within `max_days_since_last_checkin`, every in-scope Mac reports FileVault `status = true` without `key_escrowed = false`, and no FileVault Mac record is absent from the managed `device_information` roster.
- **Fail:** Any in-scope Mac with a recent check-in reports FileVault `status = false`, reports `key_escrowed = false`, or has no FileVault status report when `prism/filevault` completed; or any in-scope FileVault record is absent from a complete `device_information` roster (`missing_from_roster`). Confirmed failures always take precedence over missing serial numbers.
- **Insufficient evidence:** The token file is unreadable, the token was refused (401), a permission is missing (403), requests were rate-limited or a page failed, `max_days_since_last_checkin` is unset, no managed Mac is in scope, a device omits `mdm_enabled` or `device__family`, or an in-scope Mac has a stale/missing check-in or one dated in the future, missing serial number, or unknown FileVault status.

## Offline receipts and replay

Each run stores a receipt containing the observed device and FileVault metadata (device ID, serial number, computer name, family, OS version, user email, blueprint, FileVault status, key escrow flag, key type, and check-in timestamps) — never Bearer tokens or recovery keys. Both the stored receipt and exported portable connector check records (`POST /api/checks/{id}/connector-record`) replay offline against the recorded settings and reject tampering.
