# Sophos Central setup

The Sophos Central connector connects to one Sophos Central tenant through a read-only OAuth2 client-credentials service principal and runs one read-only check:

- **Sophos Central endpoint protection coverage of managed computers** (`sophos-central-sensor-coverage@1`, `CC6.8`, `A.8.1`, `A.8.7`, `3.1.5.1`) — lists every endpoint in the tenant (`GET /endpoint/v1/endpoints`), joins them against the workspace's composed fleet device roster, and checks that each managed computer matches a healthy endpoint (`health.overall == "good"`) whose `lastSeenAt` timestamp falls within the operator's window.

It calls only read endpoints (`POST https://id.sophos.com/api/v2/oauth2/token`, `GET https://api.central.sophos.com/whoami/v1`, and `GET <dataRegion>/endpoint/v1/endpoints`) and writes nothing to Sophos Central. The connector is unavailable in public demo mode.

## Connect Sophos Central step by step

The **Connect Sophos Central** form asks for **API client ID** and **API client secret**.

1. Sign in to your tenant in Sophos Fusion Admin as a **Super Admin**. Go to **Global Settings** > **Access Control** > **API Credentials** > **Add Credential**.
2. Name it `Open Compliance`, enter a description, select **Service Principal Read-Only** and choose **Add**.
3. Copy the **Client ID**, then reveal and copy the **Client Secret** (shown once).
4. In Open Compliance, open **Connectors** > **Sophos Central**, choose **Connect Sophos Central**, fill both values and choose **Save and connect**.

Sophos removes expired credentials without warning, so replace them before they expire. Connected looks like this: the **Sophos Central** row on **Connectors** reads **Connected** and the coverage check shows a result.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Sophos Central tenant with its own API credentials, and no other workspace can see or use them.

To replace the credentials, add new ones in Sophos and save the new **API client ID** and **API client secret** together. Once Open Compliance has read the tenant, it saves them only if they open the same one. To connect another tenant, remove the saved settings first.

## Create API credentials (read-only role)

1. In Sophos Fusion Admin, go to **Global Settings** > **Access Control** > **API Credentials**.
2. Create credentials using the narrowest built-in read-only role: **`Service Principal Read-Only`** (sufficient to call `/whoami/v1` and `/endpoint/v1/endpoints`). Do not grant `Service Principal Admin` or `Service Principal Super Admin` (a narrower `Service Principal Audit Log` role exists for audit logs only and cannot list endpoints).
3. Copy the **Client ID** and **Client Secret**.

> **Credential expiry:** Sophos Central removes expired API credentials without alert, so rotate credentials proactively and monitor Setup check and connector health.

Each run exchanges the client ID and secret (`scope=token`, `grant_type=client_credentials`) at `https://id.sophos.com/api/v2/oauth2/token`, discovers the tenant ID and official regional API host (`apiHosts.dataRegion`, matching `https://api-<region>.central.sophos.com`) from `https://api.central.sophos.com/whoami/v1`, and pages through `<dataRegion>/endpoint/v1/endpoints?pageSize=500` with `X-Tenant-ID`. Neither the client secret nor the bearer token is stored in PostgreSQL, written to logs, returned in HTTP responses, or recorded in receipts or checks. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

## Connect the server

Store only the client secret in a regular file on the server readable by UID 10001 (mode `0400` or `0600`) and mount it read-only. The file is read fresh at the start of each run, so rotating the secret needs no restart.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_SOPHOS_CENTRAL_WORKSPACE` | The workspace that owns the connector (never `demo`). |
| `OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID` | The Sophos Central API client ID (no whitespace). |
| `OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE` | The server file holding the Sophos Central API client secret. |

With Docker Compose, `compose.yaml` forwards all three settings and `deploy/compose/sophos-central.yaml` mounts the secret file read-only at `/run/secrets/sophos_central_client_secret`; set `OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE` in `.env` to the host path.

An operator starts a manual run with `POST /api/connectors/sophos-central/runs` and saves a recurring schedule of 1 to 168 hours with `POST /api/connectors/sophos-central/schedule`. Connected in the app, the server reads right after the save and then every 24 hours, and an operator can change that or turn it off. Connected with server settings, nothing runs on a schedule until an operator enables it. Disconnecting `sophos_central` in connector inventory stops runs immediately while keeping historical runs, checks, and receipts readable and replayable.

## Device roster prerequisite and test settings

This connector reads no device management system directly. Each run reads the composed fleet device roster across every active device connector recorded for the workspace (Rippling, Microsoft Intune, Jamf Pro, Kandji (Iru), JumpCloud and Fleet). If no device connector is connected or any active device roster is incomplete, `sophos-central-sensor-coverage@1` records `insufficient_evidence`.

Configure parameters on the test's **Settings** page under **Tests**:

| Setting | Parameter name | Meaning | Default |
| --- | --- | --- | --- |
| Last-seen window | `maxDaysSinceLastSeen` (`max_days_since_last_seen`) | Longest whole days since a Sophos Central endpoint's `lastSeenAt` timestamp for its sensor to count as reporting. A timestamp in the future leaves an otherwise healthy computer undecided. | None (unset until an operator sets it) |
| Computers without a serial number allowed | `maxComputersWithoutSerial` (`max_computers_without_serial`) | Maximum number of managed computers lacking a serial number before the join stays undecided (`0` allows none). | None (unset until an operator sets it) |
| Excluded serial numbers | `excludedSerialNumbers` (`excluded_serial_numbers`) | Serial numbers of managed computers approved as out of scope or exempt. | None (unset until an operator sets it or confirms none) |

## Errors, health and replay

- HTTP `403` (missing `Service Principal Read-Only` role or non-tenant credential) records `insufficient_evidence`, names `Service Principal Read-Only`, and marks connection health degraded (`missing_permission`).
- Invalid or expired credentials (`401` on token exchange or `/endpoint/v1/endpoints`, or unreadable secret file) mark connection health revoked (`reason: None`).
- Failed pages, pagination gaps, rate limits beyond retry budget, or untrusted `dataRegion` hosts record `insufficient_evidence` (never a pass).
- Every run stores a full receipt and portable check (`sophos-central-sensor-coverage@1`, mapped to `malware-protection`) that replay offline to the same outcome.

Sources: [Sophos Central Getting Started (Tenant)](https://developer.sophos.com/getting-started-tenant/) and [Sophos Central API Credentials](https://docs.sophos.com/central/customer/help/en-us/ManageYourProducts/GlobalSettings/AccessControl/APICredentials/index.html).
