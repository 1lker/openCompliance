# Datadog setup

The Datadog connector reads one Datadog organization over HTTPS using an Organization API Key (`DD-API-KEY`) and a service-account Application Key (`DD-APPLICATION-KEY`) supplied through the connection form or private server files, and runs **Datadog log retention, archives and detection rules** (`datadog-log-retention-archives-and-detection-rules@1`). It issues strictly HTTP `GET` requests, disables redirects so credentials can never cross origins, refuses untrusted hosts outside Datadog's nine official sites, and writes nothing to Datadog. The connector is unavailable in public demo mode.

## Connect Datadog step by step

The **Connect Datadog** form requires **Site**, **API key** and **Application key**. A service access token cannot replace the two keys. Log checks require Log Management. Cloud SIEM is optional.

1. Find your [Datadog site parameter](https://docs.datadoghq.com/getting_started/site/) in the table below. For example, use `datadoghq.eu` for `app.datadoghq.eu` and keep the region in `us5.datadoghq.com`.
2. Follow [Create a read-only service account and keys](#create-a-read-only-service-account-and-keys) below.
3. In Open Compliance, open **Connectors** > **Datadog**, choose **Connect Datadog**, enter the site and both keys, then choose **Save and connect**.

The **Datadog** row on **Connectors** shows **Connected** once connected. Check the result after the first run.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Datadog organization with its own two keys, and no other workspace can see or use them.

When you replace the keys, save both together. Once Open Compliance has read the organization, it saves them only if they open the same one.

## Create a read-only service account and keys

The person setting up Datadog needs **Service Account Write** to create the account and scope its key, **User Access Manage** to create a role and **API Keys Write** to create an API key. The Datadog Admin Role includes these permissions. Keep them off the connector's role.

1. In **Organization Settings > Roles**, enable custom roles from the gear menu if needed. Choose **New Role**, name it and select only the four [Datadog permissions](#datadog-permissions), removing unrelated defaults. For restricted archives in scope, include this role in each archive's access list.
2. In **Organization Settings > Service Accounts**, choose **New Service Account**. Enter a name such as `open-compliance-read-only` and an email address. Select the role under **Assign Roles** and choose **Create Service Account**.
3. Select the service account to open its side panel. Under **Application Keys**, choose **New Key**, name it and scope it to the same four read permissions. Choose **Create Key** and copy the key securely before closing the dialog. Datadog shows the value only once. If using the built-in **Datadog Read Only Role**, always scope the key to exclude raw log access.
4. In **Organization Settings > API Keys**, select an existing organization API key or choose **New Key**, enter a unique name and choose **Create API key**. Copy the API key.

For server configuration instead of the form, save each key alone in its own private regular file readable only by the app container's UID 10001 (mode `0400` or `0600`), for example `/secure/open-compliance/datadog-api-key` and `/secure/open-compliance/datadog-app-key`. Each run reads both files again, so rotating either key requires no server restart.

## Datadog settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_DATADOG_WORKSPACE` | The private workspace that owns the Datadog connector (`demo` is refused). |
| `OPEN_COMPLIANCE_DATADOG_SITE` | One of Datadog's nine official site parameters (see table below); Open Compliance maps it deterministically to `https://api.<site>`. |
| `OPEN_COMPLIANCE_DATADOG_API_KEY_FILE` | Server-side path to a regular file holding only the Datadog Organization API Key (`DD-API-KEY`). With Docker Compose and `deploy/compose/datadog.yaml`, set both key variables in `.env` to their host file paths; the overlay mounts them read-only inside the container at `/run/secrets/datadog_api_key` and `/run/secrets/datadog_app_key`. |
| `OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE` | Server-side path to a regular file holding only the Datadog service-account Application Key (`DD-APPLICATION-KEY`). |

## Supported Datadog sites

| Site label | `OPEN_COMPLIANCE_DATADOG_SITE` | API origin |
| --- | --- | --- |
| `US1` | `datadoghq.com` | `https://api.datadoghq.com` |
| `US3` | `us3.datadoghq.com` | `https://api.us3.datadoghq.com` |
| `US5` | `us5.datadoghq.com` | `https://api.us5.datadoghq.com` |
| `EU1` | `datadoghq.eu` | `https://api.datadoghq.eu` |
| `AP1` | `ap1.datadoghq.com` | `https://api.ap1.datadoghq.com` |
| `AP2` | `ap2.datadoghq.com` | `https://api.ap2.datadoghq.com` |
| `UK1` | `uk1.datadoghq.com` | `https://api.uk1.datadoghq.com` |
| `US1-FED` | `ddog-gov.com` | `https://api.ddog-gov.com` |
| `US2-FED` | `us2.ddog-gov.com` | `https://api.us2.ddog-gov.com` |

## Datadog permissions

| Permission | Endpoint | What it lets the connector read | When missing |
| --- | --- | --- | --- |
| `logs_read_config` | `GET /api/v1/logs/config/indexes` | Read log index names, filters, Standard and Flex Logs retention days, and daily rate-limit status without reading raw log contents. | Check records `insufficient_evidence` (`missing_permission`) naming `logs_read_config`; connection health becomes degraded. |
| `logs_read_archives` | `GET /api/v2/logs/config/archives` | Read configured log archive destinations (S3, Azure Blob, GCS), queries, and archive delivery health state (`WORKING`, `FAILING`, `UNKNOWN`). Archive `integration` credentials are dropped during decoding and never stored. | Check records `insufficient_evidence` (`missing_permission`) naming `logs_read_archives`; connection health becomes degraded. |
| `security_monitoring_rules_read` | `GET /api/v2/security_monitoring/rules` | List Cloud SIEM security detection rules, enabled states, rule types, and case severities. | Check records `insufficient_evidence` (`missing_permission`) naming `security_monitoring_rules_read`; connection health becomes degraded. |
| `monitors_read` | `GET /api/v1/monitor` | List Datadog alerting monitors (including log, audit, and event alert monitors), active/muted status, and overall alert state. | Check records `insufficient_evidence` (`missing_permission`) naming `monitors_read`; connection health becomes degraded. |

Raw log read permissions (`logs_read_data`, `logs_read_index_data`) are never requested by Open Compliance. Because Datadog's built-in **`Datadog Read Only Role`** grants both `logs_read_data` and `logs_read_index_data` by default, use a custom role with only the four permissions above or scope the Application Key strictly to those four permissions so raw log events stay unreadable.

## Test settings, schedule, troubleshooting and disconnect

- **Required log retention period (`min_log_retention_days`):** Set this parameter on the **Datadog log retention, archives and detection rules** test's **Settings** page under **Tests**. It starts unset with no invented default; while unset (and no definitive failure such as missing archives or zero detection rules is observed), the check records `insufficient_evidence` (`setting_not_set`) without degrading connection health. Per Datadog's Logs Indexes schema, `num_flex_logs_retention_days` is the **total** retention across Standard and Flex tiers (not additive with `num_retention_days`), so Open Compliance evaluates each index's effective retention as `max(num_retention_days, num_flex_logs_retention_days)`.
- **Unlicensed Cloud SIEM vs Log Management (`HTTP 404` / entitlement `403`):** If the organization does not have Cloud SIEM provisioned and page 0 of `GET /api/v2/security_monitoring/rules` returns HTTP `404` or an entitlement `403`, Open Compliance treats Cloud SIEM detection rules as empty (`0`) without recording `out_of_licence` or degrading connection health, and lets readable log, audit, or event alert monitors decide (`passed` when at least one is active, `failed` when none are active, or `insufficient_evidence` if monitors could not be read). A mid-pagination `404` on page `> 0` still records `pagination_gap`. Unlicensed Log Management indexes or archives (`GET /api/v1/logs/config/indexes` or `GET /api/v2/logs/config/archives` returning `404` or entitlement `403`) continue to record `insufficient_evidence` (`out_of_licence`) and degraded health.
- **Revoked or invalid keys vs missing permissions:** Each run first validates `DD-API-KEY` with `GET /api/v1/validate`. HTTP `401` or auth-failure `403` records `Revoked` health (`credentials_refused`) without reporting false missing RBAC permissions. Because `GET /api/v1/validate` verifies only `DD-API-KEY`, if all four resource endpoints return bare `403 {"errors": ["Forbidden"]}` with no permission text, Open Compliance conservatively classifies the run as `Revoked` (`credentials_refused`) rather than assuming missing RBAC scopes; check both the Application Key's active status and its role/key scopes if this occurs.
- **Rate limits and pagination:** On HTTP `429`, the client honors `X-RateLimit-Reset` first, then `Retry-After`, falling back to bounded exponential backoff within the run's lease deadline. Mid-pagination errors, duplicate IDs, or truncated pages record `insufficient_evidence` (`pagination_gap`), never `passed`.
- **Schedule, disconnect and offline replay:** Start a manual run via `POST /api/connectors/datadog/runs` or configure a 1–168 hour recurring schedule via `POST /api/connectors/datadog/schedule`. Disconnecting `datadog` on **Connectors** (`POST /api/connectors/inventory/datadog/disconnect`) stops manual runs, schedule enablement, and scheduled runs immediately while preserving historical checks and receipts; reconnecting restores collection. Every run records a full receipt and portable connector check (`POST /api/checks/{id}/connector-record`) that replays deterministically offline with `open-compliance-api verify-connector-check <file> <sha256:digest>`.
