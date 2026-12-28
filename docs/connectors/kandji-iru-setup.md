# Kandji (Iru) setup

The Kandji (Iru Endpoint Management) connector reads managed device inventory (`GET /api/v1/prism/device_information`) and macOS FileVault status (`GET /api/v1/prism/filevault`) from one Kandji (Iru) tenant through a read-only Bearer API token, records the shared managed device roster for endpoint EDR checks, and evaluates **FileVault disk encryption enabled on managed Macs** (`kandji.filevault-enabled@1`). It issues strictly HTTP `GET` requests with redirects disabled, writes nothing to Kandji (Iru), and never requests FileVault recovery keys, bypass codes, or recovery passwords. Like the other enterprise connectors it refuses to start in public demo mode. See [Kandji (Iru) setup](../kandji-setup.md) for the complete token permission, service-admin, Prism enablement, test-settings, and troubleshooting guide.

## Connect Kandji (Iru) step by step

The **Connect Kandji (Iru)** form asks for **API address** and **API token**.

1. Sign in to Kandji (Iru) as a dedicated service admin: deleting an admin deletes their tokens.
2. Go to **Settings** > **Access**. Under **API Token**, choose **Add API Token** for the first token or **Add Token** for another.
3. Name it `Open Compliance`, enter a description and choose **Create**. Choose **Copy Token** while the token is visible (shown once).
4. Choose **Next**, then **Configure** in **Manage API Permissions**. Grant only the Prism read permissions for **Device information**, **FileVault** and, to show the firewall of each Mac in **People > Devices**, **Application firewall**. Never grant recovery key, bypass code or write permissions. Choose **Save**. Copy **Your organization's API URL**, such as `https://example.api.kandji.io`. It appears after you create the first token.
5. In Open Compliance, open **Connectors** > **Kandji (Iru)**, choose **Connect Kandji (Iru)**, fill both values and choose **Save and connect**.

Connected looks like this: the **Kandji (Iru)** row on **Connectors** reads **Connected** and its checks show results. If the reads answer `404`, ask Kandji support to turn on API access.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Kandji (Iru) tenant with its own API token, and no other workspace can see or use them.

## Kandji (Iru) settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_KANDJI_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_KANDJI_URL` | Official tenant API origin (`https://{subdomain}.api.{,eu.}{kandji.io,iru.com}`), with no path or port |
| `OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE` | Path to the regular file holding the read-only Bearer API token (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all three variables and `deploy/compose/kandji.yaml` mounts the token file read-only at `/run/secrets/kandji_api_token`. Create the token under a dedicated service admin account (deleting the creator deletes their tokens), grant only read-only `Device information` and `FileVault` (Prism read-only `GET`) permissions — **never** `Device FileVault recovery key`, `Device bypass code`, `Device recovery password`, or any write permission — and confirm API / Prism enablement with your Customer Success Manager if Prism endpoints return HTTP `404`. Kandji (Iru) enforces 10,000 requests/hour per tenant shared across all tokens. Configure `max_days_since_last_checkin` and optional `excluded_blueprint_ids` under **Tests** > **Settings**; operators run checks on demand (`POST /api/connectors/kandji/runs`), configure the 1–168 hour schedule (`POST /api/connectors/kandji/schedule`), inspect recorded runs (`GET /api/connectors/kandji`), and disconnect or reconnect via **Connectors**.
