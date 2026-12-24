# Jamf Pro setup

The Jamf Pro connector reads one Jamf Pro 11.30.0+ server's managed Mac inventory through a read-only Jamf Pro API Client and records two checks: **FileVault enabled on managed Macs** and **Approved anti-malware or EDR installed on managed Macs**. It uses only the OAuth2 client-credentials token endpoint (`POST /api/v1/oauth/token`, introduced in Jamf Pro 11.12.0; API clients started in 10.49.0) and read-only Jamf Pro API computers-inventory `GET` requests (`GET /api/v4/computers-inventory`, introduced in Jamf Pro 11.30.0), with no fallback to deprecated endpoints, and writes nothing to Jamf Pro. Older servers that return HTTP `404` on either endpoint degrade connector health with a clear Jamf Pro 11.30.0+ version-requirement reason instead of marking credentials revoked. Like the other enterprise connectors it refuses to start in public demo mode. See [Jamf Pro setup](../jamf-pro-setup.md) for the complete API Role, API Client, test-settings, and troubleshooting guide.

## Connect Jamf Pro step by step

The **Connect Jamf Pro** form asks for **Server address**, **API client ID** and **API client secret**. Jamf Pro 11.30 or later is needed.

1. **Server address:** the address you open Jamf Pro at, such as `https://example.jamfcloud.com`. It may be in your private network. A name that leads to a loopback or link-local address is refused; if it runs on the same machine as Open Compliance, use a name that leads to that machine's own network address. Behind an outbound proxy, the proxy looks the name up, so the name is not checked here.
2. In Jamf Pro, go to **Settings** > **System** > **API Roles and Clients**.
3. On **API Roles**, choose **New**, name it `Open Compliance read-only`, add only the privilege **Read Computers**, and save.
4. On **API Clients**, choose **New**, name it `Open Compliance`, select that role, set **Access Token Lifetime** in seconds and choose **Save**. Choose **Edit** > **Enable API Client** > **Save**.
5. Choose **Generate Client Secret** > **Create Secret**. Copy the **Client ID** and the **Client Secret** (shown only once).
6. In Open Compliance, open **Connectors** > **Jamf Pro**, choose **Connect Jamf Pro**, fill the values and choose **Save and connect**.

Connected looks like this: the **Jamf Pro** row on **Connectors** reads **Connected** and the two checks show results.

## Jamf Pro settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE` | The workspace the checks are recorded in |
| `OPEN_COMPLIANCE_JAMF_PRO_URL` | The Jamf Pro server `https://` origin (for example `https://example.jamfcloud.com`) |
| `OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID` | The Jamf Pro API Client ID |
| `OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE` | A server-side file holding the API Client secret. With Docker Compose, set it in `.env` to the host path and add `deploy/compose/jamf-pro.yaml` (client secret at `/run/secrets/jamf_pro_client_secret`). Read when a token is needed and never stored or logged |

With Docker Compose, add the settings above to `.env` beside `compose.yaml` (keeping the secret file outside the checkout, readable by UID 10001). `compose.yaml` forwards all four settings, and `deploy/compose/jamf-pro.yaml` mounts the client secret file read-only as a Compose secret. Check the settings, then recreate the app (`check-deployment` reports `jamfPro: configured`; `check-deployment --live` and **Setup check** name any missing setting or unreadable secret file without printing the secret):

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/jamf-pro.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/jamf-pro.yaml up -d
```

## Jamf Pro privileges

Create a dedicated Jamf Pro **API Role** with only **`Read Computers`** and assign it to the **API Client** (API roles and clients started in Jamf Pro 10.49.0; this connector requires Jamf Pro 11.30.0 or later for `POST /api/v1/oauth/token` and `GET /api/v4/computers-inventory`). No create, update, delete, or MDM command privilege is requested. Adding or removing an API role on an existing API Client does not take effect until you rotate the client secret and update the secret file on disk; adding or removing a privilege within an existing API role takes effect immediately for newly issued tokens without rotating the client secret.

Each test's decision parameters (`max_days_since_inventory_report`, `excluded_computer_group_ids`, `approved_antimalware_applications`) are configured on that test's **Settings** page under **Tests** and start unset; while a required parameter is unset, the test records insufficient evidence naming the missing setting. Operators run checks on demand (`POST /api/connectors/jamf-pro/runs`), configure the 1–168 hour schedule (`POST /api/connectors/jamf-pro/schedule`), inspect recorded runs (`GET /api/connectors/jamf-pro`), and disconnect or reconnect via **Connectors**.
