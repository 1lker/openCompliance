# Microsoft Intune setup

The Microsoft Intune connector reads one Microsoft Entra tenant's Intune-managed devices and device compliance policies through an app registration and records four checks: **Disk encryption on Intune managed devices**, **Anti-malware compliance policy on Intune Windows devices**, **Microsoft Defender protection state on Intune Windows devices**, and **Microsoft Defender Tamper Protection on Intune Windows devices**. It sends only Microsoft Graph v1.0 `GET` requests and writes nothing to the tenant. Like the Microsoft Entra ID connector it refuses to start in public demo mode. See [Microsoft Intune setup](../microsoft-intune-setup.md) for the complete app-registration, test-settings, and troubleshooting guide.

## Connect Microsoft Intune step by step

The **Connect Microsoft Intune** form asks for **Tenant ID**, **Client ID**, and a **Client secret** (or a **Client certificate**). Use a tenant with an active Intune license and an account allowed to register apps (for example, Application Developer). You need a Global Administrator or Privileged Role Administrator to grant consent.

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **App registrations** > **New registration**. Name it `open-compliance-intune`, select **Single tenant only** for your tenant, and choose **Register**.
2. On **Overview**, copy **Application (client) ID** and **Directory (tenant) ID**.
3. Open **API permissions** > **Add a permission** > **Microsoft Graph** > **Application permissions**. Select both [Microsoft Intune permissions](#microsoft-intune-permissions) and choose **Add permissions**.
4. Choose **Grant admin consent for** your tenant.
5. Open **Certificates & secrets** > **Client secrets** > **New client secret** and copy the **Value** (shown once).
6. In Open Compliance, open **Connectors** > **Microsoft Intune**, choose **Connect Microsoft Intune**, fill the values and choose **Save and connect**.

Connected looks like this: the **Microsoft Intune** row on **Connectors** reads **Connected** and the four checks show results. Set each check's options under **Tests** > **Settings**.

## Microsoft Intune settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_INTUNE_WORKSPACE` | The workspace the checks are recorded in |
| `OPEN_COMPLIANCE_INTUNE_TENANT_ID` | The directory (tenant) ID, a GUID |
| `OPEN_COMPLIANCE_INTUNE_CLIENT_ID` | The app registration's application (client) ID, a GUID |
| `OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE` or `OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE` | Exactly one: a server-side file holding the client secret, or a PEM file with the RSA certificate and its private key. With Docker Compose, set it in `.env` to the host path and add `deploy/compose/intune.yaml` (client secret at `/run/secrets/intune_client_secret`) or `deploy/compose/intune-certificate.yaml` (certificate PEM at `/run/secrets/intune_client_certificate`). Read when a token is needed and never stored or logged |

With Docker Compose, add the settings above to `.env` beside `compose.yaml` (keeping the secret or certificate file outside the checkout, readable by UID 10001). `compose.yaml` forwards all five settings; add `-f deploy/compose/intune.yaml` for a client secret or `-f deploy/compose/intune-certificate.yaml` for a certificate PEM file so the file is mounted read-only as a Compose secret. Check the settings, then recreate the app (`check-deployment` reports `intune: configured`; `check-deployment --live` and **Setup check** name any missing setting or unreadable credential file without printing the secret or key):

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/intune.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/intune.yaml up -d
```

Replace `deploy/compose/intune.yaml` with `deploy/compose/intune-certificate.yaml` when authenticating with a client certificate.

## Microsoft Intune permissions

Grant tenant-wide admin consent for these Microsoft Graph **Application permissions** only:

| Permission | Used by |
| --- | --- |
| `DeviceManagementManagedDevices.Read.All` | Managed device inventory, encryption state, sync timestamps, and per-device Windows Defender protection state (`microsoft-intune.disk-encryption`, `microsoft-intune.antimalware-policy`, `microsoft-intune.defender-protection-state`, `microsoft-intune.defender-tamper-protection`) |
| `DeviceManagementConfiguration.Read.All` | Device compliance policies, per-device compliance statuses, and setting state summaries (`microsoft-intune.antimalware-policy`) |

Each test's decision parameters (`max_days_since_last_sync`, `included_owner_types`, `included_platforms`, `excluded_device_ids`, `selected_compliance_policy_ids`) are configured on that test's **Settings** page under **Tests** and start unset; while a required parameter is unset, the test records insufficient evidence naming the missing setting. Operators run checks on demand (`POST /api/connectors/intune/runs`), configure the 1–168 hour schedule (`POST /api/connectors/intune/schedule`), inspect recorded runs (`GET /api/connectors/intune`), and disconnect or reconnect via **Connectors**.
