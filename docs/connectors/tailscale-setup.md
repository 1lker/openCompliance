# Tailscale setup

The Tailscale connector reads every device of one tailnet (`GET /api/v2/tailnet/{tailnet}/devices` on `api.tailscale.com`) with a read-only OAuth client, and evaluates **Tailscale user devices keep key expiry on** (`tailscale.device-key-expiry-enabled@1`): every authorized device a person signed in must keep key expiry on, so its owner signs in again through the identity provider when the node key expires. Each run exchanges the OAuth client ID and secret for a short-lived access token (`POST /api/v2/oauth/token`); every other request is an HTTP `GET`, redirects are disabled, and nothing is written to the tailnet. It never reads keys or the policy file. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Tailscale** > **Connect** in the app, or with the settings below.

## Connect Tailscale step by step

The **Connect Tailscale** form asks for **Tailnet ID**, **OAuth client ID** and **OAuth client secret**.

1. **Tailnet ID:** in the Tailscale admin console, open **Settings** > **General** and copy **Tailnet ID**. Avoid the display name and the older **Legacy ID**.
2. As an **Owner**, **Admin** or **IT admin**, go to **Settings** > **Trust credentials** and choose **Credential** > **OAuth**.
3. Select only **Devices: Core** with **Read**, then choose **Generate credential**.
4. Copy the **Client ID** and **Client secret**. The secret is shown once.
5. In Open Compliance, open **Connectors** > **Tailscale**, choose **Connect Tailscale**, fill the values and choose **Save and connect**.

Connected looks like this: the **Tailscale** row on **Connectors** reads **Connected** and the key expiry check shows results.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own tailnet with its own OAuth client, and no other workspace can see or use them.

## Tailscale settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_TAILSCALE_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_TAILSCALE_TAILNET` | The **Tailnet ID** shown under **Settings** > **General** in the Tailscale admin console |
| `OPEN_COMPLIANCE_TAILSCALE_CLIENT_ID` | The OAuth client ID |
| `OPEN_COMPLIANCE_TAILSCALE_CLIENT_SECRET_FILE` | Path to the regular file holding the OAuth client secret (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/tailscale.yaml` mounts the secret file read-only at `/run/secrets/tailscale_client_secret`. In the Tailscale admin console, create an OAuth credential under **Settings** > **Trust credentials** (**Credential** > **OAuth**) with only the **Devices: Core, Read** scope (`devices:core:read`); the secret is shown once and does not expire. Tagged devices, devices shared in from another tailnet and devices waiting for approval are out of scope: a tagged device's identity is its tag, and Tailscale turns key expiry off for it. Under **Tests** > **Settings**, **Excluded operating systems** (for example `linux`) leaves a whole operating system out. A device with key expiry turned off fails the check; a device that does not report the setting keeps the result at insufficient evidence rather than passing.
