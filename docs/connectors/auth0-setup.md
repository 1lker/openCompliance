# Auth0 setup

The Auth0 connector reads the multi-factor authentication settings of one Auth0 tenant with a read-only machine-to-machine application, and evaluates **Auth0 tenant always requires multi-factor authentication** (`auth0.mfa-required@1`): the tenant policy must be **Always** and at least one second factor other than email and recovery codes must be enabled. Each run exchanges the application's client ID and secret for a short-lived Management API access token (`POST /oauth/token`), then sends `GET /api/v2/guardian/policies` and `GET /api/v2/guardian/factors`. Redirects are disabled and nothing is written to the tenant. It never reads users, enrollments or signing keys. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Auth0** > **Connect** in the app, or with the settings below.

## Connect Auth0 step by step

The **Connect Auth0** form asks for **Tenant domain**, **Client ID** and **Client secret**.

1. In the Auth0 dashboard, go to **Applications** > **Applications** > **Create Application**.
2. Name it `Open Compliance`, choose **Machine to Machine Applications** and choose **Create**.
3. Pick **Auth0 Management API**, tick only `read:mfa_policies` and `read:guardian_factors`, and choose **Authorize**.
4. On the application's [Settings tab](https://auth0.com/docs/get-started/applications/application-settings), copy **Domain** and **Client ID**. Check **Reveal Client Secret** and copy **Client Secret**. Use the tenant's own domain, such as `example.eu.auth0.com`.
5. In Open Compliance, open **Connectors** > **Auth0**, choose **Connect Auth0**, fill the values and choose **Save and connect**.

Connected looks like this: the **Auth0** row on **Connectors** reads **Connected** and the MFA check shows a result.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Auth0 tenant with its own application, and no other workspace can see or use them. The domain has to end with `.auth0.com`.

## Auth0 settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_AUTH0_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_AUTH0_DOMAIN` | The tenant's own Auth0 domain, such as `example.eu.auth0.com`, with no `https://` and no path. Use the tenant domain because the connector also builds the Management API audience from this value. A name that leads to a loopback or link-local address is refused |
| `OPEN_COMPLIANCE_AUTH0_CLIENT_ID` | The client ID of the machine-to-machine application |
| `OPEN_COMPLIANCE_AUTH0_CLIENT_SECRET_FILE` | Path to the regular file holding the application's client secret (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/auth0.yaml` mounts the secret file read-only at `/run/secrets/auth0_client_secret`. In the Auth0 dashboard, create a **Machine to Machine** application under **Applications**, authorize it for the **Auth0 Management API**, and grant only `read:mfa_policies` and `read:guardian_factors`. The check fails when the policy is **Never** or **Adaptive** (Adaptive asks for a second factor only on sign-ins Auth0 rates as risky), and when the policy is Always but only email or recovery codes are enabled. It does not read Actions: a tenant that asks for a second factor only from a post-login Action fails this check, and a reviewer can record that as an exception on the check. A policy value the check does not recognize, a missing scope or a failed read keeps the result at insufficient evidence rather than passing.
