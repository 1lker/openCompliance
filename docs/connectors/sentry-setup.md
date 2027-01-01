# Sentry setup

The Sentry connector reads the members of one Sentry organization (`GET /api/0/organizations/{organization}/members/`, on sentry.io or a self-hosted Sentry) through the Bearer auth token of an internal integration, and evaluates **Sentry member two-factor authentication** (`sentry.members-two-factor@1`): every accepted member must have two-factor authentication turned on, or sign in through the organization's SSO provider where you confirmed that the provider enforces multi-factor authentication. It issues strictly HTTP `GET` requests with redirects disabled, writes nothing to Sentry, and reads no project, event or issue data. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Sentry** > **Connect** in the app, or with the settings below.

## Connect Sentry step by step

The **Connect Sentry** form asks for an optional **Sentry address**, **Organization slug** and **Auth token**.

1. **Organization slug:** the name in your Sentry address, such as `example` in `example.sentry.io` or `sentry.io/organizations/example/`.
2. As a **Manager** or **Owner** of the Sentry organization, open the organization menu at the top left and choose **Settings** to open **Organization Settings** (not **Account Settings**, whose Developer Settings hold personal tokens and OAuth applications). In its side panel go to **Custom Integrations** > **Create New Integration**, then select **Get started** next to **Internal Integration**.
3. Name it `Open Compliance`, set **Member** to **Read**, leave every other permission at **No Access**, and save.
4. Under **Tokens**, copy the token.
5. In Open Compliance, open **Connectors** > **Sentry**, choose **Connect Sentry**, leave **Sentry address** empty for sentry.io, fill the rest and choose **Save and connect**.

Connected looks like this: the **Sentry** row on **Connectors** reads **Connected** and the two-factor check shows a result.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Sentry organization with its own token, and no other workspace can see or use them. **Sentry address** takes only addresses of Sentry's own service there, such as `https://de.sentry.io`, not a self-hosted Sentry.

## Sentry settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_SENTRY_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_SENTRY_URL` | Optional. The `https://` address of a self-hosted Sentry, with no path. It may be in your private network. A name that leads to a loopback or link-local address is refused; if it runs on the same machine as Open Compliance, use a name that leads to that machine's own network address. Behind an outbound proxy, the proxy looks the name up, so the name is not checked here. Unset reads `https://sentry.io` |
| `OPEN_COMPLIANCE_SENTRY_ORGANIZATION` | The organization slug, as in the address of its Sentry pages |
| `OPEN_COMPLIANCE_SENTRY_AUTH_TOKEN_FILE` | Path to the regular file holding the auth token (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/sentry.yaml` mounts the token file read-only at `/run/secrets/sentry_auth_token`. In Sentry, create an internal integration under **Settings** > **Custom Integrations** with the **Member: Read** permission only (`member:read`) and copy its token. Under **Tests** > **Settings**, **Excluded accounts** (`excluded_members`) leaves named email addresses out of scope, and **SSO provider enforces multi-factor authentication** (`sso_enforces_mfa`) records your confirmation: until it is confirmed, a member who signs in through SSO without Sentry two-factor authentication stays undecided and the check records insufficient evidence. Invitations that are not accepted yet are out of scope. Operators run checks on demand (`POST /api/connectors/sentry/runs`), configure the 1–168 hour schedule (`POST /api/connectors/sentry/schedule`), inspect recorded runs (`GET /api/connectors/sentry`), and disconnect or reconnect via **Connectors**.

An [access review](../access-reviews.md#choose-the-account-source) can start from the members of the latest complete run, with their organization role and two-factor state. Open invitations are left out. A member who signs in through SSO without Sentry two-factor authentication shows an unknown second factor.
