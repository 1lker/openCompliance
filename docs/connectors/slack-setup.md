# Slack setup

The Slack connector reads the member list of one Slack workspace through a read-only Slack app and runs the Slack tests on a schedule. It asks Slack for two read-only user scopes — `users:read` (the member list, roles, two-factor state and `deleted`) and `users:read.email` (each member's `profile.email`, needed to match people who left against the workspace's HR people roster) — and calls only `auth.test`, `users.list` and, when you disconnect, `auth.revoke` on its own token. It never posts, changes or deletes anything in Slack. The setup kit is [`deploy/slack/app-manifest.json`](../../deploy/slack/app-manifest.json): no bot user, no event subscriptions, no slash commands and no write scopes.

## Connect Slack step by step

The **Connect Slack** form asks for **Team ID**, and either **App client ID** with **App client secret** (Open Compliance on HTTPS) or a **User OAuth token** (any address). You need a Slack workspace owner or admin: only their token sees each member's two-factor state.

1. **Team ID:** open Slack in a browser. The address is `https://app.slack.com/client/T…/…`; the part that starts with `T` is the team ID. For an Enterprise organization install use the organization ID, which starts with `E`.
2. Open [api.slack.com/apps](https://api.slack.com/apps) > **Create New App** > **From a manifest**. For an organization-wide Enterprise installation, use the [Enterprise path](#enterprise-organization-optional) instead.
3. Paste [`deploy/slack/app-manifest.json`](../../deploy/slack/app-manifest.json). Replace `https://compliance.example.com` in `redirect_urls` with your Open Compliance address. The **Connect Slack** form shows the full redirect address to use. Pick the workspace, choose **Next**, review the summary and choose **Create**.
4. On **OAuth & Permissions**, check that the only **User Token Scopes** are `users:read` and `users:read.email`, and that there are no bot scopes.
5. Choose one way to sign in:
   - **Open Compliance on HTTPS:** on **Basic Information** > **App Credentials**, copy **Client ID** and **Client Secret**.
   - **Any address:** on **OAuth & Permissions**, choose **Install to Workspace** as an owner or admin and approve. Under **OAuth Tokens**, copy the **User OAuth Token** (`xoxp-…`).
6. In Open Compliance, open **Connectors** > **Slack**, choose **Connect Slack**, fill **Team ID** and the values from step 5, and choose **Save and connect**.
7. On the **Slack** page choose **Connect Slack**, then **Continue to Slack**. With a client ID and secret, approve the install in Slack, then choose **Finish connecting Slack**.

Connected looks like this: the page reads **Connected** and the Slack tests show results. If the two-factor tests read insufficient evidence, the token belongs to someone who is not an owner or admin: install again as one.

A workspace that belongs to a Slack Enterprise organization can take the optional [Enterprise path](#enterprise-organization-optional): an org-level install that also asks for `admin.users:read` and reads `admin.users.list`, so the two-factor tests can fail on real facts and the leaver test also reads `is_active` and `deactivated_ts`. Every other workspace keeps `users:read` and `users:read.email` alone.

Start from an installation with the server encryption secret (`OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`) set: the connector seals the Slack token with it and refuses to start without it or in the public demo.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_SLACK_WORKSPACE` | The Open Compliance workspace ID the connection belongs to |
| `OPEN_COMPLIANCE_SLACK_TEAM_ID` | The Slack team ID to accept (`T…`, or the organization ID `E…` for an Enterprise organization install). An install into any other team is refused, and a token Slack issued for it through OAuth is revoked |
| `OPEN_COMPLIANCE_SLACK_CLIENT_ID` | The app's Client ID (Basic Information, App Credentials) |
| `OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE` | Path to a private file holding only the app's Client Secret. With Docker Compose, add `deploy/compose/slack.yaml` alongside `compose.encryption-secret.yaml` and set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/slack_client_secret` |
| `OPEN_COMPLIANCE_SLACK_TOKEN_FILE` | Instead of the two above: path to a private file holding the User OAuth Token (`xoxp-…`). With Docker Compose, add `deploy/compose/slack-token.yaml` alongside `compose.encryption-secret.yaml` and set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/slack_token` |

Slack accepts only HTTPS redirect URLs, so the OAuth install needs a public HTTPS origin. An installation without one (a local run on `http://localhost`) uses the token file instead.

## Create the app from the manifest

1. Open [api.slack.com/apps](https://api.slack.com/apps), choose **Create New App**, then **From a manifest**.
2. Paste `deploy/slack/app-manifest.json`. For the OAuth install, replace `https://compliance.example.com` in `redirect_urls` with your installation's exact public origin, so the URL ends in `/api/connectors/slack/callback`. For the token file, the redirect URL is never used; leave it.
3. Pick the workspace, choose **Next**, review the summary and choose **Create**. Under **OAuth & Permissions** check that the only user token scopes are `users:read` and `users:read.email` and that there are no bot token scopes.
4. Find the team ID: [open Slack in a browser](https://slack.com/help/articles/221769328-Locate-your-Slack-URL-or-ID) and copy the `T…` segment after `/client/`.

## Install it (public HTTPS origin)

1. On **Basic Information**, copy the Client ID and the Client Secret. Put the secret alone in a file readable by the app container's UID 10001 and mount it read-only.
2. Set `OPEN_COMPLIANCE_SLACK_WORKSPACE`, `OPEN_COMPLIANCE_SLACK_TEAM_ID`, `OPEN_COMPLIANCE_SLACK_CLIENT_ID` and `OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE`, then restart.
3. Sign in to Open Compliance as an operator of that workspace, open **Slack**, choose **Connect Slack** and set how often the tests run. To have the owner and admin count judged, open **Slack owners and admins within the limit** under **Tests** and set **Maximum owners and admins**. Slack states no number for it, so there is no default.
4. Approve the install in Slack, then choose **Finish connecting Slack**. The install is bound to your session and expires after ten minutes.

Install as a Slack workspace owner or admin: Slack shows each member's two-factor state only to an owner's or admin's token. With another member's token the two-factor tests record insufficient evidence.

## Install it (local run without HTTPS)

1. On the app's **OAuth & Permissions** page choose **Install to Workspace** as a Slack workspace owner or admin, and approve.
2. Under **OAuth Tokens**, copy the **User OAuth Token** (`xoxp-…`) into a private file and set `OPEN_COMPLIANCE_SLACK_TOKEN_FILE` to its path, with `OPEN_COMPLIANCE_SLACK_WORKSPACE` and `OPEN_COMPLIANCE_SLACK_TEAM_ID`. Restart.
3. In Open Compliance open **Slack** and choose **Connect Slack**. The connector checks the token's team against `OPEN_COMPLIANCE_SLACK_TEAM_ID`, seals the token and stores the connection.

## Enterprise organization (optional)

Slack shows whether a member signs in through SSO only through `admin.users.list`, which is "only available to Slack workspaces on an Enterprise plan" and needs the app installed "on the entire org, not on an individual workspace" by an admin or Owner of the Enterprise organization ([admin.users.list](https://docs.slack.dev/reference/methods/admin.users.list)). Slack does not say what an admin scope does on a workspace that is not Enterprise, so the connector asks for it only when you choose this path.

1. Create the app from [`deploy/slack/app-manifest-enterprise.json`](../../deploy/slack/app-manifest-enterprise.json) instead: user scopes `users:read`, `users:read.email` and `admin.users:read`, org-level deployment on, still no bot user, events or write scopes.
2. Set `OPEN_COMPLIANCE_SLACK_TEAM_ID` to the organization ID (`E…`).
3. In Open Compliance choose **Connect Slack**, tick **Enterprise organization**, and tick **Our identity provider enforces MFA** only if the identity provider behind Slack SSO requires multi-factor authentication at sign-in (that provider is tested by its own connector).
4. Approve the install in Slack as an Org Owner or Org Admin, on the whole organization. With the token file, install the app on the organization from the app's settings page and use that user token.

On this path a member passes with two-factor authentication on, or with SSO where you confirmed that the identity provider enforces MFA. A member with neither fails. A member who signs in through SSO without that confirmation is insufficient evidence. **Edit schedule** changes the confirmation; changing the install path needs a new install.

The Slack screen offers this path (the **Enterprise organization** choice, and **Reconnect through the Enterprise install** for a workspace on Enterprise connected without `admin.users:read`) only when `OPEN_COMPLIANCE_SLACK_TEAM_ID` is the organization ID: an org-level install names the organization, not a workspace, so a server that accepts a `T…` workspace ID refuses it. Under a workspace ID the screen says what to change first: create the app from `app-manifest-enterprise.json` and set `OPEN_COMPLIANCE_SLACK_TEAM_ID` to the `E…` ID.

The tests read one workspace: the one `auth.test` names for the token. Its ID is the target of every Slack check, and the Slack screen names it under **Tests read**. Reading every workspace of the organization (`admin.users.list` without `team_id`) is not part of this release.

An install that does not finish (cancelled in Slack, expired, for another team, or Slack unavailable) returns to the Slack screen, which says why.

## The tests and the plan they depend on

| Test | Reads | Starter controls | Plan |
| --- | --- | --- | --- |
| Slack owner and admin two-factor authentication | `users.list` (`users:read`); on the Enterprise path also `admin.users.list` (`admin.users:read`) | Two-step verification for administrators, Privileged access restricted | Any plan for two-factor state. SSO sign-in state only on the Enterprise path |
| Slack member two-factor authentication | As above | Authentication standard | As above |
| Slack owners and admins within the limit | `users.list` (`users:read`); on the Enterprise path also the organization's admins and owners from `admin.users.list` with `include_admins` and `include_owners` (`admin.users:read`) | Privileged access restricted | Any plan for workspace roles; organization roles only on the Enterprise path |
| Slack accounts of people who left are deactivated (`slack.leavers-deactivated@1`) | `users.list` (`users:read` and `users:read.email`) and the workspace's latest HR people roster; on the Enterprise path also `admin.users.list` (including `is_active=false`, `admin.users:read`) for `is_active` and `deactivated_ts` | Access removal for leavers and movers | Any plan for `deleted` and `profile.email`; `is_active` and `deactivated_ts` on the Enterprise path |

The leaver test reads no HR system itself: it reads the latest people roster of the workspace, from its HR connectors (BambooHR, Deel, Personio or Rippling) or the people directory chosen under **People** > **Source**, matching each person recorded as having left to the Slack account with their work email without regard to case. Without `users:read.email`, with no people list, or with a list read in part, it records insufficient evidence and never passes. A person who left with no Slack account or a deactivated one (`deleted` true, or `is_active` false on the Enterprise path) passes; an active Slack account after their end date plus **Leaver grace days** fails. **Leaver grace days** (`leaver_grace_days`) is set on the test's own page under **Tests** and has no default because the research states no value; while it is unset, any active account after the person's end date is undecided and records insufficient evidence with partial coverage.

The plan comes from `auth.test`: it names an Enterprise organization and does not tell Free, Pro and Business+ apart. Outside the Enterprise path a member without two-factor authentication is insufficient evidence, never a failure, because whether they sign in through SSO is not exposed on their plan; the result names the plan. There the two-factor tests can pass or stay unproven, but cannot fail, and the Slack screen says so. A listing that stops early (a refused scope, a rate limit, Slack unavailable) or lists no active member is insufficient evidence too, the run is recorded as incomplete, and the schedule keeps running. When Slack limits requests it names a wait in `Retry-After`; the connector waits that long and asks again while the run's time allows.

## Disconnect

**Disconnect** on the Slack screen calls `auth.revoke` on the connector's token and then deletes the sealed token. If Slack cannot be reached, nothing is deleted; try again. A reconnect that stores a different token also revokes the earlier one. To remove the app entirely, also delete it at [api.slack.com/apps](https://api.slack.com/apps).

## Check it works

1. `check-deployment` reports `slack: configured`; otherwise the Slack connector stays off and the startup log names the setting to fix.
2. **Verify connection** on the Slack screen: it shows the team, the plan and the granted scopes, and names any scope the tests need that the token lacks.
3. **Run now**: each test records a result in the Tests list, with what it read.
4. The results appear on the Slack screen, in **Tests** and in **Evidence**; scheduled runs follow at the interval you set.
