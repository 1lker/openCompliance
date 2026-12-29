# PostHog setup

This connector reads one organization and one project. It checks two-factor authentication on owners and administrators, organization-wide two-factor enforcement, invitation permissions, SSO enforcement for verified cloud domains, the project’s default access level, IP address handling, session recording and the event query window. It makes only GET requests. It does not query events or download recordings.

## Connect PostHog step by step

1. Use an organization admin or owner account with access to the project. Check your [organization settings](https://posthog.com/docs/settings/organizations) for restrictions on personal keys. Setting [default project access](https://posthog.com/docs/settings/access-control) and enforcing [SSO on verified cloud domains](https://posthog.com/docs/settings/authentication/sso) require Boost, Scale or Enterprise. Check whether your plan includes two-factor enforcement. A self-hosted server can enforce SSO outside the API, so this check stays undecided there.
2. In PostHog account settings, open [Personal API keys](https://posthog.com/docs/api/personal-api-keys), choose **Create a personal API Key** and give it a label. Restrict it to the organization that owns your project. It needs organization endpoints as well as access to that project.
3. Select just these [read scopes](https://posthog.com/docs/api/scopes). Leave all write permissions and **All access** off. Copy the key once when it appears and keep it private.
   - `organization:read` reads organization policies and authentication domains.
   - `organization_member:read` reads role and two-factor status across the member list.
   - `project:read` reads project settings and the event retention window.
   - `access_control:read` reads the project's default member access.
4. Copy the [organization UUID and numeric project ID](https://posthog.com/docs/api/state-dependent-requests) from organization and project settings respectively. You can also identify them in the [organizations API](https://posthog.com/docs/api/organizations) and [projects API](https://posthog.com/docs/api/projects). Do not use a project token as an ID.
5. In **Connectors** > **PostHog** > **Connect**, enter both IDs and the personal key. For [US Cloud](https://posthog.com/docs/api) leave the address empty. For EU Cloud enter `https://eu.posthog.com`. For a self-hosted installation use the public HTTPS origin without a path. Re-enter the key when changing the address. Save and run the checks. If a source is unavailable, verify the key's scope, account permissions, plan and server version.

A finite query window means PostHog reports a positive number of months during which events are queryable. It does not prove deletion. The recording check reads the project switch, not user consent or client-side masking. The default access check excludes individual and role overrides. Unavailable, incomplete or unrecognized evidence cannot pass.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own PostHog project with its own key, and no other workspace can see or use them. The address of a self-hosted PostHog cannot name a port there.

## PostHog settings

For server configuration, use the following settings instead of entering the key in the form.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_POSTHOG_WORKSPACE` | Private workspace ID, never `demo` |
| `OPEN_COMPLIANCE_POSTHOG_URL` | Optional HTTPS origin, defaults to `https://us.posthog.com` |
| `OPEN_COMPLIANCE_POSTHOG_ORGANIZATION` | Organization UUID |
| `OPEN_COMPLIANCE_POSTHOG_PROJECT` | Numeric project ID |
| `OPEN_COMPLIANCE_POSTHOG_AUTH_TOKEN_FILE` | Path to a regular file holding the personal API key, at most 64 KiB |

The Docker Compose overlay `deploy/compose/posthog.yaml` mounts the key at `/run/secrets/posthog_auth_token`. Rotate the file before revoking an old key. A run reads the current file and never includes the key in its receipt. Connected in the app, the server reads right after the save and then every 24 hours, and an operator can change that or turn it off. Connected with server settings, nothing runs on a schedule until an operator enables one.
