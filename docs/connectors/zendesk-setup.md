# Zendesk setup

The **Zendesk team member two-factor authentication** check (`zendesk.team-members-two-factor@1`) reads [List Users](https://developer.zendesk.com/api-reference/ticketing/users/users/#list-users) (`GET /api/v2/users`) for admins and agents. It checks the [two_factor_auth_enabled field](https://developer.zendesk.com/api-reference/ticketing/users/users/#json-format) for each active team member. It never requests tickets or end users, follows no redirects and cannot run in public demo mode.

## Connect Zendesk step by step

1. Sign in as a Zendesk admin. [Client credentials use the permissions of the person who created the client](https://developer.zendesk.com/documentation/authentication/oauth-migration/#client-credentials-grant). The check needs an admin to see other members’ two-factor status. Missing status gives insufficient evidence.
2. In **Admin Center** → **Apps and integrations** → **APIs** → **OAuth clients**, [create a confidential client](https://developer.zendesk.com/documentation/authentication/oauth-migration/). No redirect URL is needed. Set **Allowed scopes** to [`users:read`](https://developer.zendesk.com/api-reference/ticketing/oauth/grant_type_tokens/#scopes) only. Save the identifier and the secret shown once.
3. Open **Connectors** → **Zendesk** → **Connect Zendesk**. Choose **OAuth**. Enter the subdomain (`example` for `https://example.zendesk.com`), the identifier as **OAuth client ID** and the **OAuth client secret**. Choose **Save and connect**. Look for **Connected** and a result for the two-factor check.

The server seals the saved secret. Each run uses the [client credentials grant](https://developer.zendesk.com/documentation/authentication/oauth-migration/#client-credentials-grant) at `POST https://<subdomain>.zendesk.com/oauth/tokens` with only `users:read`. The bearer token stays in memory for that run. There is no refresh token or browser approval.

**Existing API tokens.** Keep the existing [admin email and API token](https://developer.zendesk.com/api-reference/introduction/security-and-auth/#api-token-deprecated) together. [Zendesk’s retirement timeline](https://developer.zendesk.com/documentation/authentication/oauth-migration/#migration-timeline) blocks API tokens for accounts created from July 28, 2026 and deactivates tokens after 30 days of inactivity. New token creation was blocked for all accounts on October 27, 2026. All remaining tokens stop working on April 30, 2027.

Use **Edit connection** to change the subdomain, the client ID, the admin email or the secret, or to switch between the two methods. A new secret for the same account is checked with Zendesk before it is saved. For server-managed settings, replace both settings of the old method together and restart. Never configure both pairs.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Zendesk account with its own credential, and no other workspace can see or use it.

## Zendesk settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_ZENDESK_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_ZENDESK_SUBDOMAIN` | The account's subdomain: `example` for `https://example.zendesk.com` |
| `OPEN_COMPLIANCE_ZENDESK_CLIENT_ID` | OAuth client identifier |
| `OPEN_COMPLIANCE_ZENDESK_CLIENT_SECRET_FILE` | Path to a regular file containing the OAuth client secret (up to 64 KiB) |
| `OPEN_COMPLIANCE_ZENDESK_EMAIL` | The email address of the admin the API token belongs to |
| `OPEN_COMPLIANCE_ZENDESK_API_TOKEN_FILE` | Path to the regular file holding the API token (<= 64 KiB) |

With Docker Compose, use the workspace, subdomain and one credential pair. Choose `deploy/compose/zendesk-oauth.yaml` to mount the client secret at `/run/secrets/zendesk_client_secret` or keep `deploy/compose/zendesk.yaml` for the API token at `/run/secrets/zendesk_api_token`.

The state covers Zendesk's own two-factor authentication only, not multi-factor authentication your identity provider enforces at single sign-on. Under **Tests** > **Settings**, **Excluded accounts** (`excluded_members`) leaves named email addresses out of scope. Suspended accounts are out of scope. Operators run checks on demand (`POST /api/connectors/zendesk/runs`), configure the 1–168 hour schedule (`POST /api/connectors/zendesk/schedule`), inspect recorded runs (`GET /api/connectors/zendesk`), and disconnect or reconnect via **Connectors**.

An [access review](../access-reviews.md#choose-the-account-source) can start from the admins and agents of the latest complete run, with their role and Zendesk's own two-factor state, which can be off for someone who signs in through single sign-on. Suspended and deleted accounts are left out. An agent can hold a custom role with admin permissions, which Zendesk lists as `agent`, so how far that role reaches shows as unknown.
