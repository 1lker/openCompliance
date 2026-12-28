# Confluence setup

The Confluence connector reads the current spaces of one Confluence Cloud site (`GET /wiki/api/v2/spaces`) and each space's permissions (`GET /wiki/api/v2/spaces/{id}/permissions`), and the role assignments of a site that uses space roles (`GET /wiki/api/v2/space-role-mode`, `GET /wiki/api/v2/spaces/{id}/role-assignments`), with an Atlassian account's email address and API token, and evaluates **No Confluence space open to anonymous visitors** (`confluence.no-anonymous-space-access@1`): no space may grant a permission or a role to anonymous users. It connects only to `https://<site>.atlassian.net`, issues strictly HTTP `GET` requests with redirects disabled, writes nothing to Confluence, and reads no page content. Confluence Data Center is not supported. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Confluence** > **Connect** in the app, or with the settings below.

## Connect Confluence step by step

The **Connect Confluence** form asks for **Site**, **Account email** and **API token**.

1. **Site:** the first part of the address Confluence opens at: `example` for `https://example.atlassian.net/wiki`. A pasted address works too. Atlassian Home (`home.atlassian.com`) does not show it; [Atlassian Administration](https://admin.atlassian.com) > **Apps** lists each app with its site address. Atlassian deactivates a Free-plan app nobody used for a while: reactivate it there first, or the run reports that Atlassian has deactivated Confluence on the site.
2. Use a dedicated Atlassian account with [site access (**Can use**)](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-space/) that can [view every space](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-space-permissions/). The site lists only spaces visible to the account. On a site with [space roles](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-space-roles/) those two permissions, **Can use** and to view the space, also let it read the space role mode and the role assignments. If they cannot be read, the space is reported as not read, never as closed.
3. Sign in as that account and open [API tokens](https://id.atlassian.com/manage-profile/security/api-tokens). Choose **Create API token** (without scopes), name it, set an expiration date (1–365 days) and select **Create**. Select **Copy to clipboard** now. [Atlassian only shows the token once](https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/).
4. In Open Compliance, open **Connectors** > **Confluence**, choose **Connect Confluence**, fill the site, the account's email and the token, and choose **Save and connect**.

To change the site or the account email later, open the connector's **…** menu and choose **Edit connection**. The saved token stays unless you paste a new one, and the connector reads the site again right after you save.

Connected looks like this: the **Confluence** row on **Connectors** reads **Connected** and the anonymous access check shows a result.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Confluence site with its own account email and API token, and no other workspace can see or use them.

## Confluence settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_CONFLUENCE_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_CONFLUENCE_SITE` | The site name: `example` for `https://example.atlassian.net` |
| `OPEN_COMPLIANCE_CONFLUENCE_EMAIL` | The email address of the Atlassian account the API token belongs to |
| `OPEN_COMPLIANCE_CONFLUENCE_API_TOKEN_FILE` | Path to the regular file holding the API token (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/confluence.yaml` mounts the token file read-only at `/run/secrets/confluence_api_token`. Use a dedicated account that can view every space (a space the account cannot see is not listed, so the check cannot cover it), and create its token at **Atlassian account** > **Security** > **API tokens**. Use a classic (unscoped) API token: the connector signs in at the site's own address, where Atlassian's scoped tokens are not accepted. Under **Tests** > **Settings**, **Excluded spaces** (`excluded_spaces`) leaves named space keys out of scope, for example a public documentation space. A space whose permissions or role assignments could not be read, or name nobody, stays undecided: check that the account can view it. Operators run checks on demand (`POST /api/connectors/confluence/runs`), configure the 1–168 hour schedule (`POST /api/connectors/confluence/schedule`), inspect recorded runs (`GET /api/connectors/confluence`), and disconnect or reconnect via **Connectors**.
