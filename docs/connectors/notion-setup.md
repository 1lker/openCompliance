# Notion setup

The Notion connector lists the people of one Notion workspace (`GET https://api.notion.com/v1/users`) through the API token of an internal connection, and evaluates **Notion members on the company's email domains** (`notion.members-allowed-domains@1`): every member's email address must be on a domain you allow. It issues strictly HTTP `GET` requests with redirects disabled, writes nothing to Notion, and reads no page or database content. Bots are out of scope, and Notion's API does not list guests, so the check does not cover them. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Notion** > **Connect** in the app, or with the settings below.

## Connect Notion step by step

The **Connect Notion** form asks for **Notion workspace name** and **Integration token**.

1. On [Free and Plus](https://www.notion.com/help/create-integrations-with-the-notion-api), only workspace owners can create internal connections. On Business and Enterprise, owners can also authorize members or groups. Switch to the intended workspace before opening the [Developer portal](https://app.notion.com/developers/connections).
2. Go to [Developer connections > New connection](https://developers.notion.com/guides/connections-and-tokens/internal-connections). Name it `Open Compliance`, choose **API token** under **Authentication method** and select **Create connection**.
3. On **Configuration**, clear every content capability you can, select [User information with email addresses](https://developers.notion.com/reference/capabilities), save and copy the **API token**. The [user listing](https://developers.notion.com/reference/get-users) needs no shared pages.
4. In Open Compliance, open **Connectors** > **Notion** > **Connect Notion**. Enter the workspace name, paste the API token into **Integration token** and choose **Save and connect**.
5. Under **Tests** > **Settings**, set **Allowed email domains**.

Connected looks like this: the **Notion** row on **Connectors** reads **Connected** and the email domain check shows a result.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Notion workspace with its own integration token, and no other workspace can see or use them.

## Notion settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_NOTION_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_NOTION_NAME` | The name of the Notion workspace the internal connection belongs to; checks and runs are recorded under it |
| `OPEN_COMPLIANCE_NOTION_TOKEN_FILE` | Path to the regular file holding the integration token (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all three variables and `deploy/compose/notion.yaml` mounts the token file read-only at `/run/secrets/notion_token`. Use the [internal connection above](#connect-notion-step-by-step). The optional [workspace lookup](https://developers.notion.com/reference/get-self.md) needs a content, property or comment capability to verify the workspace when you replace the credential later. Collection and the checks don't need it. Without it a new credential is saved unchecked, and earlier results stop counting until the next run has read the account.

Under **Tests** > **Settings**, set **Allowed email domains** (`allowed_email_domains`): until it is set the check records insufficient evidence. A member whose email Notion does not report stays undecided. Operators run checks on demand (`POST /api/connectors/notion/runs`), configure the 1–168 hour schedule (`POST /api/connectors/notion/schedule`), inspect recorded runs (`GET /api/connectors/notion`), and disconnect or reconnect via **Connectors**.

An [access review](../access-reviews.md#choose-the-account-source) can start from the people of the latest complete run. Notion reports no role and no second factor for them, so both show as unknown. Bots are left out, and [Notion does not list guests](https://developers.notion.com/reference/get-users): review guests in Notion.
