# SentinelOne setup

The SentinelOne connector reads every agent from one SentinelOne Management Console (`GET /web/api/v2.1/agents`) through the API token of a read-only service user, and evaluates **SentinelOne agents protect and are not disabled** (`sentinelone.agent-protection-enabled@1`): every installed agent must run with its threat policy in Protect mode, must not be disabled, and must have been active within the operator's window. It issues strictly HTTP `GET` requests with redirects disabled, writes nothing to SentinelOne, and never requests passphrases, threat files or remote actions. Decommissioned and uninstalled agents are left out. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **SentinelOne** > **Connect** in the app, or with the settings below.

## Connect SentinelOne step by step

The **Connect SentinelOne** form asks for **Console address** and **API token**.

1. **Console address:** the address you open the Management Console at, such as `https://usea1-example.sentinelone.net`, without a path. It may be in your private network. A name that leads to a loopback or link-local address is refused; if it runs on the same machine as Open Compliance, use a name that leads to that machine's own network address. Behind an outbound proxy, the proxy looks the name up, so the name is not checked here.
2. In the console, go to **Settings** > **Users** > **Service Users** > **Create Service User**. Give it the **Viewer** role on the account (or on the one site to read) and choose an expiry date.
3. Copy the API token shown.
4. In Open Compliance, open **Connectors** > **SentinelOne**, choose **Connect SentinelOne**, fill both values and choose **Save and connect**.

Replace the token before its expiry date. Connected looks like this: the **SentinelOne** row on **Connectors** reads **Connected** and the agent protection check shows results.

## SentinelOne settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_SENTINELONE_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_SENTINELONE_URL` | The `https://` address of the Management Console, such as `https://usea1-example.sentinelone.net`, with no path |
| `OPEN_COMPLIANCE_SENTINELONE_API_TOKEN_FILE` | Path to the regular file holding the service user's API token (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all three variables and `deploy/compose/sentinelone.yaml` mounts the token file read-only at `/run/secrets/sentinelone_api_token`. Create a dedicated service user with the **Viewer** role on the account or the one site the connection reads (in the console under **Settings** > **Users** > **Service Users**) and copy its API token when it is shown; the token expires on the date chosen there, so replace the file before then. Under **Tests** > **Settings**, set **Last active window** (`max_days_since_last_active`): until it is set the check records insufficient evidence. A date in the future (more than two minutes ahead) counts as unknown and leaves the agent undecided. **Excluded machine types** (for example `kubernetes node`) leaves a whole machine type out. An agent that is disabled or runs in Detect mode fails the check; an agent that was not active within the window, or that reports a state the check does not recognize, keeps the result at insufficient evidence rather than passing.
