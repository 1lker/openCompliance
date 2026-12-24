# Fleet setup

The Fleet connector reads every host from one Fleet server (`GET /api/v1/fleet/hosts`, self-hosted or Fleet-hosted) through the Bearer API token of a read-only API-only user, records the shared managed device roster for endpoint EDR checks, and evaluates **Disk encryption enabled on computers in Fleet** (`fleet.disk-encryption-enabled@1`): FileVault on Macs, BitLocker on Windows, and LUKS on Linux, as Fleet reports them in `disk_encryption_enabled`. It issues strictly HTTP `GET` requests with redirects disabled, writes nothing to Fleet, and never requests disk encryption keys or recovery lock passwords. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Fleet** > **Connect** in the app, or with the settings below.

## Connect Fleet step by step

The **Connect Fleet** form asks for **Server address**, an optional **Team ID**, and **API token**.

1. **Server address:** the address you open Fleet at, such as `https://fleet.example.com`. It may be in your private network. A name that leads to a loopback or link-local address is refused; if it runs on the same machine as Open Compliance, use a name that leads to that machine's own network address. Behind an outbound proxy, the proxy looks the name up, so the name is not checked here.
2. As an admin, create an **API-only** user with the **Observer** role. For global access only, use `fleetctl`:

   ```sh
   fleetctl user create --name "Open Compliance" --email open-compliance@example.com \
     --api-only --global-role observer
   ```

   It prints the user's API token. In the Fleet UI you can also add the user under **Settings** > **Users**.
3. **Team ID** (optional): for one fleet (a team in Fleet 4), use Fleet Premium and assign **Observer** only on that fleet instead of using the global command. For Fleet 4, enter the numeric team ID. For Fleet 5, leave this field empty and scope access through the user’s role. The connector sends `team_id` when filled, while Fleet 5 documents `fleet_id`. Without a filter, the connector reads all hosts visible to the user.
4. In Open Compliance, open **Connectors** > **Fleet**, choose **Connect Fleet**, fill the values and choose **Save and connect**.

Connected looks like this: the **Fleet** row on **Connectors** reads **Connected** and the disk encryption check shows results.

## Fleet settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_FLEET_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_FLEET_URL` | The `https://` address of the Fleet server, such as `https://fleet.example.com`, with no path |
| `OPEN_COMPLIANCE_FLEET_TEAM_ID` | Optional. A Fleet team ID; the check then reads only that team's hosts. Unset reads every host |
| `OPEN_COMPLIANCE_FLEET_API_TOKEN_FILE` | Path to the regular file holding the API-only user's token (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/fleet.yaml` mounts the token file read-only at `/run/secrets/fleet_api_token`. Create a dedicated API-only user with the **Observer** role, globally or on the one team the connection reads (in Fleet under **Settings** > **Users**, or `fleetctl user create --api-only --global-role observer`); its token does not expire. Under **Tests** > **Settings**, set **Last seen window** (`max_days_since_last_seen`): until it is set the check records insufficient evidence. A date in the future (more than two minutes ahead) counts as unknown and leaves the computer undecided. **Excluded platforms** (`macos`, `windows`, `linux`) leaves a whole platform out, for example Linux servers whose disks a cloud provider encrypts. Phones, tablets, and Chromebooks are out of scope because Fleet reports no disk encryption for them. When a computer is enrolled twice, only its most recently seen host record counts. Operators run checks on demand (`POST /api/connectors/fleet/runs`), configure the 1–168 hour schedule (`POST /api/connectors/fleet/schedule`), inspect recorded runs (`GET /api/connectors/fleet`), and disconnect or reconnect via **Connectors**.
