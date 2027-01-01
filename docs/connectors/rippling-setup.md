# Rippling setup

The Rippling connector reads one Rippling company's people roster and the devices Rippling IT manages. From the roster it lists the joiners and leavers of any period an operator chooses, and it runs two checks: from the devices, every managed, active device on a platform in scope reports its disk encrypted and has synced with device management recently; from the workers, every worker who left has an end date recorded. It reads with an API token that holds only read scopes and writes nothing to Rippling. Each run also records the roster in the common people roster of the workspace, which the people tests of other connectors read, such as the Google Workspace leaver test; a run that read the roster in part records it as read in part, so those tests decide nothing until a later run reads it in full. Multiple HR connectors (`Rippling`, `BambooHR`, `Deel`, and `Personio`) may be connected for the same workspace at the same time — for example employees in Rippling and contractors in Deel. Open Compliance composes all connected, non-disconnected HR rosters into one shared people roster (`hr_rosters`) for every downstream offboarding, account-linking, policy-distribution, and people-joins check: disjoint work emails carry per-person HR source provenance, an active record overrides a leaver record for the same work email across systems, and any conflicting statuses, dates, attributes, or incomplete connected HR sources fail closed (`insufficient_evidence`) until resolved or until an unused HR connector is disconnected on **Connectors** (`POST /api/connectors/inventory/{provider}/disconnect`).

## Connect Rippling step by step

Your company needs the [Rippling API SKU](https://developer.rippling.com/documentation/rest-api/guides/departments). The **Connect Rippling** form asks for one value: **API token**.

1. Sign in to Rippling as a user with the **Create and manage API Tokens** permission who will stay with the company, ideally a dedicated service admin. Rippling revokes a token when its owner leaves. The user's permission profile must see every worker, department and device; the device check needs Rippling IT.
2. Go to **Developer** > **API credentials** > **New API token**. Fill in **Name**, **Unique identifier** and **API version**.
3. Select only `workers.read`, `departments.read` and `devices.read`, and no `.read-write` scope ([Create the API token](#create-the-api-token) says why each is needed).
4. Choose **Create** and copy the token immediately. [Rippling shows it only once](https://developer.rippling.com/documentation/rest-api/essentials/quickstart).
5. In Open Compliance, open **Connectors** > **Rippling**, choose **Connect Rippling**, paste the token and choose **Save and connect**.

The server reads Rippling right after the save and then every 24 hours; a token unused for more than 30 days expires, so keep the schedule on. Connected looks like this: the **Rippling** row on **Connectors** reads **Connected**, and the page shows the people roster and the device check.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Rippling company with its own token, and no other workspace can see or use it. To move to another company, remove the token first and then save the new one.

When you remove the token, turn the connector off or disconnect it, the people it listed no longer count in the tests about people. After you connect it again, those tests wait for the next read.

## Create the API token

1. Sign in to Rippling as a user with the **Create and manage API Tokens** permission and go to **Developer** > **API credentials** > **New API token**. Fill in **Name**, **Unique identifier** and **API version**. Creating a token notifies its owner, the API token admins and the company's super and full admins.
2. The account that creates the token owns it. Use an account that stays active, ideally a dedicated service admin account. Rippling revokes a token when its owner is terminated, ownership does not move to anyone else, and a token unused for more than 30 days expires: keep a schedule on so the token is used at least weekly.
3. The owner's own permission profile must be able to view every worker, department and device: a token returns only what both the profile and its scopes allow.
4. Select exactly these scopes and no `.read-write` scope:

   | Scope | What it lets the connector read |
   | --- | --- |
   | `workers.read` | Each person's status, start and end dates, work email, manager and title, and whose each device is (`GET /workers/`). |
   | `departments.read` | The name of each person's department in the roster (`GET /departments/`). |
   | `devices.read` | The devices Rippling IT manages, with their platform, encryption state and last sync (`GET /devices/`). |

5. Choose **Create** and copy or download the token before leaving the page. You cannot view it again.

The optional [`companies.read` scope](https://developer.rippling.com/documentation/rest-api/reference/list-companies) lets the connector confirm which company the token belongs to, when you replace the token later. No check needs it. Without it a new credential is saved unchecked, and earlier results stop counting until the next run has read the account.

The device check needs Rippling IT. [Rippling’s token page](https://developer.rippling.com/documentation/rest-api/essentials/api-tokens) says some APIs need a separate entitlement from the Rippling account manager.

## Connect the server

The connector refuses to start in public demo mode. Put only the token in a file readable by the app container's UID 10001 and mount it read-only. The token is read from the file when each run starts, so replacing the file needs no restart. It stays in memory: it is never stored, returned, logged or written to a receipt. A secret entered in the app's form is kept encrypted in the database instead, and the browser never gets it back.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_RIPPLING_WORKSPACE` | The workspace that owns the connector. |
| `OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE` | The container path of the file that holds the API token. With Docker Compose and `deploy/compose/rippling.yaml`, set this in `.env` to the host path; the overlay mounts it read-only at `/run/secrets/rippling_api_token`. |

With Docker Compose, add both settings to `.env` beside `compose.yaml` (keeping the token file outside the checkout, readable by UID 10001). `compose.yaml` forwards both settings, and `deploy/compose/rippling.yaml` mounts the token file read-only as a Compose secret. Check the settings, then recreate the app (`check-deployment` reports `rippling: configured`; `check-deployment --live` and **Setup check** name any missing setting or unreadable token file without printing the token):

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/rippling.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/rippling.yaml up -d
```

The two parameters for the device disk encryption check (`rippling.device-disk-encryption`) — the device platforms in scope (`MACOS`, `WINDOWS`, `IOS`, `IPADOS`) and the maximum whole days since last MDM sync — are configured on that test's own **Settings** page under **Tests**, not as deployment environment variables. Both parameters have no default because no source states one: each is the organization's own decision. While either is unset, no device is decided: every device Rippling does not exclude is **Not decided**, the check is insufficient evidence and does not count toward connector coverage, and the check and its receipt name the missing parameter. Each result records the parameter values it was judged with, so replay reproduces the verdict and an earlier run made while a parameter was unset stays undecided after the parameter is set.

**Connectors** lists Rippling from the connector inventory, like Okta: its health, latest run and next run, and **Disconnect** and **Reconnect** in its actions menu. A disconnected Rippling runs nothing, on demand or on a schedule, until it is reconnected.

The schedule is not a setting: an operator sets it on the Rippling screen. Connected in the app, the server reads right after the save and then every 24 hours, and an operator can change that or turn it off. Connected with server settings, nothing runs on a schedule until an operator chooses **Enable schedule** and saves an interval of 1 to 168 hours (`POST /api/connectors/rippling/schedule`). Once it is on, **Edit schedule** and **Disable schedule** in the screen's menu change or stop it. **Run now** runs the check on demand. Every schedule change is an Activity entry.

## People roster

Each run lists every worker, then every department, following `next_link` until Rippling returns none. A link to another host or back to a page already read is refused as an invalid answer, and a later page that fails is a pagination gap. A request names no fields: it asks for a page of 100 and Rippling sends every field the token may see, so the connector keeps only the fields it reads and drops the rest as it reads a page. Before it reads any record of a page, it checks the page's `__meta.redacted_fields` against the fields it keeps. When the token owner's permission profile hides one of them, that listing stops there, whatever shape the hidden field has in the records: the scope counts as granted, and what needs the listing is insufficient evidence. A hidden field the connector does not read changes nothing. A record served on two pages counts once, as it was read last.

A roster is complete only when both listings were read in full. A roster read in part lists nobody, matches nobody when another source looks a person up, and is never used to decide.

When Rippling answers that the rate limit is reached, the connector waits as long as `Retry-After` asks, in seconds or as an HTTP date, and asks again. A `Retry-After` of zero, or a date already past, asks for no wait, so the connector waits the backoff the Google Workspace reads follow instead: one second, doubling each time up to sixteen. A request is asked again at most five times, then the listing stops as rate limited. A wait that would end after the run's time is up, an answer with no `Retry-After`, and one that cannot be read (not whole seconds and not a date, a negative number, or one too large) stop the listing as rate limited at once.

A token Rippling refuses is revoked, and the connection's health says so, when every listing failed, one of them for the token, and none read anything. A listing that answered, even with no record, read the company, so a refusal on another listing leaves the run recorded as it read. A listing that stopped for another reason before it read anything leaves its scope not checked.

Each person is kept with their Rippling ID, status (`ACTIVE` is active, `TERMINATED` is a leaver, `HIRED`, `ACCEPTED` and `INIT` have not started), start and end dates, work email, manager, department and title. No personal email, address, birth date, pay or other field is kept.

**Joiners and leavers** on the Rippling screen lists the people whose start or end date falls in the period an operator chooses, both days included (`GET /api/connectors/rippling/joiners-and-leavers?from=YYYY-MM-DD&to=YYYY-MM-DD`). There is no default period. The list comes from the latest run's roster; when that roster was not read in full the API answers `409 roster_incomplete` and the screen lists nobody.

## What the device check decides

The check reads every device and decides each one in this order:

- Only what Rippling states excludes a device. One Rippling says is unmanaged, one whose lifecycle state is other than `ACTIVE`, and one on a platform outside the platforms in scope configured on the test's Settings page are out of scope and not listed.
- While a parameter is not set, every other device is **Not decided**.
- A device Rippling does not say is managed is **Management not reported**, one with no lifecycle state is **Lifecycle not reported**, and one with no platform, or one the connector does not know, is **Unknown platform**.
- A device that last synced longer ago than the sync window, never, or on a date in the future is **Sync too old**, whatever encryption state it reports.
- Otherwise a device that reports its disk encrypted is **Encrypted**, one that reports it not encrypted is **Not encrypted**, and one that reports no state is **No encryption state**.

While a parameter is not set, the run is insufficient evidence. Otherwise it fails when any device in scope is not encrypted, even if another part was incomplete. It passes when every device in scope is encrypted, the worker and device listings were read in full, and at least one device is in scope. Anything else is insufficient evidence.

The recorded check counts every device in scope. It lists each device that is not encrypted first, then each undecided one, then each encrypted one, as many as the exported check holds; one more line says how many devices are counted and not listed, and the run's receipt holds each of them.

Each run records two Evidence checks through the shared connector contract, with health recorded on its own. The disk encryption check (rule `rippling.device-disk-encryption`) is mapped to the starter controls for endpoint management and encryption. The end date check (rule `rippling.leavers-have-end-date`) reads the same workers listing: it passes when every worker whose status is `TERMINATED` has an end date, fails naming each one without, is not applicable when nobody is terminated, and is insufficient evidence when the workers listing was not read in full. It needs no setting, and it belongs to the leavers and movers starter control.

## Replay a run

Each run keeps a receipt with everything the rule read: the parameters, the workers, departments and devices, the missing scopes and the errors that stopped a listing. The receipt names its rule version and replays offline to the same outcome. The check itself is exported and verified like any connector check (see [Replay a connector check](google-workspace-setup.md#replay-a-connector-check)).

## Check it works

1. With a consenting Rippling test company, create the token as above, add the settings, start the server and open **Setup check** as a workspace operator. The **Rippling connection** line confirms the settings are present and the token file is readable without printing the token (or names any missing setting or unreadable file), and **Rippling connector workspace** confirms the configured workspace exists.
2. Open **Rippling** from **Connectors**. The screen lists the connector's tests and its three scopes. Open the disk encryption test's **Settings** page under **Tests** to set the platforms in scope and the MDM-sync window.
3. Run the connector on demand. When the run ends, the screen shows the outcome, how many devices in scope are encrypted, one row for each device in scope, and the roster's counts by status. Choose a period under **Joiners and leavers** and choose **Show**.
4. Find both checks, disk encryption and end dates, under **Evidence** and both tests in **Tests**. Take `devices.read` away from the token and run again: the screen names the missing scope and the disk encryption result is insufficient evidence.
