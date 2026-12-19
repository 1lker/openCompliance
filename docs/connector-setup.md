# Bring your own connector credentials

An Open Compliance installation owns its provider registrations, credentials, and data scopes. Start with the connector's supported operations and request access to the fewest resources and read scopes needed by the selected checks.

When the server refuses a connector's settings (a missing or malformed setting, an unreadable secret file, or the public demo), that connector stays off and everything else starts: the server and every other connector run, the startup log has one warning that names the connector and the setting at fault, never its value, and **Setup check** and `check-deployment --live` report the connector as failed with the reason. Fix the setting and recreate the application service to turn the connector on.

For two-way updates and Slack commands, follow [Task sync](task-sync.md). It uses separate write credentials and explicit mappings.

## Connect from the app

Every connector can be connected from its own page. An administrator opens the connector from **Connectors**, chooses **Connect**, and enters the account details and keys the connector's sections below name. The server:

- seals each key, token, password or private key with the [server encryption secret](self-hosting.md) and keeps it in the database; the browser never gets it back, and the form says only that one is saved;
- fills in the connector's workspace setting with the administrator's workspace;
- writes each key to a file only the app's own user can read, under `OPEN_COMPLIANCE_CONNECTOR_RUNTIME_DIRECTORY` (by default a directory under the system temporary directory; `compose.yaml` does not pass this setting, because another directory needs its own mount), and points the connector's `_FILE` setting at it;
- loads its connectors again, without a restart. If it refuses the settings, the connector's page says why.

A setting the server's environment sets (for example in `.env` or `settings.env`) keeps that value and cannot be changed in the app. Saving keys needs the server encryption secret; the cloud installer always sets one. Connectors no longer need shared sign-in to start, on a server set up either way, and an administrator can run them by hand; [shared sign-in with OIDC and MFA](sign-in-and-access.md#shared-sign-in-with-oidc) is still recommended for the administrators who connect them. Scheduled GitHub and Google Workspace collection runs only with shared sign-in (`OPEN_COMPLIANCE_AUTH_MODE=oidc` and its settings), and `check-deployment` without `--live` reports a connector set in the server's environment as failed until then. The public demo refuses connectors. 

An administrator can also **Turn off** any connector. Its settings then read as unset, whether they were saved in the app or set in the environment, and its tests stop running until it is turned on again. Saving settings, turning a connector off and turning it on are recorded in **Activity**.

The rest of this guide sets connectors up on the server instead, which suits servers managed as code.

## First result from a clean install

Each path below starts from a fresh clone and ends with a verified connection and a first result in the browser. It names every file you create or change: `.env` beside `compose.yaml`, which Compose reads for every command, and the secret files, kept outside the checkout: one per connector, and the server encryption secret for scheduled Google Workspace collection. Each secret file is mounted by a Compose overlay that ships with the checkout. Nothing else is edited. Run every command from the checkout with the same `-p` project name and the same `-f` files.

On a server installed with the [cloud installer](../deploy/cloud/README.md#settings), put the settings in `/var/lib/opencompliance/settings.env` instead of `.env`, name each connector's overlay in `OC_CONNECTORS` there, and run `sudo opencompliance update`: the installer keeps its own Compose files and adds the overlays. The installer already has an encryption secret and its overlay: leave out the steps that create one, the `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` line and `compose.encryption-secret.yaml`, because a second secret would make the stored connector credentials unreadable.

### Before either connector

1. Set up [shared sign-in with OIDC](sign-in-and-access.md#shared-sign-in-with-oidc) and, for an address other people use, [HTTPS](self-hosting.md#run-shared-deployments-over-https). Put those settings in `.env`. Connectors also start with invitation-link sign-in, and an administrator can run them by hand. Scheduled GitHub and Google Workspace collection runs only with shared sign-in (`OPEN_COMPLIANCE_AUTH_MODE=oidc` and its settings), and `check-deployment` without `--live` reports a connector set in the server's environment as failed until then.
2. Start Open Compliance (`docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml up --build -d`), link your identity as an operator of the `default` workspace with `link-oidc-identity`, and sign in.
3. Add at least one system to **Program scope**: every repository you collect is mapped to a scope entry.
4. Open **Connectors**. GitHub and Google Workspace both read **Not connected**.

### First GitHub check

1. Open **GitHub** and choose **Create GitHub App**. Follow [Create the GitHub App in one step](#create-the-github-app-in-one-step): GitHub returns to the screen, which shows the App ID and the private key once.
2. Save the key on the host outside the checkout, for example `/secure/open-compliance/github-app.pem`, owned by UID 10001 (the app container's user) with mode `0400`.
3. Install the App on the repositories in scope and note the installation ID from the installation's address ([Install the App and set the connection](#install-the-app-and-set-the-connection), step 1).
4. Add to `.env`:

   ```sh
   OPEN_COMPLIANCE_GITHUB_WORKSPACE=default
   OPEN_COMPLIANCE_GITHUB_APP_ID=<App ID>
   OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID=<installation ID>
   OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE=/secure/open-compliance/github-app.pem
   ```

   `OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE` is the host path here: `deploy/compose/github.yaml` mounts the file read-only as a Compose secret and points the app at its container path.
5. Check the settings, then recreate the app with the overlay. The check reports `github: configured`.

   ```sh
   docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
     -f deploy/compose/github.yaml run --rm --no-deps app check-deployment
   docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
     -f deploy/compose/github.yaml up -d
   ```

6. **GitHub** now reads **Connected · Not checked yet**. Choose **Verify repositories**, then select each repository in scope with its scope entry ([Select repositories](#select-repositories)). Every selected repository is listed as reachable, and GitHub reads **Connected · Verified**.
7. On **GitHub**, choose **Run tests**. Each repository row shows its results; **View tests** on the row opens them, and **Open check** there opens the recorded check. The same checks are listed under **Tests**.

### First Google Workspace run

1. Create the Google Cloud project, the OAuth audience with the nine read-only scopes and the **Web application** client, as [Google Workspace setup](#google-workspace-setup) steps 1 to 3 say.
2. Save only the client secret value on the host outside the checkout, for example `/secure/open-compliance/google-client-secret`, readable by UID 10001.
3. For scheduled collection, save the server encryption secret on the host outside the checkout, for example `openssl rand -base64 32 > /secure/open-compliance/encryption-secret`, readable by UID 10001 ([handoff signing](offline-verification.md#verify-an-audit-handoff-package-offline) says what it protects). Without it each collection needs an operator to approve access in Google.
4. Add to `.env`:

   ```sh
   OPEN_COMPLIANCE_GOOGLE_WORKSPACE=default
   OPEN_COMPLIANCE_GOOGLE_CUSTOMER=<customer ID>
   OPEN_COMPLIANCE_GOOGLE_CLIENT_ID=<client ID>
   OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE=/secure/open-compliance/google-client-secret
   OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE=/secure/open-compliance/encryption-secret
   ```

   Leave out the last line without scheduled collection. Both `_FILE` settings are host paths here: `deploy/compose/google-workspace.yaml` mounts the client secret and `compose.encryption-secret.yaml` the encryption secret, read-only as Compose secrets, and point the app at their container paths.
5. Check the settings, then recreate the app with the overlays (leave out `compose.encryption-secret.yaml` without scheduled collection). The check reports `googleWorkspace: configured`. Add `deploy/compose/github.yaml` too when you use both connectors.

   ```sh
   docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
     -f deploy/compose/google-workspace.yaml -f compose.encryption-secret.yaml run --rm --no-deps app check-deployment
   docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
     -f deploy/compose/google-workspace.yaml -f compose.encryption-secret.yaml up -d
   ```

6. **Google Workspace** now reads **Connected · Not checked yet**. Choose **Connect Google Workspace**, then **Continue to Google**, and approve the read-only scopes in Google as a super admin. Google returns you to an Open Compliance page, **Finish connecting Google Workspace**, with one button, **Collect administrator evidence**: choose it, and the browser comes back to **Google Workspace** with the run.
7. The first run lists every administrator it found under **Administrator roster**. None is confirmed yet, so the run is incomplete: the screen reads **Connected · Last run incomplete**, and **Last complete run** reads **None yet**. Confirm or exclude each administrator ([Administrator roster](#administrator-roster)), then choose **Run again**. Waiting for a scheduled run needs **Enable schedule** first: the schedule starts disabled, and **Google Workspace** offers **Enable schedule** when the encryption secret from steps 3 to 5 is set.
8. That run is complete: the screen reads **Connected · Verified** with its time and shows the run with its coverage and outcome. **Open check** opens the run's check, which is also listed under **Tests**.

If the first run reads **Needs attention · A permission is missing** although every scope under **Access** reads **Granted**, Google refused the reads for another reason: the Admin SDK API, the Cloud Identity API, the Chrome Policy API or the Chrome Management API is not enabled in the Google Cloud project that holds the OAuth client, or the account that gave the consent is not a super admin. The server log names each refused read with Google's reason, such as `SERVICE_DISABLED` or `accessNotConfigured` (`sudo opencompliance logs app` on an installed server). Enable the APIs or consent again as a super admin, then choose **Run again**.

### Connection states

GitHub, Google Workspace and **Connectors** name a connection's state with the same words. The status comes first; the phrase after it says which state it is.

| State | Shown as | When |
| --- | --- | --- |
| Disabled | **Not connected** | The server has no settings for the connector in this workspace, or an operator disconnected it on **Connectors** |
| Configured | **Connected · Not checked yet** | The settings are present and no validation or run has reached the provider yet |
| Verified | **Connected · Verified**, with the time of the last complete run | The latest verification or run reached the provider |
| Revoked or failing | **Needs attention**, with the reason category | The latest attempt was refused or could not read the provider: **Access refused or revoked**, **Credentials refused**, **Source unreachable**, **Rate limited**, **Incomplete listing**, or the secret problem |

Only these attempts set the state: for GitHub, each scheduled run, and **Verify connection**, **Verify repositories**, **Run tests**, **Record pull request** and **Collect window** on **GitHub**; for Google Workspace, each collection, from **Run now**, **Run again** or the schedule.

After you remove the GitHub App installation, the next verification or scheduled run reads **Needs attention · Access refused or revoked**: GitHub refuses a token for a removed installation as it refuses a missing permission. After you remove Open Compliance's access in the Google account, the next scheduled collection reads the same, because Google refuses the stored grant; **Reconnect** asks Google for access again, so it does not try the stored grant. Earlier runs, checks and their exports stay readable.

A verification or run that reached only part of the provider reads **Needs attention** with what stopped the rest, for example **A permission is missing** when a selected repository is outside the App's installation or Google refused one administrator listing. A test whose own permission or scope is missing records insufficient evidence that names that permission or scope in its result, and the connection state stays as it was ([GitHub](#repository-and-organization-settings-tests), [Google Workspace](#tests-over-every-user-and-the-enforcement-policy)).

### Connector response size limit

Set `OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES` to a whole number of bytes greater than zero to cap how much of any connector HTTP response body the server will read (including OIDC discovery and token responses).

- **Unset (default):** Nothing changes. Connector readers that already enforce a built-in size limit keep that limit, and readers without a built-in limit stay uncapped.
- **Set:** Applies to every HTTP connector reader and replaces any built-in reader limit with the configured byte count. An invalid value (`0`, negative, non-numeric, or whitespace-padded) stops the server at startup.
- **Over the limit:** The server stops reading that response, ends that read as incomplete (`insufficient_evidence`, `source_unavailable`) with a reason stating that the response was larger than the deployment allows, and continues the remaining reads in the run. Never recorded as a pass.

## GitHub App setup

Create a GitHub App for the installation [from its manifest](#create-the-github-app-in-one-step) or [by hand](#create-the-github-app-by-hand), with read-only permissions only, and install it on the repositories in scope. Configure the app with the workspace, numeric App ID, numeric installation ID, and one server-side private key source, then [select the repositories it collects](#select-repositories) in the app.

### Connect GitHub step by step

GitHub connects through a private, read-only GitHub App that Open Compliance creates for you. You need to be an owner of the GitHub organization (or use your personal account). This takes about five minutes.

1. Open **Connectors** > **GitHub** and choose **Create GitHub App**.
2. Enter your organization's login, the part after `github.com/` (leave it empty for a personal account), and a name for the App. App names are unique on GitHub, so add your company name, such as `Acme Open Compliance`. Choose **Continue to GitHub**.
3. On GitHub, check the read-only permissions and choose **Create GitHub App**. GitHub sends you back with the App ID and private key.
4. Choose **Save to the connection**. The key is encrypted on the server and never shown again.
5. Choose **Install the App**. On GitHub, [select the organization or personal account](https://docs.github.com/en/apps/using-github-apps/installing-your-own-github-app), choose **Only select repositories**, pick the repositories in scope under **Select repositories** and choose **Install**.
6. GitHub [returns you to the connection](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/about-the-setup-url). A single installation connects automatically. If prompted, choose **I installed it, connect**.
7. Only if several installations are found, choose **Connect GitHub**, enter the **Installation ID** for this workspace and choose **Save and connect**. To find the ID, [open **Configure** for the installed App](https://docs.github.com/en/apps/using-github-apps/reviewing-and-modifying-installed-github-apps) and copy the number at the end of its installation page address.
8. Choose **Verify repositories**, then select each repository with its **Program scope** entry, or mark it out of scope with a reason ([Select repositories](#select-repositories)). Add a system to **Program scope** first if you have none.
9. Choose **Run tests**. Connected looks like this: GitHub reads **Connected · Verified**, and each repository row shows its results.

| What you see | What to do |
| --- | --- |
| A test names a missing permission | An organization owner accepts the App's new permissions on the installation page ([Install the App and set the connection](#install-the-app-and-set-the-connection), step 3). |
| A repository is not listed | Add it to the installation: organization **Settings** > **GitHub Apps** > **Configure** beside the App. |
| The App name is taken | Choose another name in step 2. |

To create the App by hand or set it on the server, follow the sections below.

### Create the GitHub App in one step

[`deploy/github/app-manifest.json`](../deploy/github/app-manifest.json) describes the App: the read-only permissions below, no webhook and no events, private to its owner. GitHub creates an App from it in one step. [Registering a GitHub App from a manifest](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest)

1. Start Open Compliance and open **GitHub** in **Connectors** as a workspace operator. Before the App is configured the screen says the connection is not set up and offers **Create GitHub App**.
2. Choose **Create GitHub App**, enter the organization's login (as in `github.com/<organization>`; leave it empty for a personal account) and a [unique App name of at most 34 characters](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app). **Continue to GitHub** posts the manifest to GitHub with this installation's address as its return address.
3. On GitHub, review the App and its permissions and choose **Create GitHub App**. GitHub returns to the GitHub connection screen with a one-time code, valid for an hour. The server exchanges it with `POST /api/connectors/github/app-manifest/conversions` and shows the App ID and private key once. Open Compliance does not store or log the key.
4. Choose **Save to the connection**. The App ID and private key go into this workspace's GitHub connection, where the server keeps the key encrypted (this needs the server's encryption secret). Then choose **Install the App**, install it on the repositories in scope, and return to the GitHub screen. A single installation connects automatically. Only enter the installation ID if prompted.
5. To set GitHub on the server instead, download the key and save it on the server as a file readable only by the app. Set `OPEN_COMPLIANCE_GITHUB_APP_ID` to the App ID and `OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE` to the file's path. With Docker Compose and `deploy/compose/github.yaml`, that is the host path in `.env`, outside the checkout (for example `/secure/open-compliance/github-app.pem`): the overlay mounts the file at `/run/secrets/github_app_private_key` and points the app there, as in [First GitHub check](#first-github-check).

The manifest flow needs the browser and GitHub; the server only makes the code exchange. Without the screen, open the manifest file, replace `compliance.example.com` with the installation's public address, and follow GitHub's manifest steps.

### Create the GitHub App by hand

In GitHub, open **Settings**, **Developer settings**, **GitHub Apps**, **New GitHub App** (for an organization: the organization's **Settings**, **Developer settings**, **GitHub Apps**). Turn **Webhook** off, keep the App private, grant exactly these permissions and generate a private key.

| Permission | Access | Used by |
| --- | --- | --- |
| Repository: Metadata | Read-only | Every GitHub test; GitHub grants it to every App |
| Repository: Pull requests | Read-only | Change approval |
| Repository: Administration | Read-only | Default branch protected, Approving review required, New commits need new approval, Force push and deletion blocked, Status checks required, Code owner review required, Dependabot alerts on, Code scanning on (reads whether code scanning default setup is configured), Secret scanning and push protection on (falls back to the repository configuration); the alert tests below (read whether Dependabot alerts, code scanning and secret scanning are on) |
| Repository: Contents | Read-only | Code owner review required (reads whether a CODEOWNERS file exists) |
| Repository: Code scanning alerts | Read-only | Code scanning on (lists whether the default branch has code scanning analyses); Critical and high code scanning alerts fixed in time (lists the open code scanning alerts of the default branch) |
| Repository: Dependabot alerts | Read-only | Critical Dependabot alerts fixed in time, High Dependabot alerts fixed in time, Medium and low Dependabot alerts fixed in time (list the open Dependabot alerts) |
| Repository: Secret scanning alerts | Read-only | Secret scanning alerts resolved in time (lists the open secret scanning alerts with the secrets hidden; only each alert's number, opening time, secret type and validity are kept, never the secret) |
| Repository: Issues | Read-only | Security issues resolved in time (lists open and recently closed issues carrying the operator's security label; pull requests, issue bodies and comments are skipped) |
| Organization: Administration | Read-only | Organization requires two-factor authentication; Default code security configuration applied (reads the organization's default code security configurations and repository attachment status) |
| Organization: Members | Read-only | Members use two-factor authentication, Outside collaborators use two-factor authentication (list the members and outside collaborators, filtered by two-factor authentication); Organization owners approved (lists members with the admin role); Organization accounts linked to current people (lists members, outside collaborators and pending invitations) |

For an existing App, have an organization owner accept **Members** (`members`) and the repository permissions **Dependabot alerts** (`vulnerability_alerts`), **Code scanning alerts** (`security_events`), **Secret scanning alerts** (`secret_scanning_alerts`) and **Issues** (`issues`) as read-only. The table above explains what each permission allows the connector to collect.

For private organization repositories, code scanning and secret scanning depend on [GitHub Code Security and GitHub Secret Protection respectively, available on Team and Enterprise](https://docs.github.com/en/get-started/learning-about-github/about-github-advanced-security).

No permission is write, and no other permission is requested. A test whose permission the installation has not accepted records insufficient evidence that names the permission, never a failure. One exception: Code owner review required fails when no CODEOWNERS file exists, even if review settings could not be read, because without the file code owner review cannot apply.

### Install the App and set the connection

1. Open the App's page on GitHub (`https://github.com/apps/<app>`), choose **Install**, pick the organization or personal account and **Only select repositories**, and select the repositories in scope. The installation's address ends with its numeric ID (`.../settings/installations/<id>`).
2. Set `OPEN_COMPLIANCE_GITHUB_WORKSPACE`, `OPEN_COMPLIANCE_GITHUB_APP_ID`, `OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID` and `OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE` as in the table below, and recreate the application service. With Docker Compose, add `deploy/compose/github.yaml`: it mounts the key file named by `OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE` on the host read-only as a Compose secret, as in [First GitHub check](#first-github-check).
3. When an upgrade adds a test that needs a permission your App does not have, update your own App, then its installation. Upgrading Open Compliance does not change the App on GitHub:
   1. In the App's settings on GitHub (**Settings**, **Developer settings**, **GitHub Apps**, **Edit** beside the App), open **Permissions & events**, set each new permission in the table above to **Read-only**, and choose **Save changes**.
   2. GitHub then asks every account the App is installed on to approve the new permissions, and emails its owners. An organization owner accepts the request on the installation's page (the organization's **Settings**, **GitHub Apps**, **Configure** beside the App). The new permissions apply only once accepted.

   Until both steps are done those tests show insufficient evidence, and the GitHub connection screen names each permission with **Open GitHub**, which opens the installation's page.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_GITHUB_WORKSPACE` | The workspace authorized to collect the repository |
| `OPEN_COMPLIANCE_GITHUB_REPOSITORY` | Optional, read only when upgrading a deployment that collected one repository; see [Upgrade from one configured repository](#upgrade-from-one-configured-repository) |
| `OPEN_COMPLIANCE_GITHUB_APP_ID` | The numeric GitHub App ID |
| `OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID` | The numeric installation ID of the GitHub App installation |
| `OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY` or `OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE` | The server-only private key or a mounted file containing it |

Recreate the application service after changing its connection settings. Sign in as a workspace operator and open the GitHub connection from the evidence workspace. Enter one merged pull request number to collect its review and dismissal records. The installation token is scoped to read-only access for that repository. The app retains normalized evidence and reports incomplete source coverage as Insufficient evidence. [Register a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app) · [GitHub App installation tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)

The check compares the commit reviewed by an independent actor with the final head GitHub reports for the merged pull request. It accounts for later review decisions and dismissals. Approval from an older commit cannot satisfy it. [GitHub pull requests](https://docs.github.com/en/rest/pulls/pulls#get-a-pull-request) · [GitHub review records](https://docs.github.com/en/rest/pulls/reviews#list-reviews-for-a-pull-request)

### Select repositories

Every repository the installation reaches needs a decision: selected and mapped to a Program scope entry, or out of scope with a reason. Each decision records the operator, the time and an Activity entry. A signed-in operator sends a same-origin `POST /api/connectors/github/repositories/verify` with their `workspaceId` and `memberId` to list the installation's repositories, then `POST /api/connectors/github/repositories/decisions` with a list of `{repositoryId, decision, scopeEntryId}` or `{repositoryId, decision: "out_of_scope", reason}` items. Only a repository the last verification listed can be selected, and only with an active scope entry of the same workspace. `GET /api/connectors/github/repositories` reads every repository with its decision, coverage, last window and health, and the roll-up **N of M selected repositories complete**, without contacting GitHub.

A repository is identified by GitHub's immutable numeric ID. A rename or transfer keeps its decision, checkpoint, windows and checks, shows the current `owner/name` and keeps the earlier names in its history. The **Not covered** list names every repository the installation reaches that has no decision, and every selected repository that is no longer accessible, has no scope entry yet or one that is no longer in scope, or was renamed, transferred or archived since it was decided. A selected repository on the Not covered list shows its coverage as **Not covered** and does not count as complete in the roll-up, though it stays selected; its collection, checkpoint, last window and recorded evidence carry on unchanged. One the App can no longer reach also shows its health as revoked.

Each scheduled job collects every selected repository in turn, each from its own checkpoint, with its own window, health and run history. A failure in one repository never stops the others. For a selected repository that is not on the Not covered list, coverage and the roll-up come from its latest scheduled run; a manual window shows as its last window and never changes coverage. A repository marked out of scope while a job runs gets no further window from that job. The installation token of each collection names only that selected repository by ID (`repository_ids`) with read-only Pull requests and Metadata permissions; listing the installation uses a Metadata-only token. The audit handoff carries the roll-up and the per-repository list. [GitHub installation tokens](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app) · [Installation repositories](https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation)

### Repository and organization settings tests

Every scheduled job, after collecting pull requests, also runs the settings tests once for each selected repository and once for the organization the App is installed on, and **Run tests** on the GitHub connection screen runs them now (`POST /api/connectors/github/tests/run`). Each result is a check through the shared connector record, with its own coverage, mapped to starter controls through the starter library. `GET /api/connectors/github/tests` reads the latest result of each test per repository and for the organization, and the permissions to accept, without contacting GitHub.

| Test | Passes when | Starter controls |
| --- | --- | --- |
| Default branch protected | GitHub returns branch protection for the default branch, or an active rule from a repository or organization ruleset applies to it | Change approval |
| Approving review required | The highest required approving review count of classic protection and the active pull request rules is at least 1 | Change approval, Separation of duties |
| New commits need new approval | Stale approvals are dismissed, or the last push needs approval, in any applicable source | Change approval |
| Force push and deletion blocked | Force pushes and deletion are each blocked by at least one applicable source | Change approval |
| Status checks required | Classic protection or an active rule requires at least one status check | Change approval |
| Code owner review required | Code owner review is required and a CODEOWNERS file exists in `.github/`, the root or `docs/` | Change approval, Separation of duties |
| Dependabot alerts on | GitHub reports Dependabot alerts as enabled | Vulnerability management |
| Secret scanning and push protection on | Both are enabled, read from the repository or the code security configuration GitHub has applied to it | Data leakage prevention |
| Organization requires two-factor authentication | The organization reports two-factor authentication as required (REST, confirmed by GraphQL when REST leaves it empty), read only with Organization administration accepted | Authentication standard |
| Code scanning on | Code scanning default setup is configured or, when it is not, at least one code scanning analysis of the default branch exists, as advanced setup uploads them | Vulnerability management, Security testing |
| Members use two-factor authentication | GitHub's member listings filtered by `2fa_disabled` and by `2fa_insecure` are both empty, with every listing read through all its pages | Authentication standard |
| Outside collaborators use two-factor authentication | The same for the organization's outside collaborators | Authentication standard |
| Critical Dependabot alerts fixed in time | Dependabot alerts are on, every open alert was listed, and no critical alert is open longer than the days set (**Days to fix a critical alert**); fails when one is, and is insufficient evidence while critical alerts are open and the days are not set | Vulnerability management |
| High Dependabot alerts fixed in time | The same for high severity alerts and **Days to fix a high alert** | Vulnerability management |
| Medium and low Dependabot alerts fixed in time | The same for medium alerts with **Days to fix a medium alert** and low alerts with **Days to fix a low alert**, each severity judged with its own days | Vulnerability management |
| Critical and high code scanning alerts fixed in time | Code scanning runs, every open alert of the default branch was listed, and no alert of critical security severity is open longer than **Days to fix a critical alert** and none of high security severity longer than **Days to fix a high alert**; fails when one is, and is insufficient evidence while alerts of a severity are open and its days are not set | Vulnerability management, Security testing |
| Secret scanning alerts resolved in time | Secret scanning is on, every open alert was listed, and no alert is open longer than the days set (**Days to resolve a secret alert**); fails when one is, and is insufficient evidence while alerts are open and the days are not set | Authentication standard, Vulnerability management |
| Public repositories approved | The repository is private or internal, or it is public and on **Approved public repositories**; fails when a public repository is not on the list, set or confirmed none, and is insufficient evidence while it is public and the list is not set | Source code access, Data leakage prevention |
| Security issues resolved in time | Issues is enabled, open and in-window closed issues carrying the operator's security label were listed, none stayed open longer than **Days to resolve a security issue**, and either at least one matching issue exists or the repository is confirmed to track security issues with that label | Vulnerability management, Corrective action |
| Organization owners approved | Every organization member with the owner (`admin`) role is on **Approved organization owners**; insufficient evidence while the list is unset or if GitHub returns no owners | Privileged access |
| Organization accounts linked to current people | Every organization member, outside collaborator and pending invitation matches a current person on the complete HR people roster (or a leaver within **Leaver grace days**) or is on **Approved service accounts** | Leavers and movers, Access requests |
| Default code security configuration applied | Both repository classes (`public` and `private_and_internal`) have default code security configurations enabling every feature in **Required code security features**, and every selected repository is attached to or enforced under a configuration that enables those features | Configuration management, Vulnerability management, Security testing, Data leakage prevention |

Each test fails only when every source it needs was read and none shows the setting on. A source the App cannot read (a permission not accepted, a rate limit, a page that did not arrive, a value GitHub hides from Apps) is insufficient evidence with its coverage reason, never a pass or a failure. Rulesets in evaluate or disabled mode do not count, because GitHub's rules for a branch list only active ones. Each repository token names only that repository by ID with the read permissions above that the installation has accepted.

The two-factor tests of members and outside collaborators list each kind three times: unfiltered, then with each filter. GitHub documents the filters for organization owners and names no App permission for them, so a filter GitHub refuses, a filtered listing that returns every account of the unfiltered one (a filter it ignored cannot be told from a real answer), or one that names an account the unfiltered listing did not (the organization changed while it was read) is insufficient evidence, never a pass, and names no account. A failure names each account the filters returned, by login and ID, as many as the recorded check can hold within its export size; it counts the rest. Code scanning on reads default setup with Administration and the analyses with Code scanning alerts; either can demonstrate scanning, but a disabled feature or plan restriction takes precedence over an older analysis. With neither configured default setup nor an analysis, the result is insufficient evidence. Code scanning on private and internal repositories needs GitHub Code Security; where GitHub does not show code scanning, the test is insufficient evidence, never a failure. [Organization members](https://docs.github.com/en/rest/orgs/members#list-organization-members) · [Outside collaborators](https://docs.github.com/en/rest/orgs/outside-collaborators#list-outside-collaborators-for-an-organization) · [Code scanning](https://docs.github.com/en/rest/code-scanning/code-scanning)

The alert tests list each selected repository's open Dependabot, code scanning and secret scanning alerts through every page and age each alert from when GitHub opened it to the end of the run. The days each test allows are set on its page and have no default: while they are not set, open alerts of the judged severity leave the result insufficient and name the setting, and with none open the test passes. A feature that is off, a listing that did not arrive in full or a permission the App has not been granted is insufficient evidence, never a pass; an alert open longer than its days fails even when whether the feature is on could not be read. Code scanning alerts are listed for the default branch. Where GitHub documents a refusal as the feature's state rather than a permission, the result is insufficient evidence with the source unavailable and says what GitHub answered: 404 on secret scanning alerts (the repository is public, or secret scanning is disabled), and 403 (GitHub Advanced Security is not enabled) or 404 on code scanning alerts. Each listing has its own time limit, so a slow listing leaves only its own tests insufficient. A result names each alert open longer than its days, or each open alert while the days are not set, with its number, opening time and metadata (severity, package, ecosystem and advisory ids for Dependabot; security severity, rule and tool for code scanning; secret type and validity for secret scanning, never the secret), as many as the recorded check can hold within its export size; it counts the rest. Public repositories approved reads each repository's visibility and its current `owner/name` with Metadata and judges a public repository against the approved public repositories set on its page, which have no default: a repository that is not public passes, and a public one is insufficient evidence while the list is not set. A visibility other than `public`, `private` or `internal`, or one GitHub's `private` flag contradicts, is insufficient evidence. [Dependabot alerts](https://docs.github.com/en/rest/dependabot/alerts) · [Code scanning alerts](https://docs.github.com/en/rest/code-scanning/code-scanning) · [Secret scanning alerts](https://docs.github.com/en/rest/secret-scanning/secret-scanning)

Security issues resolved in time lists each selected repository's open issues and recently closed issues (since the lookback window start) carrying the operator's security label with Issues (read), skips pull requests, and never stores issue bodies or comments. If Issues is disabled for the repository (`has_issues: false` or HTTP 410), the `issues` permission has not been accepted, any required setting is unset, or zero matching issues exist in the window without confirming that the repository tracks security issues with that label, the result is insufficient evidence rather than passed. Organization owners approved compares organization members with `role=admin` (read with Members) against the operator's approved owner list; an empty owner listing or unset list reads insufficient evidence. Organization accounts linked to current people joins every organization member, outside collaborator and pending invitation against the latest complete HR people roster (`hr_roster`) using the operator's login-to-work-email links, approved service accounts and leaver grace days; without a complete non-empty roster it reads insufficient evidence and says why. Default code security configuration applied reads the organization's default code security configurations, configurations list and repository attachment statuses with Organization administration (read), checking that both `public` and `private_and_internal` repository classes have defaults enabling every operator-required scanning feature and that every selected repository's applied (`attached`, `enforced`, or `enterprise_enforced`) configuration also enables every required feature; a repository still `attaching` or `updating`, with an omitted required feature, or referencing an unresolvable configuration reads insufficient evidence. [List repository issues](https://docs.github.com/en/rest/issues/issues#list-repository-issues) · [Code security configurations](https://docs.github.com/en/rest/code-security/configurations)

Every organization result records the installation it was read through. Connector coverage, **Tests** and the GitHub connection screen use only the results read through the installation the connection uses now, even when another installation reads the same organization: after `OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID` changes to an installation on another account, the earlier account's results stay recorded but do not count and are not shown, until the organization tests run through the new installation. An installation on a personal account never runs them, so the organization tests show as not run. Organization results recorded before this release carry no installation, so they stay recorded but do not count; the next run records results that do. A test's history under **Tests** lists every run, the earlier accounts' included. A reviewer whose engagement selects an organization check keeps that test on **Tests** even when another installation read it, with no current result and the selected check in its history.

#### Check it works

1. On **GitHub**, choose **Verify repositories**: every selected repository is reachable. Select the repositories in scope, then choose **Run tests** under **Repository settings tests**.
2. Each repository row shows its results; **View tests** lists every test with its result, and **Open check** opens the recorded check with its observations. The organization's tests appear under **Organization tests**. If a permission is missing, the screen names it with **Open GitHub**; accept it there and run the tests again. The results also appear in **Tests** and in the starter controls they support.

### Upgrade from one configured repository

A deployment that set `OPEN_COMPLIANCE_GITHUB_REPOSITORY` keeps collecting with no manual step. Its first verification, or its next scheduled job when the schedule names that repository, resolves the name to the repository's ID and selects it, recorded as done at upgrade rather than by a member. Its windows, checkpoints and evidence stay attached. After that the variable is no longer read for collection: once any repository is decided, manual capture, date windows and the schedule refuse to fall back to it (`409 connector_repository_not_selected`) until a repository is selected; map the repository to a scope entry and decide the other repositories the installation reaches. A deployment without the variable starts with nothing selected.

### Verify repository access

A signed-in operator can send a same-origin `POST /api/connectors/github/verify` with their `workspaceId` and `memberId`. The app requests read-only Pull requests and Metadata permissions, then uses the token to confirm the configured repository is the only accessible repository in its scope. The response reports reachability separately from recorded collection coverage. The coverage includes the last complete checkpoint and the most recent recorded window, which can be incomplete. A scope with no recorded attempts returns an empty history. The request saves the repository identity for the newest successful probe in the configured scope after rechecking the operator. If probes overlap, the order they began determines which successful identity is retained. It leaves evidence and collection checkpoints in place. [GitHub installation tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app) · [Installation repositories](https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation)

### Read recorded coverage

Operators can use `GET /api/connectors/github/coverage` to read recorded coverage for the configured scope without contacting GitHub. The view shows the last successful verification time, the exclusive end of the last complete collection, and the latest stored window. A complete window includes its stored pull request capture count, which may be zero. A partial window reports no count and leaves the complete checkpoint in place. A configured scope without a saved verification displays as unverified.

An enabled schedule for the matching installation and immutable repository provides a cadence. Coverage becomes stale when the checkpoint is older than that interval at the database UTC time. Without a matching enabled schedule, the view shows recorded coverage without classifying its freshness. Verify reports live reachability separately from the saved coverage and rule outcomes.

### Collect a date window

On **GitHub**, collect pull requests merged from the inclusive UTC start up to the exclusive UTC end. Choose a past cutoff. After the first complete window, start each new window at the reported checkpoint. An empty but complete window advances the checkpoint. After confirming the repository identity, repeating a completed window returns its recorded count and the current checkpoint without listing pull requests again.

The collector verifies the selected repository against the installation’s accessible repositories, pages through closed pull requests, and confirms the listing after retrieving reviews and dismissal events. Missing required facts, such as the final commit SHA, leave the checkpoint in place and are reported separately from the approval result. New captures retain their immutable repository identity across name changes. If more than 50 pull requests match, use a shorter window. GitHub's pull request listing has no time filter and always starts at the most recent update, so the collector reads closed pull requests updated since the window's start, newest first, and reads that listing a second time to confirm it. GitHub does not document the time it sorts that listing by, and the listing does not follow the update times it reports: on busy repositories a pull request appears among those updated around its merge or close while it reports a later update. Completeness therefore rests on a weaker rule: no pull request merged, or closed without a merge, after the reported update of a pull request listed before it. It was checked on 4 December 2026 against four busy public repositories (the 600 most recently updated closed pull requests of each, one pass), with no exception in 718,800 ordered pairs. While that rule holds, every pull request listed after one updated before the window's start merged or closed before that start, so the collector stops at the first page that ends with such a pull request. The collector checks the rule on every row it reads, in both passes, and refuses a listing that breaks it as `source_coverage_incomplete`; the server log names the two pull requests and the checkpoint stays in place. The pull requests after the stop are not read, so for them the rule is assumed. The collector uses GitHub's GraphQL listing, which returns only the fields a window needs, and reads each pull request's reviews and dismissal events to their last page. Both listing passes and every capture of one window must finish within its 90-second capture timeout. Measured against GitHub in December 2026, a listing page of 100 took about 0.7 seconds and one pull request capture about 1 second, so a window reaches back about 29 pages (about 2,900 pull requests updated since its start) when it holds 50 merged pull requests, and about 63 pages when it holds none. Past that, or when one pull request has more reviews or dismissal events than the timeout allows, the attempt ends with `source_timeout`: the checkpoint stays in place, a scheduled run records that reason and collection shows **Behind**. This does not clear on its own, because the pull requests updated since the checkpoint only grow in number. [GitHub installation repositories](https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation) · [GitHub GraphQL pull requests](https://docs.github.com/en/graphql/reference/repos#repository) · [GitHub GraphQL pagination](https://docs.github.com/en/graphql/guides/using-pagination-in-the-graphql-api) · [GitHub GraphQL rate limits](https://docs.github.com/en/graphql/overview/rate-limits-and-query-limits-for-the-graphql-api) · [GitHub REST pagination](https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api)

### Schedule the change approval check

In the workspace overview, open **Scheduled checks** as an operator. Enable the connected repository and choose an interval of 1–168 hours. The schedule uses UTC and records the rule version, observation time, coverage, result, and evidence links for each completed delivery. An unavailable source appears in the run history as insufficient evidence and leaves the last complete checkpoint in place.

The app resumes persisted work after a restart and records each due run once. Settings changes are audited. Save the schedule again after changing the GitHub App installation or repository so the app can verify the new scope.

#### Catch up after an outage or a busy week

A scheduled run collects from the last complete checkpoint up to its due time. When GitHub reports more than 50 merged pull requests in that window, the run ends a part just before the 51st merged pull request, counted from the window's start, and records each complete part, so the checkpoint advances window by window without an operator. Each part costs the listing that found too many plus its own two. A part that still exceeds the limit at the smallest window stays incomplete, records insufficient evidence and names the pull request limit as its reason. Pull requests updated after a window, such as comments or labels on old pull requests, lengthen its listing, which reads back to the window's own start within the limit described in [Collect a date window](#collect-a-date-window). A listing that stops before that start, for example when GitHub stops answering or the attempt runs out of time, leaves the checkpoint in place and records insufficient evidence.

When GitHub rate limits a run, the run waits the time GitHub names in `retry-after` or `x-ratelimit-reset`, or `OPEN_COMPLIANCE_COLLECTION_BACKOFF_MIN_SECONDS` when GitHub names none, if that wait is at most `OPEN_COMPLIANCE_COLLECTION_BACKOFF_MAX_SECONDS` and the wait and one more attempt fit inside the rest of the run's 180-second lease. A longer wait ends the run as incomplete, and the next run starts at the first poll after the wait instead of a whole interval later, never before the wait has passed, also when the schedule is behind; the following interval counts from that run. A run that reaches its time budget after collecting part of its window continues at the next poll.

The schedule view and the workspace overview show whether collection is current: **Current** while the last complete checkpoint is within one schedule interval of the database UTC time, **Behind** with the time since that checkpoint otherwise, together with the reason of the latest incomplete run. A disabled schedule shows no coverage state, and the overview shows it as unscheduled. When the configured number of consecutive runs are incomplete, the app records one collection alert for that streak in `collection_alerts`, where notification delivery reads it.

| Setting | Default | Meaning |
| --- | --- | --- |
| `OPEN_COMPLIANCE_COLLECTION_SMALLEST_WINDOW_SECONDS` | `1`, GitHub's merge-time resolution | Shortest part a refused window is cut down to, in whole seconds (at least 1); the rest of the window after a cut may be shorter |
| `OPEN_COMPLIANCE_COLLECTION_BACKOFF_MIN_SECONDS` | `60`, GitHub's wait when a rate-limited response names none | Wait after a rate-limited response that names no wait |
| `OPEN_COMPLIANCE_COLLECTION_BACKOFF_MAX_SECONDS` | `60`, the 180-second lease less one 120-second attempt | Longest rate-limit wait slept inside one run; a longer wait ends the run |
| `OPEN_COMPLIANCE_COLLECTION_INCOMPLETE_RUNS_ALERT` | `1`, the first incomplete run of a streak | Consecutive incomplete runs that record a collection alert (at least 1) |

The app refuses to start when one of these is not a whole number in its range.

If a run exceeds the pull request limit, choose **Backfill a shorter window** from its history entry. Use the recorded UTC start or the current checkpoint and choose an earlier UTC cutoff. A complete backfill advances the checkpoint for the next scheduled run while preserving the original result. Run `scripts/test-scheduled-checks.sh` to exercise scheduling, identity changes, scoped capture windows, and source failures with a synthetic GitHub source and disposable PostgreSQL in Docker. The script runs only those tests, so it points `OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL`, `OPEN_COMPLIANCE_CAPTURE_POLICY_TEST_DATABASE_URL` and `OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL` at the same disposable database; `scripts/test-database.sh` gives each its own.

## Import a Prowler report

Set `OPEN_COMPLIANCE_PROWLER_WORKSPACE` to the existing workspace ID and `OPEN_COMPLIANCE_PROWLER_AWS_ACCOUNT` to its 12-digit commercial AWS account ID. Set both to enable imports for that workspace and account. Previously saved results remain readable by the workspace operators when import is disabled.

Run a verified Prowler version (`5.51.0..=5.54.0`) using your own authorized AWS configuration and request a JSON-OCSF report for this check. Prowler's recommended broad read-only AWS baseline uses the `SecurityAudit` and `ViewOnlyAccess` managed policies plus optional `prowler-additions-policy.json`, or a narrower read-only role for targeted checks; Open Compliance holds no AWS credentials and makes no AWS API calls during import. [Report format (5.54.0)](https://github.com/prowler-cloud/prowler/blob/5.54.0/docs/user-guide/cli/tutorials/reporting.mdx) · [Check source (5.54.0)](https://github.com/prowler-cloud/prowler/blob/5.54.0/prowler/providers/aws/services/s3/s3_account_level_public_access_blocks/s3_account_level_public_access_blocks.py)

```sh
prowler aws --checks s3_account_level_public_access_blocks --scan-unused-services -M json-ocsf
```

Pass `--scan-unused-services` when scanning an AWS account that has no S3 buckets; otherwise Prowler emits an empty JSON array (`[]`) when account-level Block Public Access is off, which the single-check importer rejects as missing evidence.

The control evidence endpoint accepts the original UTF-8 report text containing one result for the configured account. An operator can state whether collection was complete or partial, or leave coverage unknown. The attachment retains the scanner verdict, observation time, source SHA-256, and exact control revision. Observations older than 24 hours are labeled stale at import and remain available in history. Keep the original file separately if auditors need it. Open Compliance stores a bounded projection of the report and has no AWS credential or scanner process for this import. The reported verdict and collection claim are retained as submitted evidence, independent of control readiness or auditor disposition.

### Verify the reported result offline

Keep the authenticated attachment response from the import and the original report in a private directory. Mount them read-only in an app image that includes the verifier.

```sh
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$PWD/attachment.json,target=/attachment.json,readonly" \
  --mount "type=bind,source=$PWD/report.json,target=/report.json,readonly" \
  "$app_image" verify-prowler-evidence /attachment.json /report.json
```

Exit 0 confirms the exact report digest and the scanner-derived account, resource, timestamp, check, version and verdict. A verified report may record a failed check. Obtain the attachment response through a trusted channel to establish its origin. Operator identity, control assignment and collection completeness come from the workspace record and require separate review.

## Import full Prowler AWS scans

Alongside the single-check attachment flow above (which stays available), Open Compliance provides full-scan imports for multi-region AWS JSON-OCSF reports produced by verified Prowler versions (`5.51.0..=5.54.0`, OCSF `1.5.0`). Private evidence storage (`compose.evidence-store.yaml`) is required so exact raw report bytes are retained immutably by SHA-256 digest and verified on startup and `verify-recovery`. Operators can manage imports through the web screens — `/connectors/prowler-scans` (scan register, opened from the Prowler row on Connectors, JSON-OCSF upload drawer, and expected-scope settings drawer), `/connectors/prowler-scans/:scanId` (expected-scope assessments, filterable findings with the offline verification receipt drawer, framework tag suggestions confirmation, and raw report download), the control-level Prowler findings panel, and audit engagement Prowler evidence pinning — or directly through the API routes below.

Run Prowler under your own authorized AWS credentials and request JSON-OCSF output. Prowler's recommended broad read-only baseline for scanning an AWS account uses AWS's `SecurityAudit` and `ViewOnlyAccess` managed policies plus optional `prowler-additions-policy.json`; operators running targeted check subsets can scope Prowler's scan role more narrowly. Open Compliance itself holds no AWS credentials and makes zero AWS API calls during Prowler scan import.

Unscoped full-account Prowler JSON-OCSF reports (687 AWS checks pretty-printed with `indent=4`) can exceed the **`8 MiB` import cap** (`8,388,608` bytes). Scope scans with `--checks`, `--services`, or `--region` — or compact pretty-printed whitespace with `jq -c .` — to stay within the `8 MiB` limit:

```sh
prowler aws --services s3 iam cloudtrail --region us-east-1 eu-west-1 -M json-ocsf
# Or compact whitespace from a larger JSON-OCSF report before uploading:
jq -c . output/prowler-output-*.ocsf.json > prowler-compact.ocsf.json
```

### Configure expected AWS account and scope

Each workspace binds full Prowler scan imports to one 12-digit AWS account. If the [AWS connector](#aws-account-setup) is configured for the workspace, its account is used automatically; otherwise set the workspace's declared AWS account ID and expected scope (`expectedChecks`, `expectedRegions`, `expectedServices`, or `catalogRuleIds`) before importing:

- `GET /api/prowler-imports/settings` — read the resolved expected AWS account, account source, lock state, expected scope, and supported Prowler releases.
- `PUT /api/prowler-imports/settings` — set the declared 12-digit `awsAccountId` (locked once scans are imported) and expected checks, regions, and services.
- `GET /api/prowler-imports/catalog` — list verified Prowler AWS checks (with `regional` vs `global` scope), services, catalog rule mappings, and matched workspace controls.

Once a workspace has imported scans, their AWS account is authoritative for future imports and settings updates.

### Upload scans, read findings, and review framework tag suggestions

- `POST /api/prowler-imports` (`Content-Type: application/json`, optional `?fileName=`) — stream a raw Prowler AWS JSON-OCSF array report up to `8 MiB` (`MAX_OBJECT_BYTES`, `8,388,608` bytes; scope with `--checks`, `--services`, `--region`, or compact with `jq -c .` when unscoped reports exceed the limit). Returns `201 Created` on a new import or `200 OK` (`deduplicated: true`) on a byte-identical re-import without creating duplicate records. Secret-bearing free-text fields (`message`, `status_detail`, `resources[].data`, `remediation`, `risk_details`, `finding_info.desc`, and arbitrary `unmapped.*`) are stripped at parse time and never persisted to database tables. Unscanned expected checks, regions, services, and `(check, region)` pairs are recorded as `not_assessed` so a missing finding never reads as passing. Muted findings (`status = Suppressed` / `status_id = 3`) record `scanner_suppressed = true` and map their reported verdict by Prowler's underlying `status_code`: `FAIL` (or `MUTED`) is stored as failing until covered by an approved time-bounded Open Compliance check exception; `MANUAL` is stored as `insufficient_evidence`; and `PASS` is preserved as `pass` with scanner muting recorded for transparency.
- `GET /api/prowler-imports` and `GET /api/prowler-imports/{id}` — list scan history ordered by observation time (`observedAt`) and inspect per-scan expected-scope assessments and framework suggestion counts.
- `GET /api/prowler-imports/{id}/findings` and `GET /api/controls/{id}/prowler-findings` — inspect findings with live check-exception and observation-time supersession status (including supersession when a later scan leaves a control's expected scope `not_assessed`).
- `GET /api/prowler-imports/{id}/source` — download the exact stored original JSON-OCSF report bytes with `X-Content-SHA256` and `Content-Disposition` headers; records a `prowler_scan_source_downloaded` audit event in `access_events`.
- `GET /api/prowler-imports/{id}/framework-suggestions` and `POST /api/prowler-imports/{id}/framework-suggestions/{suggestion_id}/decision` — review SOC 2, ISO 27001, and GDPR compliance tag suggestions matched to shipped framework packs and explicitly confirm (recording a requirement mapping) or dismiss each suggestion.

### Verify a full-scan finding offline

Export a finding's `open-compliance.prowler-finding.v1` verification receipt from `GET /api/prowler-imports/{id}/findings/{finding_id}/verification` alongside the stored report from `GET /api/prowler-imports/{id}/source`, then run the same offline CLI command with no database or network access:

```sh
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$PWD/receipt.json,target=/receipt.json,readonly" \
  --mount "type=bind,source=$PWD/report.ocsf.json,target=/report.ocsf.json,readonly" \
  "$app_image" verify-prowler-evidence /receipt.json /report.ocsf.json
```

Exit 0 confirms the exact SHA-256 digest of the report, scanner and OCSF versions, AWS account, finding index and attested fields, and deterministic check ID.

## AWS account setup

The AWS connector reads one AWS account through a read-only IAM role and records each AWS test as a check: account-level S3 Block Public Access, no public general purpose S3 buckets, CloudTrail logging in every selected Region, root user MFA, no root access keys, the IAM password policy, GuardDuty, EBS encryption by default, IAM Access Analyzer, the AWS Config recorder, Security Hub, MFA for IAM users with a console password, MFA for IAM administrators, no custom policy that grants full administrator access, no remote administration port or high-risk port open to the internet, encryption of attached EBS volumes, no public EBS snapshots or AMIs, no publicly accessible RDS DB instance, encryption at rest of RDS DB instances, DB clusters and snapshots, no public RDS snapshots, encryption at rest of Amazon DocumentDB and Amazon Neptune clusters, no public DocumentDB or Neptune snapshots, no SQS queue, SNS topic, KMS key, Lambda function or ECR repository policy open to everyone, Lambda function URLs that require IAM authentication, no public Systems Manager document, data-at-rest and exposure checks across EFS, ElastiCache, OpenSearch (encryption at rest and VPC placement), Redshift, DAX and AWS Backup, exposure and credential checks across EC2 Auto Scaling launch configurations, Amazon Bedrock AgentCore (runtimes, gateways, custom browsers, and custom code interpreters), AWS CodeBuild plaintext AWS credentials, AWS DMS replication instances, Amazon EMR primary nodes and block public access, Amazon MSK clusters, and Amazon SageMaker notebook instances, Essential Eight and security posture checks covering AWS Account Management `SECURITY` alternate contact, CloudTrail and CloudWatch log protection (`ISM-1815`), CloudWatch server log forwarding and security alert wiring (`ISM-1906`, `ISM-1907`), GuardDuty Runtime Monitoring and server coverage (`ISM-1906`, `ISM-1907`), GuardDuty and Security Hub threat findings timely triage (`ISM-1228`), Amazon Inspector vulnerability SLAs and scanning coverage including `EC2_HYBRID` discovery, Systems Manager Windows features, application control compliance and supported OS versions, AWS Backup vault access, plan coverage and jobs, restore testing, Vault Lock immutability and resilience, centralised CloudWatch application control logging, S3 backup bucket Object Lock, and supported Lambda and EKS runtimes, plus AWS IAM Identity Center checks covering approved administrator permission sets and assignments, workforce leaver account deactivation reconciled against the HR people roster, and permission set session duration. It complements the [Prowler import](#import-a-prowler-report), which stays available. Open Compliance never calls an AWS write API.

### Connect AWS step by step

The **Connect AWS** form asks for **Account ID**, **Access key ID**, **Secret access key**, **Read-only role ARN**, **External ID** and **Regions**. The simplest way is a read-only IAM user with its own access key. This takes about ten minutes. You need an AWS account user who may create IAM users and policies.

**1. Copy your Account ID**

Sign in to the [AWS console](https://console.aws.amazon.com). Open the account menu at the top right and copy **Account ID**, 12 digits such as `111122223333`.

**2. Create a read-only IAM user**

1. Open **IAM** > **Users** > **Create user**. Name it `open-compliance-reader`. Leave **Provide user access to the AWS Management Console** off. Choose **Next**.
2. Choose **Attach policies directly**, search for `SecurityAudit`, tick it, choose **Next**, then **Create user**. `SecurityAudit` is AWS's own read-only audit policy: it reads settings, never data or secrets.
3. Open the new user, then **Permissions** > **Add permissions** > **Create inline policy** > **JSON**. Paste this, choose **Next**, name it `OpenComplianceBackupRestoreReadOnly` and choose **Create policy**:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       { "Effect": "Allow", "Action": "backup:ListRestoreJobs", "Resource": "*" }
     ]
   }
   ```

   Only the restore testing test needs it. Without it that one test reads insufficient evidence.
4. Open **Security credentials** > **Create access key**. Choose **Third-party service** (or **Application running outside AWS**), confirm, and choose **Create access key**.
5. Copy the **Access key ID** (`AKIA…`) and the **Secret access key**. AWS shows the secret only once.

**3. Connect it in Open Compliance**

1. Open **Connectors** > **AWS** and choose **Connect AWS**.
2. Fill **Account ID**, **Access key ID** and **Secret access key**.
3. Fill **Regions** with the Regions you use, separated by commas, such as `eu-central-1,us-east-1`. The first one is where the server signs in, so do not leave it empty unless the server sets `AWS_REGION`.
4. Leave **Read-only role ARN** and **External ID** empty: the key reads with its own `SecurityAudit` policy.
5. Choose **Save and connect**.

To read through a role instead of the key's own permissions (for example a role in another account), create the role from [Create the role](#create-the-role) with the IAM user's ARN as **TrustedPrincipalArn**, give the user only `sts:AssumeRole` on that role, and fill **Read-only role ARN** and **External ID** from the stack's **Outputs** tab.

**4. Check that it works**

1. On the **AWS account** page choose **Verify connection**. It names every action AWS refused, for example one a service control policy denies.
2. The server reads the account right after the save and then every 24 hours. **Run now** reads again at once.
3. Connected looks like this: the **AWS** row on **Connectors** reads **Connected**, and each test shows a result for the account. A Region that could not be read, or a paid service that is off (GuardDuty, Security Hub, Inspector), reads insufficient evidence, never a pass.

| What you see | What to do |
| --- | --- |
| The role belongs to another account | **Account ID** must be the account the key or role is in. |
| No Region | Fill **Regions**. |
| The role could not be assumed | Check the role ARN, the external ID, and that the role trusts the IAM user. |
| A test names a missing action | Attach `SecurityAudit` (and the inline policy above) to the user or role. |

### How it connects

The server takes its source credentials from the AWS SDK's default chain: environment keys, a named profile (`OPEN_COMPLIANCE_AWS_PROFILE`), an SSO session from `aws sso login`, or the instance or task role it runs under. For every run it assumes the read-only role with `sts:AssumeRole`, passing the external ID and a session name that names the workspace (`open-compliance-<workspace>`), so CloudTrail shows which installation read the account. It then calls `sts:GetCallerIdentity` and refuses to read anything when the role belongs to another account than `OPEN_COMPLIANCE_AWS_ACCOUNT_ID`.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_AWS_WORKSPACE` | The workspace the AWS tests record checks in |
| `OPEN_COMPLIANCE_AWS_ACCOUNT_ID` | The 12-digit ID of the AWS account to read; a role in any other account is refused |
| `OPEN_COMPLIANCE_AWS_ROLE_ARN` | The read-only role to assume; leave it unset only when the server's own credentials already hold `SecurityAudit` in that account |
| `OPEN_COMPLIANCE_AWS_EXTERNAL_ID` | The role's external ID, required with the role |
| `OPEN_COMPLIANCE_AWS_PROFILE` | Optional named profile for the source credentials, for example an SSO profile |
| `OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID` | Optional long-term IAM access key ID (`AKIA...`) for the source credentials, with the next setting. **Connect** on the AWS page saves both; the key then replaces the server's own AWS identity. A server set up only with Compose files passes keys as the SDK's `AWS_*` variables through `deploy/compose/aws.yaml` instead |
| `OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE` | The file holding that key's secret access key, required with the access key ID. Saved from the app, it is sealed with the server encryption secret |
| `OPEN_COMPLIANCE_AWS_REGIONS` | Optional comma-separated Regions, for example `eu-west-1,us-east-1`. Without it every Region enabled for the account is read |
| `OPEN_COMPLIANCE_AWS_PASSWORD_MINIMUM_LENGTH` | Optional, default `8` (Security Hub IAM.7); CIS asks for 14 |
| `OPEN_COMPLIANCE_AWS_PASSWORD_REUSE_PREVENTION` | Optional, default `24` passwords remembered (Security Hub IAM.16) |
| `OPEN_COMPLIANCE_AWS_PASSWORD_MAX_AGE_DAYS` | Optional, default `90` days (Security Hub IAM.17) |

The SDK also needs a Region for its first calls: `AWS_REGION` or the profile's `region`, otherwise the first entry of `OPEN_COMPLIANCE_AWS_REGIONS`. With Docker Compose, `compose.yaml` forwards all `OPEN_COMPLIANCE_AWS_*` settings while leaving unprefixed `AWS_*` SDK variables opt-in so ambient host CLI or CI credentials never leak into non-AWS or public demo stacks: add `deploy/compose/aws.yaml` when supplying unprefixed AWS SDK environment variables (`AWS_REGION`, `AWS_DEFAULT_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_PROFILE`, `AWS_ROLE_ARN`, `AWS_ROLE_SESSION_NAME`, `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, `AWS_CONTAINER_CREDENTIALS_FULL_URI`, or `AWS_CONTAINER_AUTHORIZATION_TOKEN`), and add `deploy/compose/aws-config.yaml` and/or `deploy/compose/aws-credentials.yaml` for read-only mounted config and shared credentials files (see below). Like the GitHub and Google Workspace connectors, the AWS connector is unavailable in the public demo. Any one of these eleven settings turns the connector on: `OPEN_COMPLIANCE_AWS_WORKSPACE`, `_ACCOUNT_ID`, `_ACCESS_KEY_ID`, `_SECRET_ACCESS_KEY_FILE`, `_ROLE_ARN`, `_EXTERNAL_ID`, `_PROFILE`, `_REGIONS`, `_PASSWORD_MINIMUM_LENGTH`, `_PASSWORD_REUSE_PREVENTION` and `_PASSWORD_MAX_AGE_DAYS`; no other `OPEN_COMPLIANCE_AWS_*` name is read. In the public demo, or when a setting is missing or has the wrong shape, the connector stays off while the server starts; the startup log, `check-deployment --live` and **Setup check** name which one. Recreate the application service after changing them.

### Per-workspace test settings

Organization-specific parameters for the sixteen parameterized AWS Essential Eight and security posture tests and the three AWS IAM Identity Center tests are configured per workspace on each test's **Settings** page under **Tests**, by a member whose presets grant `test_settings` (administrators and compliance managers). Every change is recorded in Activity with its before and after values and applies from the next run. Each check records the settings it was judged with so offline replay reproduces the recorded outcome.

None of these settings carry published default values. Leaving a required setting unset evaluates as insufficient evidence naming the setting and its **Settings** page (unconditional resource failures, such as a public vault policy, an unlocked vault, or an unencrypted recovery point, still evaluate as failed), except for optional allowlists (such as `approved_security_contacts` and `securityhub_threat_products`) and optional boolean mode flags (such as `verify_ssm_manage_agent` and `require_ec2_hybrid_discovery`) whose unset behavior is documented per row below. Values outside provider-documented bounds or formats are refused on save with HTTP 400 naming the parameter. `aws-ssm-os-version-and-eol` (ISM-1501) and `aws-ssm-os-release-currency` (ISM-1407) read the shipped versioned operating-system lifecycle catalog by default, with optional per-workspace `support_date_overrides` and `release_currency_overrides`.

| Test | Setting key | Purpose and provider-documented bounds | Default and unset behavior |
| --- | --- | --- | --- |
| AWS Backup vault access restricted to backup administrators (`aws-backup-vault-access-controls`) | `backup_admin_principals` | Approved IAM principal ARNs or names permitted to read, restore, modify, or delete AWS Backup vaults. Each entry must be 1 to 2048 characters with no whitespace or control characters ([IAM Identifiers](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html)). | None: unset evaluates as insufficient evidence (public vault access still fails). Choosing **None** confirms zero approved principals, so any non-denied backup access fails. |
| Application control compliance on SSM-managed servers (`aws-ssm-app-control-compliance`) | `app_control_compliance_type` | Systems Manager compliance type enforcing application control, for example `Custom:AppControl`. 1 to 100 characters matching AWS's pattern `^([A-Za-z0-9_\-]\w+\|Custom:[a-zA-Z0-9_\-]\w+)$` ([SSM PutComplianceItems](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutComplianceItems.html)). | None: if both settings are unset (or `app_control_compliance_type` is `Association` without `app_control_association`), the test reports insufficient evidence. |
| Application control compliance on SSM-managed servers (`aws-ssm-app-control-compliance`) | `app_control_association` | Systems Manager document name of the State Manager association enforcing application control (the document name works in every Region while association IDs differ per Region; ARNs are refused). 3 to 128 characters matching `[A-Za-z0-9_.-]` ([SSM CreateDocument](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_CreateDocument.html)). | None: see `app_control_compliance_type` above. |
| Vendor-supported operating systems on SSM-managed servers (`aws-ssm-os-version-and-eol`) | `support_date_overrides` | Optional per-workspace overrides to the shipped versioned OS support-date catalog for `ISM-1501`, formatted as `<PlatformName>:<PlatformVersion>=<YYYY-MM-DD>` (strict 10-character calendar date, single spaces only, no spaces around `:` or `=`, no duplicate keys with conflicting dates). | Uses the shipped versioned lifecycle catalog by default when unset or confirmed none. Platforms whose vendor publishes no end-of-support date evaluate as insufficient evidence unless overridden. |
| Latest or previous operating system releases on SSM-managed servers (`aws-ssm-os-release-currency`) | `release_currency_overrides` | Optional per-workspace overrides to the shipped versioned N / N-1 release-currency catalog for `ISM-1407`, formatted as `<PlatformName>:<PlatformVersion>=<latest\|previous\|older>` (judged apart from vendor end-of-support dates under `ISM-1501`). | Uses the shipped versioned lifecycle catalog by default when unset or confirmed none. Unmapped platforms evaluate as insufficient evidence unless overridden. |
| AWS Backup plan retention and recent job completion (`aws-backup-plan-coverage-and-jobs`) | `backup_min_retention_days` | Minimum AWS Backup plan lifecycle retention period in days. Whole number from `1` to `36500` days ([AWS Backup Lifecycle](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_Lifecycle.html)). | None: unset evaluates as insufficient evidence (failed backup jobs or uncovered resources still fail). |
| AWS Backup plan retention and recent job completion (`aws-backup-plan-coverage-and-jobs`) | `backup_max_job_age_days` | Maximum age in days of the latest completed backup job per protected resource. Whole number from `1` to `30` days, bounded by AWS Backup's 30-day job listing window ([AWS Backup ListBackupJobs](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_ListBackupJobs.html)). | None: unset evaluates as insufficient evidence. |
| AWS Backup Vault Lock immutability in Compliance mode (`aws-backup-vault-lock-immutability`) | `backup_min_retention_days` | Minimum Vault Lock retention period in days. Whole number from `1` to `36500` days ([PutBackupVaultLockConfiguration](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_PutBackupVaultLockConfiguration.html)). | None: unset evaluates as insufficient evidence (unlocked vaults or Governance-mode locks still fail). |
| AWS Backup periodic restore testing (`aws-backup-restore-testing`) | `restore_test_interval_days` | Maximum interval in days between completed AWS Backup restore jobs across every protected resource type. Positive whole number (`1` or greater; [AWS Backup ListRestoreJobs](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_ListRestoreJobs.html) documents no fixed numeric upper bound). | None: unset evaluates as insufficient evidence. |
| AWS Backup vault encryption and replication resilience (`aws-backup-vault-security-and-resilience`) | `backup_resilience_mode` | Required AWS Backup copy resilience policy: strictly one of `cross-region`, `cross-account`, `air-gapped`, or `cross-region-or-account` (case-insensitive on input, stored lowercase). | None: unset evaluates as insufficient evidence (unencrypted vaults or recovery points still fail). |
| AWS Backup vault encryption and replication resilience (`aws-backup-vault-security-and-resilience`) | `backup_require_cmk` | Whether AWS Backup vaults must be encrypted with customer-managed KMS keys (`true` or `false`). | None: unset evaluates as insufficient evidence (unencrypted vaults or recovery points still fail). |
| Centralised CloudWatch logging of application control events (`aws-cloudwatch-app-control-event-logging`) | `cw_app_control_parameter` | Opt-in SSM Parameter Store name (1 to 1011 characters `[A-Za-z0-9_./-]`, leading `/` when hierarchical, up to 15 hierarchy levels, not starting with `aws` or `ssm`) or SSM parameter ARN (up to 2048 characters) holding the CloudWatch agent configuration ([SSM PutParameter](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutParameter.html), [SSM GetParameter](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameter.html)). A parameter ARN is read in its own Region only; a multi-Region connector uses a plain parameter name. | None: unset evaluates as insufficient evidence. Also controls the opt-in `ssm:GetParameter` probe in **Verify connection**. |
| Centralised CloudWatch logging of application control events (`aws-cloudwatch-app-control-event-logging`) | `cw_app_control_event_window_hours` | Opt-in lookback window in whole hours for CloudWatch Logs application control events. Positive whole number of hours (`1` or greater; [CloudWatch Logs FilterLogEvents](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_FilterLogEvents.html) documents no fixed upper hour ceiling). | None: unset evaluates as insufficient evidence. Also controls the opt-in `logs:FilterLogEvents` probe in **Verify connection** once `cw_app_control_parameter` is set and readable. |
| S3 backup buckets protected with Object Lock Compliance mode (`aws-s3-object-lock-compliance`) | `s3_backup_buckets` | Names of Amazon S3 backup buckets that must enforce Object Lock in Compliance mode. Must follow S3 bucket naming rules: 3 to 63 lowercase ASCII letters, digits, dots, or hyphens, starting and ending alphanumeric, no `..`, not formatted as an IPv4 address ([S3 Bucket Naming Rules](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html)). | None: unset evaluates as insufficient evidence. Choosing **None** confirms no S3 backup buckets and evaluates as not applicable (even when `s3_object_lock_min_retention_days` is unset). |
| S3 backup buckets protected with Object Lock Compliance mode (`aws-s3-object-lock-compliance`) | `s3_object_lock_min_retention_days` | Minimum default retention period in days for S3 Object Lock Compliance mode. Whole number from `1` to `36500` days ([S3 DefaultRetention](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DefaultRetention.html), [S3 Object Lock Overview](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-overview.html)). | None: unset evaluates as insufficient evidence when `s3_backup_buckets` is non-empty (unlocked or Governance-mode buckets still fail). |
| AWS Account Management security contact (`aws-account-security-contact`) | `approved_security_contacts` | Optional allowlist of exact email addresses (`user@domain.tld`) or domain suffixes (`@domain.tld`, 1 to 254 characters, no whitespace) that the `SECURITY` alternate contact email must match ([Account AlternateContact](https://docs.aws.amazon.com/accounts/latest/APIReference/API_AlternateContact.html)). | None: unset or confirmed **None** accepts any populated `SECURITY` alternate contact. Missing contact (HTTP 404) or blank required fields fail. |
| CloudTrail log integrity and tamper protection (`aws-cloudtrail-log-protection`) | `approved_log_admin_principals` | Approved IAM principal ARNs or names permitted to stop, delete, or modify CloudTrail trails or CloudTrail S3 log bucket protection (1 to 2048 characters, no whitespace). | None: unset evaluates as insufficient evidence (disabled log file validation, public/unversioned buckets, or non-Compliance Object Lock still fail). Choosing **None** confirms zero approved log admin principals. |
| CloudTrail log integrity and tamper protection (`aws-cloudtrail-log-protection`) | `min_retention_days` | Minimum S3 Object Lock Compliance default retention period in days required on active CloudTrail log buckets (`1` to `36500` days). | None: unset evaluates as insufficient evidence (unconditional trail/bucket failures still fail). |
| Security CloudWatch Log Groups protection (`aws-cloudwatch-log-group-protection`) | `security_log_group_prefixes` | CloudWatch Logs group names or prefixes (1 to 512 chars matching `[\.\-_/#A-Za-z0-9]+`) evaluated alongside CloudTrail-linked log groups ([CreateLogGroup](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_CreateLogGroup.html)). | None: unset or confirmed **None** evaluates CloudTrail-linked log groups only; if zero CloudTrail-linked log groups exist, both unset and confirmed **None** evaluate as insufficient evidence. |
| Security CloudWatch Log Groups protection (`aws-cloudwatch-log-group-protection`) | `min_retention_days` | Minimum retention period in days required on in-scope CloudWatch log groups (`1` to `3653` days; [PutRetentionPolicy](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutRetentionPolicy.html)). | None: unset evaluates as insufficient evidence (log groups without `deletionProtectionEnabled` still fail). |
| Security CloudWatch Log Groups protection (`aws-cloudwatch-log-group-protection`) | `allow_never_expire` | Whether in-scope CloudWatch log groups with no retention policy set (Never Expire) satisfy the retention check (`true` or `false`). | None: blocks with insufficient evidence only when an in-scope log group has no `retentionInDays` set. |
| Security CloudWatch Log Groups protection (`aws-cloudwatch-log-group-protection`) | `approved_log_admin_principals` | Approved IAM principal ARNs or names permitted to delete CloudWatch log groups or weaken their retention or deletion protection (1 to 2048 characters, no whitespace). | None: unset evaluates as insufficient evidence. Choosing **None** confirms zero approved principals. |
| CloudWatch server log forwarding and security alerts (`aws-cloudwatch-server-log-forwarding-and-alerts`) | `server_log_groups` | CloudWatch log group names or prefixes receiving central server OS/application logs (`1` to `512` chars matching `[\.\-_/#A-Za-z0-9]+`). | None: unset evaluates as insufficient evidence. Regions with zero running EC2 servers do not fail for absent matching log groups as long as at least one selected Region matches. Choosing **None** evaluates as not applicable only when zero EC2 servers run in all selected Regions. |
| CloudWatch server log forwarding and security alerts (`aws-cloudwatch-server-log-forwarding-and-alerts`) | `siem_destination_arns` | Approved CloudWatch Logs subscription filter destination ARNs or ARN prefixes ending with `*` (`arn:aws...:<service>:<region>:<12-digit-account>:<resource>`). | None: at least one of `siem_destination_arns` or `required_metric_filter_alarms` must be non-empty for a pass. |
| CloudWatch server log forwarding and security alerts (`aws-cloudwatch-server-log-forwarding-and-alerts`) | `required_metric_filter_alarms` | CloudWatch Logs metric filter names or CloudWatch alarm names (`1` to `512` chars, no control characters, permitting valid CloudWatch alarm characters including `:` and `*`) that must be wired to enabled alarms with non-empty `AlarmActions`. | None: at least one of `siem_destination_arns` or `required_metric_filter_alarms` must be non-empty for a pass. |
| CloudWatch server log forwarding and security alerts (`aws-cloudwatch-server-log-forwarding-and-alerts`) | `verify_ssm_manage_agent` | Whether Regions with running EC2 servers must also have a healthy `AmazonCloudWatch-ManageAgent` SSM State Manager association (`true` or `false`). | None: unset verifies `AmazonCloudWatch-ManageAgent` by default; set `false` when using an alternate host log shipper. |
| Amazon Inspector scanning coverage (`aws-inspector-scanning-coverage`) | `require_ec2_hybrid_discovery` | Whether Inspector EC2 scanning must enforce `EC2_HYBRID` automatic agentless and agent discovery even when all running EC2 instances are covered (`true` or `false`; [Ec2ScanModeState](https://docs.aws.amazon.com/inspector/v2/APIReference/API_Ec2ScanModeState.html)). | None: unset or `false` fails `EC2_SSM_AGENT_BASED` only when running EC2 instances are uncovered; `true` fails any `EC2_SSM_AGENT_BASED` Region. |
| GuardDuty and Security Hub threat findings timely triage (`aws-security-findings-timely-triage`) | `min_severity` | Lowest threat finding severity band evaluated against triage SLAs: `low`, `medium`, `high`, or `critical`. | None: unset evaluates as insufficient evidence. |
| GuardDuty and Security Hub threat findings timely triage (`aws-security-findings-timely-triage`) | `critical_triage_sla_hours`, `high_triage_sla_hours`, `medium_triage_sla_hours`, `low_triage_sla_hours` | Maximum age in whole hours (`>= 1`) an unarchived GuardDuty finding or active `NEW` Security Hub threat finding in that severity band may remain un-triaged. | None: every severity band at or above `min_severity` must have its SLA configured for a pass. |
| GuardDuty and Security Hub threat findings timely triage (`aws-security-findings-timely-triage`) | `securityhub_threat_products` | Optional Security Hub `ProductName` values included as threat detectors (1 to 256 chars, exact AWS case-sensitive `ProductName` casing, maximum 20 entries per AWS `AwsSecurityFindingFilters.ProductName`, e.g. `GuardDuty`, `Inspector`, `Macie`; [AwsSecurityFindingFilters](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_AwsSecurityFindingFilters.html)). | None: unset or confirmed **None** evaluates all non-posture Security Hub threat findings. |
| AWS IAM Identity Center privileged access approved (`aws-identity-center-privileged-access-approved`) | `approved_admin_principals` | Workforce user IDs, usernames, or email addresses approved to hold administrator permission sets in AWS IAM Identity Center (matched case-insensitively). Each entry must be 1 to 254 characters with no whitespace or control characters ([Identity Store User](https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_User.html)). | None: unset evaluates as insufficient evidence even when zero administrator assignments exist. Choosing **None** confirms zero approved administrators, so any administrator permission set assignment fails. |
| AWS IAM Identity Center accounts disabled or removed for leavers (`aws-identity-center-leavers-deactivated`) | `leaver_grace_days` | Non-negative whole number of days after a person's end date in the HR people roster by which their AWS IAM Identity Center account must be disabled or removed. | None: unset evaluates as insufficient evidence when an enabled Identity Center account matches a leaver past their end date. If every leaver is already disabled or absent (or not yet past their end date), the check still settles without it. |
| AWS IAM Identity Center permission set session duration (`aws-identity-center-session-duration`) | `max_session_duration_hours` | Maximum allowed AWS IAM Identity Center permission set session duration in whole hours, from `1` to `12` ([Configure session duration](https://docs.aws.amazon.com/singlesignon/latest/userguide/howtosessionduration.html), [PermissionSet](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_PermissionSet.html)). | None: unset evaluates as insufficient evidence. |

Earlier builds read these 14 AWS Essential Eight deployment environment variables, which have been removed and are no longer read by the server; configure their replacements on each test's **Settings** page under **Tests**: `OPEN_COMPLIANCE_AWS_BACKUP_ADMIN_PRINCIPALS` (`backup_admin_principals` on `aws-backup-vault-access-controls`), `OPEN_COMPLIANCE_AWS_APP_CONTROL_COMPLIANCE_TYPE` (`app_control_compliance_type` on `aws-ssm-app-control-compliance`), `OPEN_COMPLIANCE_AWS_APP_CONTROL_ASSOCIATION` (`app_control_association` on `aws-ssm-app-control-compliance`), `OPEN_COMPLIANCE_AWS_SUPPORTED_OS_VERSIONS` and `OPEN_COMPLIANCE_AWS_UNSUPPORTED_OS_VERSIONS` (replaced on `aws-ssm-os-version-and-eol` by the shipped versioned lifecycle catalog plus optional `support_date_overrides`), `OPEN_COMPLIANCE_AWS_BACKUP_MIN_RETENTION_DAYS` (`backup_min_retention_days` on `aws-backup-plan-coverage-and-jobs` and `aws-backup-vault-lock-immutability`), `OPEN_COMPLIANCE_AWS_BACKUP_MAX_JOB_AGE_DAYS` (`backup_max_job_age_days` on `aws-backup-plan-coverage-and-jobs`), `OPEN_COMPLIANCE_AWS_RESTORE_TEST_INTERVAL_DAYS` (`restore_test_interval_days` on `aws-backup-restore-testing`), `OPEN_COMPLIANCE_AWS_BACKUP_RESILIENCE_MODE` (`backup_resilience_mode` on `aws-backup-vault-security-and-resilience`), `OPEN_COMPLIANCE_AWS_BACKUP_REQUIRE_CMK` (`backup_require_cmk` on `aws-backup-vault-security-and-resilience`), `OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_PARAMETER` (`cw_app_control_parameter` on `aws-cloudwatch-app-control-event-logging`), `OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_EVENT_WINDOW_HOURS` (`cw_app_control_event_window_hours` on `aws-cloudwatch-app-control-event-logging`), `OPEN_COMPLIANCE_AWS_S3_BACKUP_BUCKETS` (`s3_backup_buckets` on `aws-s3-object-lock-compliance`), and `OPEN_COMPLIANCE_AWS_S3_OBJECT_LOCK_MIN_RETENTION_DAYS` (`s3_object_lock_min_retention_days` on `aws-s3-object-lock-compliance`).

### AWS systems in Assets

Manual and scheduled runs inventory EC2 instances, RDS instances and clusters, S3 general purpose buckets, Lambda functions and EKS clusters in the selected regions. The role needs `ec2:DescribeInstances`, `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `s3:ListAllMyBuckets`, `lambda:ListFunctions` and `eks:ListClusters`. Allow `s3:GetBucketTagging`, `lambda:ListTags` and `eks:DescribeCluster` to read tags for those resources. The case-sensitive `Owner` tag never assigns a workspace member. The register shows the Owner tag. The full tag list is available only on the current asset record. Asset history records changes without copying tag values. Keep secrets out of tags.

In **Assets**, filter by **Source → AWS**. Open **Details** for the account, resource ID, region, tags and first and last observation. Each workspace tracks a resource by account, region and ARN. When the connector observes a resource with a legacy ID, it upgrades that ID to the ARN in place. Collection preserves member decisions and history.

A complete listing marks a missing resource **Not seen** with the date. It stays there until it returns or a member retires it. An incomplete listing or an excluded region leaves its assets unchanged. An optional tag read can fail while the resource listing succeeds. The record then shows tags as unavailable. Absence detection and run coverage still use the resource listing. Check the read permissions and run collection again. The asset listing, connector health and individual test results are separate.

### Permissions

The default role shipped in [`deploy/aws/open-compliance-read-only-role.yaml`](../deploy/aws/open-compliance-read-only-role.yaml) and [`deploy/aws/create-read-only-role.sh`](../deploy/aws/create-read-only-role.sh) holds the AWS managed `SecurityAudit` policy plus one narrow read-only inline policy (`OpenComplianceBackupRestoreReadOnly`) granting `backup:ListRestoreJobs`.

- **Covered by AWS managed `SecurityAudit` (125 required actions):** `account:GetAlternateContact`, `autoscaling:DescribeLaunchConfigurations`, `bedrock-agentcore:ListAgentRuntimes`, `bedrock-agentcore:GetAgentRuntime`, `bedrock-agentcore:ListGateways`, `bedrock-agentcore:GetGateway`, `bedrock-agentcore:ListBrowsers`, `bedrock-agentcore:GetBrowser`, `bedrock-agentcore:ListCodeInterpreters`, `bedrock-agentcore:GetCodeInterpreter`, `codebuild:ListProjects`, `codebuild:BatchGetProjects`, `dms:DescribeReplicationInstances`, `elasticmapreduce:ListClusters`, `elasticmapreduce:DescribeCluster`, `elasticmapreduce:ListInstances`, `elasticmapreduce:GetBlockPublicAccessConfiguration`, `kafka:ListClustersV2`, `sagemaker:ListNotebookInstances`, `sagemaker:DescribeNotebookInstance`, `s3:GetAccountPublicAccessBlock`, `s3:ListAllMyBuckets`, `s3:GetBucketObjectLockConfiguration`, `s3:GetBucketVersioning`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetBucketPolicy`, `s3:GetBucketAcl`, `ec2:DescribeRegions`, `ec2:DescribeInstances`, `ec2:GetEbsEncryptionByDefault`, `ec2:DescribeSecurityGroupRules`, `ec2:DescribeNetworkInterfaces`, `ec2:DescribeVolumes`, `ec2:DescribeSnapshots`, `ec2:GetSnapshotBlockPublicAccessState`, `ec2:DescribeImages`, `ec2:GetImageBlockPublicAccessState`, `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeTargetGroups`, `elasticloadbalancing:DescribeTargetHealth`, `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `rds:DescribeDBSnapshots`, `rds:DescribeDBSnapshotAttributes`, `rds:DescribeDBClusterSnapshots`, `rds:DescribeDBClusterSnapshotAttributes`, `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors`, `iam:GenerateCredentialReport`, `iam:GetCredentialReport`, `iam:GetAccountSummary`, `iam:GetAccountPasswordPolicy`, `iam:GetAccountAuthorizationDetails`, `guardduty:ListDetectors`, `guardduty:GetDetector`, `guardduty:ListCoverage`, `guardduty:ListFindings`, `guardduty:GetFindings`, `access-analyzer:ListAnalyzers`, `config:DescribeConfigurationRecorders`, `config:DescribeConfigurationRecorderStatus`, `config:DescribeDeliveryChannels`, `securityhub:DescribeHub`, `securityhub:GetEnabledStandards`, `securityhub:BatchGetSecurityControls`, `securityhub:GetFindings`, `inspector2:BatchGetAccountStatus`, `inspector2:ListFindings`, `inspector2:ListCoverage`, `inspector2:GetConfiguration`, `sqs:ListQueues`, `sqs:GetQueueAttributes`, `sns:ListTopics`, `sns:GetTopicAttributes`, `kms:ListKeys`, `kms:DescribeKey`, `kms:GetKeyPolicy`, `lambda:ListFunctions`, `lambda:GetPolicy`, `lambda:ListFunctionUrlConfigs`, `ecr:DescribeRepositories`, `ecr:GetRepositoryPolicy`, `ssm:ListDocuments`, `ssm:DescribeDocumentPermission`, `ssm:GetServiceSetting`, `ssm:DescribeInstanceInformation`, `ssm:ListInventoryEntries`, `ssm:ListComplianceItems`, `ssm:ListAssociations`, `ssm:DescribeAssociation`, `logs:DescribeLogGroups`, `logs:DescribeMetricFilters`, `logs:DescribeSubscriptionFilters`, `cloudwatch:DescribeAlarms`, `elasticfilesystem:DescribeFileSystems`, `elasticache:DescribeReplicationGroups`, `es:ListDomainNames`, `es:DescribeDomain`, `redshift:DescribeClusters`, `dax:DescribeClusters`, `backup:ListBackupVaults`, `backup:DescribeBackupVault`, `backup:GetBackupVaultAccessPolicy`, `backup:ListRecoveryPointsByBackupVault`, `backup:ListBackupPlans`, `backup:GetBackupPlan`, `backup:ListBackupSelections`, `backup:GetBackupSelection`, `backup:ListProtectedResources`, `backup:ListBackupJobs`, `redshift-serverless:ListWorkgroups`, `sso:ListInstances`, `sso:DescribeInstance`, `sso:ListPermissionSets`, `sso:DescribePermissionSet`, `sso:ListManagedPoliciesInPermissionSet`, `sso:GetInlinePolicyForPermissionSet`, `sso:ListCustomerManagedPolicyReferencesInPermissionSet`, `sso:ListAccountsForProvisionedPermissionSet`, `sso:ListAccountAssignments`, `identitystore:ListUsers`, `identitystore:ListGroups`, and `identitystore:ListGroupMemberships`.
- **Covered by inline policy `OpenComplianceBackupRestoreReadOnly` (1 required action):** `backup:ListRestoreJobs`, which `SecurityAudit` does not grant and which `aws-backup-restore-testing` uses to verify completed restore jobs.
- **Opt-in log inspection permissions (excluded from the default role):** `ssm:GetParameter` and `logs:FilterLogEvents` can read SSM parameter values and CloudWatch log event bodies, so the shipped CloudFormation template and setup script intentionally omit them. **Verify connection** probes `ssm:GetParameter` on the workspace's configured `cw_app_control_parameter` only when that setting is set on `aws-cloudwatch-app-control-event-logging`'s **Settings** page, and probes `logs:FilterLogEvents` on each configured CloudWatch log group named in that parameter's CloudWatch Agent configuration only when both `cw_app_control_parameter` and `cw_app_control_event_window_hours` are set and the parameter can be read. While a setting or target log group is not configured yet, that probe is not run and **Verify connection** reports the permission as not checked yet rather than missing. When an opt-in setting is configured without its permission, only `aws-cloudwatch-app-control-event-logging` records insufficient evidence; connector health stays healthy rather than degraded. To opt in, attach the scoped inline policy below.

No write permissions and no credential or secret reads are required. AWS-owned keys (the default) require no `kms:Decrypt` permission; customer managed KMS keys (CMKs) — which AWS requires for multi-Region IAM Identity Center — require KMS key policy access and, for cross-account or delegated administrator roles, scoped `kms:Decrypt` (see **AWS IAM Identity Center** below). Amazon Inspector is an optional paid service: when Inspector is not enabled in the account, all four Inspector probes treat the inactive service consistently without failing verification. A service control policy or permissions boundary can still deny a required action; **Verify connection** names every action that is refused. [SecurityAudit policy](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html)

#### Optional scoped policy for ISM-1660 application control logging

To enable `aws-cloudwatch-app-control-event-logging` (ISM-1660) without granting account-wide parameter or log-body reads, attach a dedicated inline policy to `OpenComplianceReadOnly` scoped strictly to the SSM Parameter Store parameter holding your CloudWatch agent configuration and the CloudWatch Logs group(s) receiving application control events.

Save the policy below (for example as `app-control-logging-policy.json`), replacing `<region>`, `<account-id>`, `<parameter-name>`, and `<log-group-name>` with your values. Per the AWS Systems Manager Service Authorization Reference, omit any leading `/` from `<parameter-name>` after `parameter/` in the ARN (for example, a parameter named `/ops/AmazonCloudWatch-AppControl` uses `parameter/ops/AmazonCloudWatch-AppControl`). List multiple ARNs in `Resource` if your deployment spans multiple Regions or log groups.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadCloudWatchAgentAppControlConfig",
      "Effect": "Allow",
      "Action": [
        "ssm:GetParameter"
      ],
      "Resource": "arn:aws:ssm:<region>:<account-id>:parameter/<parameter-name>"
    },
    {
      "Sid": "ReadAppControlLogEvents",
      "Effect": "Allow",
      "Action": [
        "logs:FilterLogEvents"
      ],
      "Resource": "arn:aws:logs:<region>:<account-id>:log-group:<log-group-name>:*"
    }
  ]
}
```

Attach the inline policy to the read-only role with the AWS CLI:

```sh
aws iam put-role-policy \
  --role-name OpenComplianceReadOnly \
  --policy-name OpenComplianceAppControlLoggingReadOnly \
  --policy-document file://app-control-logging-policy.json
```

Official AWS documentation:

- [AWS Systems Manager GetParameter API Reference](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameter.html)
- [Amazon CloudWatch Logs FilterLogEvents API Reference](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_FilterLogEvents.html)
- [Actions, resources, and condition keys for AWS Systems Manager](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssystemsmanager.html) (`ssm:GetParameter` resource ARN format)
- [Actions, resources, and condition keys for Amazon CloudWatch Logs](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatchlogs.html) (`logs:FilterLogEvents` resource ARN format)
- [CloudWatch agent configuration file details](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-Agent-Configuration-File-Details.html)
- [AWS CLI iam put-role-policy reference](https://docs.aws.amazon.com/cli/latest/reference/iam/put-role-policy.html)

#### AWS IAM Identity Center

The AWS connector runs three IAM Identity Center access-governance checks through the same read-only AWS role:

- `aws-identity-center-privileged-access-approved@1` (**AWS IAM Identity Center privileged access approved**)
- `aws-identity-center-leavers-deactivated@1` (**AWS IAM Identity Center accounts disabled or removed for leavers**)
- `aws-identity-center-session-duration@1` (**AWS IAM Identity Center permission set session duration**)

**Account and Region scope.** Deploy the read-only role in the **AWS Organizations management account** or a **delegated administrator account** where AWS IAM Identity Center is enabled. Open Compliance discovers IAM Identity Center across selected Regions (`OPEN_COMPLIANCE_AWS_REGIONS` or all enabled Regions), reads permission sets and account assignments from each instance's authoritative `PrimaryRegion`, and deduplicates replicated Regions against that primary Region with no extra AWS charge. If you restrict `OPEN_COMPLIANCE_AWS_REGIONS`, include each instance's `PrimaryRegion` or the three checks fail closed with a coverage gap. Account Instances (`PermissionSetsEnabled: false`) do not support AWS account permission-set assignments: `aws-identity-center-privileged-access-approved@1` and `aws-identity-center-session-duration@1` evaluate as `insufficient_evidence` with complete coverage while overall AWS connector health remains verified, and **Verify connection** reports the 7 permission-set actions as not checked yet rather than missing. In accounts where no active IAM Identity Center instance exists, **Verify connection** probes `sso:ListInstances` and reports the remaining 11 parameterized Identity Center actions as not checked yet while the three checks record `insufficient_evidence` with complete coverage and overall AWS connector health remains verified.

**Required permissions (12 read-only actions).** AWS managed `SecurityAudit` already includes all 12 actions below, so existing `OpenComplianceReadOnly` roles using AWS-owned keys (the default for single-Region instances) require no redeployment and no KMS permissions. No write permissions and no credential or secret reads are required.

**Customer managed KMS keys (CMKs) and multi-Region instances.** AWS requires a customer managed KMS key (CMK) for multi-Region IAM Identity Center instances ([Encryption at rest](https://docs.aws.amazon.com/singlesignon/latest/userguide/encryption-at-rest.html)). If your instance is encrypted with a CMK, allow the read-only role in the KMS key policy and, for cross-account or delegated administrator roles, attach a scoped identity-based `kms:Decrypt` grant constrained with `kms:ViaService` to `sso.<region>.amazonaws.com` and `identitystore.<region>.amazonaws.com` ([Customer managed keys](https://docs.aws.amazon.com/singlesignon/latest/userguide/identity-center-customer-managed-keys.html), [Baseline KMS key policy](https://docs.aws.amazon.com/singlesignon/latest/userguide/baseline-KMS-key-policy.html)).

| Action | Why it is needed | Checks |
| --- | --- | --- |
| `sso:ListInstances` | Discovers active IAM Identity Center instances, each instance's `PrimaryRegion` / `Regions[]` replication metadata, and its `IdentityStoreId` across Regions | `aws-identity-center-privileged-access-approved@1`, `aws-identity-center-leavers-deactivated@1`, `aws-identity-center-session-duration@1` |
| `sso:DescribeInstance` | Reads `PermissionSetsEnabled` so Account Instances are recognized without failing on permission-set reads | `aws-identity-center-privileged-access-approved@1`, `aws-identity-center-session-duration@1` |
| `sso:ListPermissionSets` | Lists every permission set ARN provisioned in each active Organization Instance's primary Region | `aws-identity-center-privileged-access-approved@1`, `aws-identity-center-session-duration@1` |
| `sso:DescribePermissionSet` | Reads each permission set's name and ISO-8601 `SessionDuration` | `aws-identity-center-privileged-access-approved@1`, `aws-identity-center-session-duration@1` |
| `sso:ListManagedPoliciesInPermissionSet` | Checks whether AWS managed `AdministratorAccess` is attached to a permission set | `aws-identity-center-privileged-access-approved@1` |
| `sso:GetInlinePolicyForPermissionSet` | Inspects each permission set's inline policy for statements granting full administrator (`*` on `*`) access | `aws-identity-center-privileged-access-approved@1` |
| `sso:ListCustomerManagedPolicyReferencesInPermissionSet` | Detects customer-managed policy references that cannot be inspected across member accounts from a single-account role so assigned permission sets fail closed | `aws-identity-center-privileged-access-approved@1` |
| `sso:ListAccountsForProvisionedPermissionSet` | Lists every AWS account where a privileged or uninspectable permission set is provisioned | `aws-identity-center-privileged-access-approved@1` |
| `sso:ListAccountAssignments` | Lists the user and group principals assigned to each privileged or uninspectable permission set in each provisioned account | `aws-identity-center-privileged-access-approved@1` |
| `identitystore:ListUsers` | Resolves assigned user principals (`UserId`, `UserName`, `Emails`) and reads workforce `UserStatus` (`ENABLED` / `DISABLED`) for HR leaver reconciliation | `aws-identity-center-privileged-access-approved@1`, `aws-identity-center-leavers-deactivated@1` |
| `identitystore:ListGroups` | Resolves group display names referenced by privileged permission-set assignments | `aws-identity-center-privileged-access-approved@1` |
| `identitystore:ListGroupMemberships` | Expands every group assigned a privileged permission set into its individual workforce user members | `aws-identity-center-privileged-access-approved@1` |

If your organization attaches a custom read-only policy instead of AWS managed `SecurityAudit`, grant the minimal 12-action statement below alongside the other AWS actions you run:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadIamIdentityCenterAccessGovernance",
      "Effect": "Allow",
      "Action": [
        "sso:ListInstances",
        "sso:DescribeInstance",
        "sso:ListPermissionSets",
        "sso:DescribePermissionSet",
        "sso:ListManagedPoliciesInPermissionSet",
        "sso:GetInlinePolicyForPermissionSet",
        "sso:ListCustomerManagedPolicyReferencesInPermissionSet",
        "sso:ListAccountsForProvisionedPermissionSet",
        "sso:ListAccountAssignments",
        "identitystore:ListUsers",
        "identitystore:ListGroups",
        "identitystore:ListGroupMemberships"
      ],
      "Resource": "*"
    }
  ]
}
```

**AWS MFA API limitation.** Neither the [AWS IAM Identity Center Admin API (`sso-admin`)](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_Operations.html) nor the [AWS Identity Store API (`identitystore`)](https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_Operations.html) exposes any public operation to read IAM Identity Center MFA enforcement settings, MFA prompt modes, or per-user MFA device registrations. Open Compliance does not guess or fabricate an Identity Center MFA check. When IAM Identity Center is federated to an external identity provider, check workforce MFA through the upstream IdP connector (**Okta**, **Microsoft Entra ID**, or **Google Workspace**); when using IAM Identity Center's built-in identity store directory, record manual AWS console evidence for MFA enforcement and enrollment.

### Create the role

Generate a random external ID once and keep it with the deployment settings. It is not a secret, but it must be unique to this installation:

```sh
external_id=$(openssl rand -hex 32)
```

**CloudFormation (recommended).** The template [`deploy/aws/open-compliance-read-only-role.yaml`](../deploy/aws/open-compliance-read-only-role.yaml) creates the role with `SecurityAudit` and the narrow `OpenComplianceBackupRestoreReadOnly` inline policy (`backup:ListRestoreJobs`). Its parameters are the trusted principal ARN and the external ID; its outputs are the role ARN, the external ID and the account ID.

```sh
aws cloudformation deploy \
  --stack-name open-compliance-read-only \
  --template-file deploy/aws/open-compliance-read-only-role.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    TrustedPrincipalArn=arn:aws:iam::111122223333:root \
    ExternalId="$external_id"
aws cloudformation describe-stacks --stack-name open-compliance-read-only \
  --query "Stacks[0].Outputs" --output table
```

In the AWS console instead: open **CloudFormation**, choose **Create stack**, then **With new resources (standard)**. Choose **Upload a template file** and select `deploy/aws/open-compliance-read-only-role.yaml`. Name the stack `open-compliance-read-only`, enter **TrustedPrincipalArn** and **ExternalId**, keep **RoleName**, and on the review page tick **I acknowledge that AWS CloudFormation might create IAM resources with custom names**. When the stack shows `CREATE_COMPLETE`, copy **RoleArn**, **ExternalId** and **AccountId** from its **Outputs** tab.

**AWS CLI.** [`deploy/aws/create-read-only-role.sh`](../deploy/aws/create-read-only-role.sh) creates the same role with `aws iam create-role`, `aws iam attach-role-policy` (`SecurityAudit`), and `aws iam put-role-policy` (`OpenComplianceBackupRestoreReadOnly`), and prints its ARN:

```sh
deploy/aws/create-read-only-role.sh arn:aws:iam::111122223333:root "$external_id"
```

The trusted principal is the identity Open Compliance runs as. For a server in another account, use that account's role or user ARN. For a server reading its own account, trust the account itself (`arn:aws:iam::<account-id>:root`): then any identity of the account whose own policies allow `sts:AssumeRole` on the role can assume it, still only with the external ID.

### Local setup with an SSO or default profile

To read your own account from a local install, use your SSO or default profile as the source and assume the role in the same account:

```sh
aws configure sso --profile open-compliance-source   # once; choose the account and a permission set that may call sts:AssumeRole
aws sso login --profile open-compliance-source
export OPEN_COMPLIANCE_AWS_PROFILE=open-compliance-source
export AWS_REGION=eu-west-1
export OPEN_COMPLIANCE_AWS_WORKSPACE=<workspace-id>
export OPEN_COMPLIANCE_AWS_ACCOUNT_ID=111122223333
export OPEN_COMPLIANCE_AWS_ROLE_ARN=arn:aws:iam::111122223333:role/OpenComplianceReadOnly
export OPEN_COMPLIANCE_AWS_EXTERNAL_ID="$external_id"
```

Create the role with `TrustedPrincipalArn=arn:aws:iam::111122223333:root` as above. An SSO session expires; run `aws sso login` again when Verify connection reports that the role could not be assumed. With the default profile, leave `OPEN_COMPLIANCE_AWS_PROFILE` unset. With Docker Compose, add `deploy/compose/aws.yaml` if you pass `AWS_REGION` or `AWS_PROFILE`; for shared config or credentials files, set `AWS_CONFIG_FILE` and/or `AWS_SHARED_CREDENTIALS_FILE` in `.env` to the host file paths and add `deploy/compose/aws-config.yaml` (which mounts `AWS_CONFIG_FILE` read-only inside the container at `/run/secrets/aws_config`) and/or `deploy/compose/aws-credentials.yaml` (which mounts `AWS_SHARED_CREDENTIALS_FILE` read-only inside the container at `/run/secrets/aws_shared_credentials`). For an SSO session from `aws sso login`, also mount `~/.aws` (including `~/.aws/sso/cache`) read-only into the app container so the SDK can read the cached SSO tokens.

### Runs, schedule and results

Open **AWS account** in the evidence workspace as an operator. **Run now** starts a run of every test; the screen shows the run in progress and its results when it ends. One run reads the account at a time: while a run is in progress, scheduled or started with Run now, Run now says so and starts nothing. **Enable schedule** sets an interval of 1–168 hours; scheduled runs start at the next poll and repeat at that interval, in UTC, until the operator turns the schedule off. A run that cannot assume the role or cannot list Regions records every test as insufficient evidence; a run that reaches the end of its 180-second run lease records the tests not finished by then as insufficient evidence. The schedule carries on either way. While the connector is disconnected under **Connectors**, neither Run now nor the schedule reads the account. Each test records a connector check with the account, the Regions it read, its coverage and its observations. A Region that could not be read is named in the check and makes the result insufficient evidence, never a pass. Each check is exported and replayed offline like any connector check (see [Replay a connector check](#replay-a-connector-check)); a run that listed no Region records the account as the scope of every test. No check holds a credential or the external ID. GuardDuty and Security Hub are paid services: a Region where they are off is insufficient evidence, never a failure.

The root user, password policy and IAM user MFA tests read the IAM credential report. IAM builds it on request and reuses one younger than four hours, so a run asks for it first, reads everything else, and then checks it, waiting between checks by the AWS SDKs' documented backoff, until IAM says it is complete or the run's 180-second lease ends. If the lease ends first, only those five tests record insufficient evidence; every other test keeps its result.

The administrator MFA test and the custom policy test read `GetAccountAuthorizationDetails` to its last page: every user, group and role with its attached and inline policies, and the default version of every managed policy. A user is an administrator when AWS managed `AdministratorAccess`, or any policy with a statement that allows every action (`*`) on every resource (`*`), is attached to the user or to one of its groups, or embedded in either. A policy document that cannot be parsed, or an administrator the credential report does not list yet, leaves the result insufficient evidence unless another user or policy already fails; IAM regenerates the report at most once every four hours. The custom policy test reads customer managed policies that are attached to someone and every inline policy; AWS managed `AdministratorAccess` is counted by the administrator MFA test, not failed here.

The two port tests read every security group rule of each selected Region once. A rule fails when it is inbound, its source is `0.0.0.0/0` or `::/0`, and it allows a watched port over TCP, UDP or every protocol, a port range that contains the port included. The remote administration test watches ports 22 and 3389 (Security Hub CSPM EC2.53 and EC2.54) and names the network interfaces and instances that use each open group; the high-risk test watches the 24 ports of Security Hub CSPM EC2.19. Security Hub does not let anyone change either list, so neither is a setting. The volume test reads only volumes in use. The snapshot test fails on a snapshot of the account that every AWS account may restore, and on snapshot block public access that blocks only new sharing or is off; the AMI test fails on a public AMI of the account, disabled and deprecated ones included, and on AMI block public access that is off.

The RDS tests read the RDS API of each selected Region, for every engine it lists, Aurora, DocumentDB and Neptune included, and read each listing to its last page, once per Region for all the RDS tests of a run. The public access test reads `PubliclyAccessible` of every DB instance (`rds:DescribeDBInstances`, Security Hub CSPM RDS.2). The encryption test reads every DB instance and DB cluster (`rds:DescribeDBClusters` as well, RDS.3 and RDS.27), and the snapshot encryption test reads the account's automated and manual DB snapshots and DB cluster snapshots (`rds:DescribeDBSnapshots` and `rds:DescribeDBClusterSnapshots`, RDS.4). Both read `StorageEncryptionType` first: `sse-kms` and `sse-rds` (an AWS owned key) are encrypted and `none` is not, because a resource encrypted with an AWS owned key reports `StorageEncrypted` false; without the type, the flag decides: `Encrypted` on a DB snapshot, `StorageEncrypted` on the others. A DB instance of an Aurora, DocumentDB or Neptune cluster is judged by its DB cluster, because AWS says the cluster manages the encryption of its instances; one whose cluster is not among the DB clusters read is insufficient evidence. When the cluster listing fails, or leaves the encryption of a cluster unsaid, the evidence names `rds:DescribeDBClusters` and not `rds:DescribeDBInstances`, and the instances of those clusters are not judged a second time. The public snapshot test reads the account's manual DB snapshots and DB cluster snapshots and the restore attribute of each (`rds:DescribeDBSnapshotAttributes` and `rds:DescribeDBClusterSnapshotAttributes`, RDS.1): a snapshot every AWS account may restore (`all`) fails, one shared with named accounts does not. Automated snapshots cannot be shared, and snapshots other accounts share with this one are not read. An instance whose public access RDS does not report, an encryption state RDS does not report or document, or a restore attribute that could not be read is insufficient evidence that names the call and the resource. **Verify connection** probes each RDS action with a resource name that does not exist, so a probe reads nothing, and counts the permission as granted only when RDS answers that the resource was not found: a denial, `NotAuthorized` included, or any other error shows it as not granted.

The DocumentDB tests read the same RDS actions, so they need no other permission. The encryption test asks `rds:DescribeDBClusters` for clusters of the engine `docdb` and reads their encryption the same way (Security Hub CSPM DocumentDB.1). The snapshot test keeps the engine `docdb` snapshots of the account's manual DB cluster snapshots and judges the restore attribute of each (DocumentDB.3); the DocumentDB references say `DescribeDBClusterSnapshots` does not support filters, so it sends none. A cluster or snapshot of another engine is dropped, and one whose engine RDS does not report is insufficient evidence that names it. Elastic clusters, which have their own API, are not read.

The Neptune tests read the same way, with the engine `neptune` (Security Hub CSPM Neptune.1 and Neptune.3), and need no other permission either.

The resource policy tests read, in each selected Region, the access policy of every SQS queue and SNS topic, the key policy of every customer managed KMS key (AWS managed keys are left out), the resource-based policy of every Lambda function, and the repository policy of every private ECR repository. A statement that allows everyone (`"Principal": "*"` or `"AWS": "*"`) fails unless one of its conditions limits it, with fixed values, to an organization, account, principal, source ARN, VPC, VPC endpoint, user ID or a source IP range no broader than /8 (IPv4) or /32 (IPv6), the cases [S3 counts as not public](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html#access-control-block-public-access-policy-status). Deny statements are not counted. A wildcard or a policy variable in the value of an otherwise limiting condition, such as `aws:SourceAccount` set to `*`, limits nothing. For KMS keys and Lambda functions the statement is open to everyone and fails, as Security Hub CSPM KMS.5 and Lambda.1 treat it; for SQS queues, SNS topics and ECR repositories the resource is insufficient evidence that names the condition key, as SQS.3 and SNS.4 do. A negated, `IfExists` or set operator, a condition with no values, `NotPrincipal` or a condition key the test does not know also never counts as limiting access: the resource is insufficient evidence that names the condition key. A policy read that fails, or a policy that cannot be parsed, is a gap that names the call and the resource. Evidence names each resource by its name, and a key by its key ID, never by a URL, an ARN or the account ID. When a result lists more resources than a recorded result can hold, it first keeps the first read of each call that could not be read in each Region, so that the result names every such call, then each Region's most important finding of each kind; then the failures, the resources the test could not judge and the reads that left gaps follow in that order, with the Regions taking turns. A finding too large to fit is left out, and the ones after it that fit are still kept. A Region that leaves findings out ends with the number it left out, and a Region that lists none of its findings says how many it has. The default SNS topic policy, which limits everyone to the owner's account with `aws:SourceOwner`, passes. In a key policy, [`kms:CallerAccount`](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html#conditions-kms-caller-account) with a fixed account also limits a statement to that account. In a function policy, `lambda:FunctionUrlAuthType` and `lambda:InvokedViaFunctionUrl` never limit a statement, and a statement that lets Amazon S3 invoke the function fails unless `aws:SourceAccount` names the bucket owner with a fixed value (Security Hub CSPM Lambda.1); when its `aws:SourceAccount` condition uses a negated, `IfExists` or set operator, or has no values, the test cannot judge it and the function is insufficient evidence that names the key. The function URL test fails on every URL of a function or alias whose auth type is `NONE`.

The Systems Manager document test reads, in each selected Region, who each document the account owns is shared with, and the block public sharing setting `/ssm/documents/console/public-sharing-permission`. It judges the union of the accounts the two lists of `DescribeDocumentPermission`, `AccountIds` and `AccountSharingInfoList`, name. It fails on a document shared with every AWS account (`all`), and on a setting other than `Disable`; turning the block on does not unshare a document that is already public. A document whose sharing cannot be read, such as one shared through AWS RAM or one whose lists hold an entry that names no account, and a Region with no such setting are insufficient evidence that names the call and the document. Evidence never names the accounts a document is shared with.

The data at rest tests read, in each selected Region, every resource of their service that the account owns, each listing to its last page, and judge the encryption the service reports for each. A resource whose encryption the service did not report, or reported with a value its API reference does not document, is insufficient evidence that names the call and the resource, never a pass. The EFS test reads `Encrypted` of every file system `DescribeFileSystems` lists (Security Hub CSPM EFS.1 and EFS.8); EFS sets the page size, 100 file systems, itself. The ElastiCache test reads every Valkey and Redis OSS replication group `DescribeReplicationGroups` lists, 100 a page, the largest the reference allows (ElastiCache.4). It reads `StorageEncryptionType` first, because the ElastiCache reference names it the effective state and says encryption at rest can be on while `AtRestEncryptionEnabled` is false: `sse-elasticache` and `sse-kms` are encrypted and `none` is not. Without the type, only `AtRestEncryptionEnabled` true settles a group; false alone is insufficient evidence. The OpenSearch test lists every OpenSearch and Elasticsearch domain with `ListDomainNames`, which answers them all at once, and reads `EncryptionAtRestOptions.Enabled` of each with `DescribeDomain` (Opensearch.1 and ES.1); a domain `DescribeDomain` did not answer for is insufficient evidence that names it. The Redshift test reads `Encrypted` of every provisioned cluster `DescribeClusters` lists, 100 a page, the largest the reference allows (Redshift.10); Redshift Serverless is not read. The DAX test reads every cluster `DescribeClusters` lists, 100 a page, the largest the reference allows, and judges two settings on each (DynamoDB.3 and DynamoDB.7): `SSEDescription.Status` must be `ENABLED`, and `ClusterEndpointEncryptionType` must be `TLS`. A documented state other than those fails; a missing or undocumented value is insufficient evidence that names the cluster and the field. The AWS Backup test lists every backup vault with `ListBackupVaults` and then every recovery point of each vault with `ListRecoveryPointsByBackupVault`, both 1,000 a page, the largest the reference allows, and reads `IsEncrypted` of each (Backup.1). This is the one data at rest test where a value the service did not report is not insufficient evidence: the AWS Backup SDK reads a missing `IsEncrypted` as false, so that recovery point fails. A recovery point is named by the last part of its ARN, its resource type and its vault, never by an ARN that holds the account ID; a vault whose recovery points could not be read is insufficient evidence that names it.

The Redshift exposure tests judge the same `DescribeClusters` read as the Redshift encryption test, so each Region's clusters are listed once. One reads `PubliclyAccessible` of each cluster (Redshift.1). The other reads the cluster's port and VPC security groups and checks them against the Region's `DescribeSecurityGroupRules` read that the EC2 port tests use, so it needs no other permission (Redshift.15): an inbound rule from `0.0.0.0/0` or `::/0` that covers the port, for TCP or for every protocol, fails and is named with its group. Clients reach a cluster over TCP, so a UDP rule does not open its port. A cluster without its port or without a security group, or with a security group Redshift listed without its ID, is insufficient evidence that names it. The Redshift Serverless test reads `publiclyAccessible` of every workgroup `ListWorkgroups` lists, 100 a page, the largest the reference allows (RedshiftServerless.3).

The three AWS IAM Identity Center tests share one read per run across the selected Regions, reading each active instance from its authoritative `PrimaryRegion`, deduplicating replicated Regions against that primary Region, and recognizing Account Instances (`PermissionSetsEnabled: false`) without degrading connector health. `aws-identity-center-privileged-access-approved@1` checks every permission set with AWS managed `AdministratorAccess` or an inline full-admin (`*` on `*`) policy, expands both direct user assignments and assigned group memberships across every provisioned account, and compares unique principals against `approved_admin_principals`; assigned permission sets referencing uninspectable cross-account customer-managed policies, malformed inline policies, unresolved principals, unknown principal types, Account Instances, or an unset list evaluate as insufficient evidence while confirmed unapproved administrators fail. `aws-identity-center-leavers-deactivated@1` reconciles deduplicated Identity Store users against the latest complete HR people roster using `leaver_grace_days`; enabled users without an email address, users whose `UserStatus` AWS omits or leaves undocumented, an empty or email-less directory, or a missing/incomplete/conflicting HR roster evaluate as insufficient evidence (never passing), while a complete roster with zero leavers or only within-grace leavers evaluates as not applicable. `aws-identity-center-session-duration@1` parses each permission set's ISO-8601 `SessionDuration` against `max_session_duration_hours` (`1` to `12` hours); missing or unparseable durations and Account Instances fail closed as insufficient evidence and any permission set exceeding the configured limit fails.

The thirteen additional critical exposure and credential tests use permissions already covered by AWS managed `SecurityAudit` (no extra role policy is needed). `aws-s3-buckets-not-public@1` combines account-level and bucket-level Block Public Access with each bucket's `GetBucketPolicyStatus` (`IsPublic`) and `GetBucketAcl` (`AllUsers` and `AuthenticatedUsers`, ignoring `LogDelivery`), failing every effectively public bucket with its name, Region, and reasons (policy, ACL, and bucket-level Block Public Access off); intentionally public buckets are handled through standard check exceptions with a documented reason rather than a separate allow-list. `aws-autoscaling-launchconfig-no-public-ip@1` fails launch configurations with `AssociatePublicIpAddress` true and records insufficient evidence when it is omitted (subnet default applies). The four Amazon Bedrock AgentCore tests verify `networkMode=VPC` on in-scope runtimes (skipping capacity-provider runtimes), `CUSTOM_JWT` or `AWS_IAM` on gateways (failing `NONE` and recording `AUTHENTICATE_ONLY` as insufficient evidence for review), `VPC` on custom browsers, and `VPC` on custom code interpreters (failing `PUBLIC` and `SANDBOX`). `aws-codebuild-no-plaintext-aws-credentials@1` batches up to 100 projects per `BatchGetProjects` call, inspects only variable names and types (never values), fails `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY` with type `PLAINTEXT` or omitted, and reports `projectsNotFound` as insufficient evidence. `aws-dms-replication-instance-not-public@1` checks `PubliclyAccessible` on DMS replication instances; `aws-emr-primary-node-no-public-ip@1` inspects non-terminated primary (`MASTER`) nodes of `RUNNING` and `WAITING` EMR clusters using `DescribeCluster`'s `InstanceCollectionType`; `aws-emr-block-public-access@1` requires `BlockPublicSecurityGroupRules=true` with no permitted port other than 22; `aws-opensearch-in-vpc@1` shares the single OpenSearch `ListDomainNames` and `DescribeDomain` read with `aws-opensearch-encrypted-at-rest@1` and fails domains lacking `VPCOptions`; `aws-msk-not-public@1` checks `PublicAccess.Type=DISABLED` on provisioned MSK clusters (skipping serverless clusters); and `aws-sagemaker-notebook-no-direct-internet@1` checks `DirectInternetAccess=Disabled` on every SageMaker notebook instance.

### The tests and their starter controls

| Test | Starter controls |
| --- | --- |
| S3 Block Public Access for the account | Data masking and leakage prevention, Access control rules |
| CloudTrail logging in every selected Region | Logging and monitoring |
| Root user MFA | Two-step verification for administrators, Privileged access restricted |
| No root access keys | Privileged access restricted, Authentication standard |
| IAM password policy | Authentication standard |
| GuardDuty in every selected Region | Logging and monitoring |
| EBS encryption by default | Encryption in transit and at rest |
| IAM Access Analyzer in every selected Region | Data masking and leakage prevention |
| AWS Config recorder in every selected Region | Configuration and operating procedures, Asset inventory, Logging and monitoring |
| Security Hub in every selected Region | Configuration and operating procedures, Logging and monitoring |
| MFA for IAM users with a console password | Authentication standard, Two-step verification for administrators |
| MFA for IAM administrators | Two-step verification for administrators, Privileged access restricted |
| No custom policy grants full administrator access | Privileged access restricted, Access control rules |
| No remote administration port open to the internet | Network security |
| No high-risk port open to the internet | Network security |
| Attached EBS volumes encrypted | Encryption in transit and at rest |
| No public EBS snapshots | Data masking and leakage prevention |
| No public AMIs | Data masking and leakage prevention |
| No publicly accessible RDS instance | Network security, Data masking and leakage prevention |
| RDS instances and clusters encrypted at rest | Encryption in transit and at rest |
| No public RDS or Aurora snapshots | Data masking and leakage prevention |
| RDS and Aurora snapshots encrypted | Encryption in transit and at rest |
| DocumentDB clusters encrypted at rest | Encryption in transit and at rest |
| No public DocumentDB snapshots | Network security, Data masking and leakage prevention |
| Neptune clusters encrypted at rest | Encryption in transit and at rest |
| No public Neptune snapshots | Network security, Data masking and leakage prevention |
| No public SQS queue policies | Access control rules, Network security, Data masking and leakage prevention |
| No public SNS topic policies | Access control rules, Network security, Data masking and leakage prevention |
| No public KMS key policies | Data masking and leakage prevention, Encryption in transit and at rest |
| No public Lambda function policies | Network security, Access control rules |
| Lambda function URLs require IAM authentication | Network security, Access control rules |
| No public ECR repository policies | Data masking and leakage prevention, Access control rules |
| No public Systems Manager documents | Data masking and leakage prevention, Access control rules |
| EFS file systems encrypted at rest | Encryption in transit and at rest |
| ElastiCache replication groups encrypted at rest | Encryption in transit and at rest |
| OpenSearch domains encrypted at rest | Encryption in transit and at rest |
| Redshift clusters encrypted at rest | Encryption in transit and at rest |
| DAX clusters encrypted at rest and in transit | Encryption in transit and at rest |
| AWS Backup recovery points encrypted | Encryption in transit and at rest, Backups and restore tests |
| No publicly accessible Redshift cluster | Network security, Data masking and leakage prevention |
| No Redshift cluster port open to the internet | Network security, Data masking and leakage prevention |
| No publicly accessible Redshift Serverless workgroup | Network security, Data masking and leakage prevention |
| Amazon Inspector vulnerability remediation SLAs | Vulnerability management |
| AWS Backup vault access restricted to backup administrators | Access control rules, Backups and restore tests |
| Amazon Inspector vulnerability scanning cadence | Vulnerability management |
| Legacy Windows features disabled on SSM-managed servers | Configuration and operating procedures |
| Application control compliance on SSM-managed servers | Configuration and operating procedures |
| Vendor-supported operating systems on SSM-managed servers | Vulnerability management, Configuration and operating procedures, Licensed and vendor-supported software lifecycle |
| Latest or previous operating system releases on SSM-managed servers | Vulnerability management, Configuration and operating procedures |
| AWS Backup plan retention and recent job completion | Backups and restore tests |
| AWS Backup periodic restore testing | Backups and restore tests |
| AWS Backup Vault Lock immutability in Compliance mode | Backups and restore tests |
| AWS Backup vault encryption and replication resilience | Backups and restore tests |
| Centralised CloudWatch logging of application control events | Logging and monitoring |
| S3 backup buckets protected with Object Lock Compliance mode | Backups and restore tests |
| Supported runtimes on AWS Lambda and Amazon EKS | Vulnerability management |
| AWS IAM Identity Center privileged access approved | Privileged access restricted |
| AWS IAM Identity Center accounts disabled or removed for leavers | Access removal for leavers and movers |
| AWS IAM Identity Center permission set session duration | Authentication standard |
| No S3 bucket allows public read or write access | Data masking and leakage prevention, Access control rules |
| Auto Scaling launch configurations do not assign public IP addresses | Network security, Data masking and leakage prevention |
| Bedrock AgentCore runtimes use VPC network mode, not public | Network security |
| Bedrock AgentCore gateways require inbound authorization | Authentication standard, Access control rules, Network security |
| Bedrock AgentCore custom browsers do not use public network mode | Network security |
| Bedrock AgentCore custom code interpreters use a private network configuration | Network security |
| CodeBuild projects do not hold AWS access keys in environment variables | Authentication standard, Secure development practices |
| DMS replication instances are not publicly accessible | Network security, Data masking and leakage prevention |
| EMR primary nodes have no public IP address | Network security, Data masking and leakage prevention |
| EMR block public access is on in each Region | Network security, Access control rules |
| OpenSearch and Elasticsearch domains are inside a VPC | Network security, Data masking and leakage prevention |
| MSK clusters have public access disabled | Network security, Data masking and leakage prevention |
| SageMaker notebook instances have no direct internet access | Network security |

### Check it works

1. Add the settings above, start the app and sign in as an operator of the workspace. **Setup check** shows the AWS account as reachable.
2. Open **AWS account** and choose **Verify connection**. It assumes the role, confirms the account, lists the Regions a run reads and probes every permission. Every permission should show as granted.
3. Choose **Run now**. When the run ends, each test shows its latest result: passed, failed, insufficient evidence or not applicable, with the Regions that could not be read.
4. Open a result to read its check with its observations, or find the checks under **Evidence** and in **Tests**, where each AWS test lists the controls and framework requirements it supports.
5. Set a schedule so the tests keep running.

## Google Workspace setup

The Google Workspace connector collects Directory 2-Step Verification evidence for the administrator roster an operator confirms, and ten tenant-wide tests: whether every active user is enrolled in 2-Step Verification, whether the number of super admins is in range, whether 2-Step Verification enforcement is in force for every organizational unit and group that has a policy, whether the accounts of the people an HR connector records as having left are suspended, whether managed Chrome browser security policies are enforced, whether managed ChromeOS and mobile devices run vendor-supported OS releases, whether managed ChromeOS and mobile devices run latest or previous OS releases, whether managed Chrome browsers and extensions are vendor-supported, whether required system-defined security alert rules are active and routed to Alert Center and monitored recipients, and (with opt-in Alert Center service-account auth) whether Google Workspace Alert Center security alerts are triaged within operator SLAs. After an operator's consent it collects on a schedule without a browser, using a refresh token that Open Compliance keeps encrypted.

### Connect Google Workspace step by step

The **Connect Google Workspace** form asks for three values: **Customer ID**, **OAuth client ID** and **OAuth client secret**. This takes about fifteen minutes. You need a **super admin** account of your Google Workspace (or Cloud Identity) organization, and the address people use to open Open Compliance. Google sends you back only to an HTTPS address, or to `http://localhost` on your own computer.

**1. Copy your Customer ID**

1. Open the [Google Admin console](https://admin.google.com) as a super admin.
2. Go to [**Account** > **Account settings** > **Profile**](https://knowledge.workspace.google.com/admin/getting-started/find-your-customer-id). This requires the **Domain settings** privilege.
3. Copy **Customer ID**, such as `C01234567`. Do not use `my_customer`.

**2. Choose a Google Cloud project**

1. Open the [Google Cloud console](https://console.cloud.google.com) with the same account.
2. In the project picker, choose a project that belongs to your organization, or choose **New project** and keep your organization as its **Location**.

**3. Turn on four APIs**

In **APIs & Services** > **Library**, search for each API and choose **Enable**:

- **Admin SDK API**
- **Cloud Identity API**
- **Chrome Policy API**
- **Chrome Management API**

Or in Cloud Shell:

```sh
gcloud services enable admin.googleapis.com cloudidentity.googleapis.com \
  chromepolicy.googleapis.com chromemanagement.googleapis.com --project my-project
```

These APIs need no extra licence. Without the Chrome APIs only the Chrome and device tests read insufficient evidence. The command on the connector's page also turns on the **Google Workspace Alert Center API** (`alertcenter.googleapis.com`), used only by the optional Alert Center test below; it does no harm when that test is not set up.

**4. Set up the consent screen**

1. Go to **Google Auth Platform** > **Branding** (older consoles: **APIs & Services** > **OAuth consent screen**). Choose **Get started** if it asks.
2. **App name**: `Open Compliance`. **User support email**: your address. Choose **Next**.
3. **Audience**: choose **Internal**. Only accounts of your organization can then approve it, and Google does not review the app. Choose **Next**.
4. Enter a contact email, accept the policy and choose **Create**.
5. Go to **Data Access** > **Add or remove scopes**. Under **Manually add scopes**, paste these nine lines, choose **Add to table**, then **Update** and **Save**:

   ```text
   https://www.googleapis.com/auth/admin.directory.user.readonly
   https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly
   https://www.googleapis.com/auth/admin.directory.group.member.readonly
   https://www.googleapis.com/auth/cloud-identity.policies.readonly
   https://www.googleapis.com/auth/admin.directory.orgunit.readonly
   https://www.googleapis.com/auth/chrome.management.policy.readonly
   https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly
   https://www.googleapis.com/auth/admin.directory.device.mobile.readonly
   https://www.googleapis.com/auth/chrome.management.reports.readonly
   ```

   All nine are read-only. Step 2 of the server steps below says what each one reads.

**5. Create the OAuth client**

1. In Open Compliance, open **Connectors** > **Google Workspace** and choose **Connect Google Workspace**. The top of the form shows the redirect address to add, such as `https://compliance.example.com/api/connectors/google-workspace/callback`. Copy it and leave the form open.
2. In the Google Cloud console, go to **Google Auth Platform** > **Clients** (older consoles: **APIs & Services** > **Credentials** > **Create credentials** > **OAuth client ID**). Choose **Create client**.
3. **Application type**: **Web application**. **Name**: `Open Compliance`.
4. Under **Authorized redirect URIs**, choose **Add URI** and paste the address from the form. Leave **Authorized JavaScript origins** empty.
5. Choose **Create**. Copy the **Client ID** and the **Client secret** now: Google [shows the secret only at creation](https://developers.google.com/identity/protocols/oauth2/web-server).

**6. Connect it in Open Compliance**

1. Back in the form, paste **Customer ID**, **OAuth client ID** and **OAuth client secret**, and choose **Save and connect**.
2. On the **Google Workspace** page, choose **Connect Google Workspace**, then **Continue to Google**.
3. Sign in as a super admin and choose **Allow**. Only a super admin can read the 2-Step Verification policies.
4. Google sends you to **Finish connecting Google Workspace**. Choose **Collect administrator evidence**. The browser returns to **Google Workspace** with the first run.

**7. Check that it works**

1. The first run lists every administrator under **Administrator roster**. Accept or exclude each one ([Administrator roster](#administrator-roster)), then choose **Run again**. Until then the run reads incomplete.
2. Choose **Enable schedule** so Google Workspace is read without you. The schedule needs the server's encryption secret; the cloud installer always sets one.
3. Connected looks like this: the page reads **Connected · Verified** with the time of the last complete run, and each test lists its result under **Tests**.

| What you see | What to do |
| --- | --- |
| Google shows `redirect_uri_mismatch` | The redirect URI in the client differs from the address the form shows. Check `https`, the host name, and that there is no trailing `/`. |
| Google shows `org_internal` | You signed in with an account outside the organization. Sign in with your work super admin account. |
| Google says the app is blocked by your administrator | In the Admin console, go to **Security** > **Access and data control** > **API controls**, and turn on **Trust internal, domain-owned apps**, or mark the client ID as **Trusted** under **Manage Third-Party App Access**. |
| The page lists missing scopes | Add those scopes under **Data Access**, then choose **Reconnect** and allow again. |
| The 2-Step Verification policy test reads insufficient evidence | Approve as a super admin, and check that the Cloud Identity API is on. |
| The form says the address must be HTTPS | Open Compliance must answer on HTTPS, or on `http://localhost` for a test on your own computer. |

The Alert Center triage test is optional and set up on the server only: follow [Opt-in Alert Center service-account setup](#opt-in-alert-center-service-account-setup-domain-wide-delegation). Without it that one test reads insufficient evidence and every other test runs.

The numbered steps below set the same connector up on the server instead.

1. Select an organization-owned Google Cloud project and enable the Admin SDK API, the Cloud Identity API, the Chrome Policy API, and the Chrome Management API.
2. Configure the OAuth audience with exactly these read-only scopes, and nothing broader:
   - `https://www.googleapis.com/auth/admin.directory.user.readonly` reads each account's `isEnrolledIn2Sv`, `isEnforcedIn2Sv`, `isAdmin`, `suspended`, `archived`, `orgUnitPath` and `lastLoginTime` fields, and its `primaryEmail` and `name.fullName` so operators decide on people rather than numeric IDs. It also reads the account's `aliases` and `nonEditableAliases`, the other addresses the leaver test matches a work email to. It reads every user of the customer for the enrollment, super admin count and leaver tests, and the roster accounts for the administrator test.
   - `https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly` reads roles and role assignments, which name super admins and delegated administrators.
   - `https://www.googleapis.com/auth/admin.directory.group.member.readonly` reads the members of groups that hold an administrator role.
   - `https://www.googleapis.com/auth/cloud-identity.policies.readonly` reads the 2-Step Verification enforcement policies and system-defined security alert rules (`rule.system_defined_alerts`) through the Cloud Identity Policy API (`policies.list`), which show whether enforcement is in force (or only scheduled to start) for each organizational unit and group, and whether required built-in security alert rules are active and routed to Alert Center and monitored recipients. Only a super admin can read policies.
   - `https://www.googleapis.com/auth/admin.directory.orgunit.readonly` reads the customer's organizational units so the Chrome browser policy test evaluates every unit.
   - `https://www.googleapis.com/auth/chrome.management.policy.readonly` reads resolved Chrome browser and ChromeOS user policies through the Chrome Policy API (`policies:resolve`) for hardening, ad-blocking, legacy plugin blocking, and mandatory policy enforcement.
   - `https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly` reads managed ChromeOS devices, their operating system versions, last sync times, and vendor auto-update expiration dates.
   - `https://www.googleapis.com/auth/admin.directory.device.mobile.readonly` reads managed mobile devices, their operating system versions, and last sync times.
   - `https://www.googleapis.com/auth/chrome.management.reports.readonly` reads Chrome browser version counts and installed Chrome app and extension inventories through the Chrome Management API.
   The consenting account must be a super admin. The Admin SDK Directory API, Cloud Identity Policy API, Chrome Policy API, and Chrome Management API need no licence beyond the Google Workspace or Cloud Identity subscription itself. Directory, Policy, and Chrome checks use Web OAuth2 without domain-wide delegation or a service account. The opt-in Alert Center triage check (`google-workspace.alert-center-alerts-triaged`) uses a separate Google Cloud service account with domain-wide delegation strictly limited to `https://www.googleapis.com/auth/apps.alerts` (see below); omitting it degrades only that check without affecting any other Google Workspace check. A connection made before newer scopes were added does not hold them: the Google Workspace screen lists any missing scopes, and an operator reconnects to approve them. Until then the tests that need those scopes record insufficient evidence naming the missing scope, and the other tests run as before.
3. Create a **Web application** OAuth client. Register the exact public HTTPS origin followed by `/api/connectors/google-workspace/callback` as an authorized redirect URI.
4. Set the connector workspace ID, literal Google customer ID and client ID on the server. Put only the OAuth client secret value in a private file readable by the app container's UID 10001. Use the connector overlay to mount it read-only.
5. For scheduled collection, set `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` (see [handoff signing](offline-verification.md#verify-an-audit-handoff-package-offline); the same server secret is used). Without it the screen says up front that scheduled collection is not set up, and each collection needs an operator to approve access in Google.

```sh
export OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE=/secure/open-compliance/google-client-secret
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/google-workspace.yaml run --rm --no-deps app check-deployment
```

Use the same project and overlay files when starting the deployment. Add any database or CA overrides used by that installation. With a current database and valid settings, preflight reports `googleWorkspace: configured`. A live acceptance run also requires completing operator consent against a test tenant and verifying the resulting check. [Create a Google Cloud project](https://developers.google.com/workspace/guides/create-project) · [Create access credentials](https://developers.google.com/workspace/guides/create-credentials) · [Directory API scopes](https://developers.google.com/workspace/admin/directory/v1/guides/authorizing) · [Directory API limits](https://developers.google.com/workspace/admin/directory/v1/limits)

### Opt-in Alert Center service-account setup (domain-wide delegation)

Google's [Alert Center API](https://developers.google.com/workspace/admin/alertcenter/guides/prerequisites) requires a Google Cloud service account with domain-wide delegation impersonating a Workspace administrator who has Alert Center view privilege. This configuration is opt-in: when both settings below are omitted, only `google-workspace.alert-center-alerts-triaged` records insufficient evidence (`missing_permission`), while the other Google Workspace checks and connection health continue unchanged.

1. In your organization-owned Google Cloud project, enable the **Google Workspace Alert Center API** (`alertcenter.googleapis.com`).
2. Create a dedicated service account with no Google Cloud IAM roles and download its JSON key file. Mount the key file read-only for the app container's UID 10001; it is read per run and wiped from memory after signing.
3. In Google Admin console under **Security** > **Access and data control** > **API controls**, choose [**Manage Domain Wide Delegation**](https://developers.google.com/identity/protocols/oauth2/service-account#delegatingauthority) > **Add new** and add the service account's unique Client ID and grant **only** `https://www.googleapis.com/auth/apps.alerts` (and no broader scope).
4. Set both server variables together:
   - `OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE`: container path to the service account JSON key file.
   - `OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN`: primary email of a Google Workspace administrator with Alert Center view privilege (used as the JWT `sub` claim).

Collection calls `GET https://alertcenter.googleapis.com/v1beta1/alerts` ([Alert Center `alerts.list` reference](https://developers.google.com/workspace/admin/alertcenter/reference/rest/v1beta1/alerts/list)), following `nextPageToken` until absent and retrying HTTP 503 quota errors with exponential backoff starting at 5 seconds ([Alert Center usage limits](https://developers.google.com/workspace/admin/alertcenter/guides/limits)). Private keys and bearer tokens are never stored in the database, logged, returned in responses, or written to receipts.

### Consent and the encrypted refresh token

Register the installation's exact public origin followed by `/api/connectors/google-workspace/callback` as the Google client redirect. Set `OPEN_COMPLIANCE_GOOGLE_WORKSPACE`, `OPEN_COMPLIANCE_GOOGLE_CUSTOMER` and `OPEN_COMPLIANCE_GOOGLE_CLIENT_ID`. Mount the client secret read-only and point `OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE` to its container path.

A signed-in workspace operator starts a collection on the Google Workspace screen (`POST /api/connectors/google-workspace/start` from the application origin) and approves the read-only scopes in Google. After consent the operator confirms collection in the same browser. Each attempt expires after ten minutes. Starting again replaces the previous attempt for that session. The API consumes the verifier before contacting Google and rechecks operator access before saving anything.

When the encryption secret is set, consent asks Google for offline access and Open Compliance keeps the refresh token Google returns. The token is sealed with AES-256-GCM under a key derived from the server secret with HKDF-SHA256 and the info string `open-compliance/google-refresh-token/v1`, with a fresh nonce for every seal and the workspace and connection bound in as associated data. Only the sealed bytes are stored in PostgreSQL; the token never appears in a response, log, Activity entry, export or backup listing. A later consent replaces the stored token. Back the secret up with the database: a token sealed under a lost or changed secret cannot be opened, and the next scheduled run treats it as revoked.

`GET /api/connectors/google-workspace/status` returns, for operators only, whether scheduled collection is available, the stored grant (who consented, when, and the scopes Google granted, never the token), scopes the grant lacks, connection health, the schedule and the administrator roster. Activity records each consent and the collection it ran, each schedule change, roster decision and disconnect. Scheduled runs, like scheduled GitHub runs, are recorded as runs and checks, not as Activity under a person's name.

### Scheduled collection

An operator enables the schedule on the Google Workspace screen (`PUT /api/connectors/google-workspace/schedule` with `intervalHours` from 1 to 168). The same poll, lease and fence that run scheduled GitHub collection run it. Each due run refreshes an access token from the stored refresh token, reads role assignments and the roster accounts, and records the result through the shared check contract with the run time, the roster size and the coverage. Google quota errors (`429`, or `403` with a rate-limit reason) are retried with exponential backoff that honours `Retry-After`; a collection that still hits the limit records partial coverage with the `rate_limit` reason. Every list is read until Google returns no page token, including empty pages that still carry one.

### Administrator roster

Each collection reads every role assignment: super admins and delegated administrators, assigned directly or through a group (whose members are read with derived membership). The result is compared with the roster an operator confirmed, and every difference is listed on the screen:

- **New administrator, not yet in roster**, with one of four causes the status names: it became an administrator after the roster was set up; it was excluded and now holds a role the exclusion did not cover (shown with the earlier exclusion and its reason); it was excluded or removed, stopped being an administrator and is one again; or, on an upgraded install, it was not in the list the upgrade started the roster from.
- **Removed**: in the roster but no longer holds an administrator role.
- **Unexpected**: already an administrator at the first complete read of an install with no seeded roster, but not in the roster.

The roster never changes on its own. An operator accepts each difference or excludes the account from the checked population, with a reason (`POST /api/connectors/google-workspace/roster/{userId}`). An exclusion covers the roles the account held when it was decided: when the account gains another role, or drops out of the roles Google reports and comes back, it is a difference again. An operator returns an excluded account to the roster with the same request (`accept`) and a reason. Accepting a removed administrator keeps it as removed, with the reason. An exclusion request carries the roles the operator was shown; when Google reported other roles since, the server answers 409 and the drawer shows the current roles to review again. Every decision is kept with its reason, who decided and when; the review drawer lists the account's earlier decisions, and Activity names the account, the decision and its reason. Coverage is complete only when the list of differences is empty and every roster account was read; a missing scope or an unread account makes coverage partial, and partial coverage never passes.

The check evaluates enrollment (`isEnrolledIn2Sv`) and enforcement (`isEnforcedIn2Sv`) as separate parts: an account that is enrolled but not enforced fails the enforcement part, and both counts are shown. Suspended and archived roster accounts cannot sign in; they are listed on their own and not evaluated.

### Tests over every user and the enforcement policy

Each collection also lists every user of the customer (500 per page, until Google returns no page token) and every 2-Step Verification enforcement and system-defined alert policy, and records ten tenant-wide test results through the shared check contract. Each result is pinned to its rule version, the customer and the run, and each is mapped to the starter controls that use it. A suspended or archived account cannot sign in and is counted, not judged.

| Test | Passes when | Fails when | Insufficient evidence when |
| --- | --- | --- | --- |
| All active users enrolled in 2-Step Verification (`google-workspace.all-users-2sv@2`) | Every active account outside the excluded ones has `isEnrolledIn2Sv` true. | One active account is not enrolled; the result names it, its organizational unit and whether enforcement is on. | The user list could not be read in full or the user scope was not granted, or there is nobody to judge, or an active user is not enrolled while Excluded accounts is not set. |
| Super admin count in range (`google-workspace.super-admin-count@2`) | The number of active super admins, break-glass accounts left out, is at least the minimum and at most the maximum. | The count is below the minimum or above the maximum; the result lists each counted account with its last sign-in. | The user list could not be read in full or the user scope was not granted, or the list is empty, or Break-glass accounts is not set and leaving out some counted accounts could change the verdict. |
| 2-Step Verification enforcement in force (`google-workspace.2sv-enforced-policy@2`) | An organizational unit has a policy of its own, every organizational unit and group with a policy of its own has an enforcement start time that has passed, and every active account reports enforcement on. | A unit or group has no start time, one still in the future, or the start of 1970, which means enforcement is off; only groups have a policy and no organizational unit does; an active account reports enforcement off, also when the policies could not be read; or there is no policy and an account shows it. | The policies or the user list could not be read, the policy scope was not granted, Google refused the policy list because the account is not a super admin or the Cloud Identity API is not enabled, or a start time could not be read; or Excluded accounts is not set and leaving out the active accounts without enforcement could change the verdict. A failure found in partial data stays a failure. |
| Accounts of people who left are suspended (`google-workspace.leavers-suspended@1`) | Every person the latest people roster records as having left has no account, or a suspended or archived one, or is not due yet, and at least one person was judged. | A person who left still has an account that can sign in after their end date plus the leaver grace days; the result names the person's work email, the account and how many days have passed. | The user list could not be read in full or is empty, no HR connector has recorded a roster, the latest roster was not read in full, or a person who left has no work email, or has an account that can still sign in after their end date while Leaver grace days is not set, no end date is recorded, or the account is reached by more than one person on the roster, or the work email by more than one account. |
| Managed Chrome browser security policies enforced (`google-workspace.chrome-browser-policies@1`) | Every organizational unit enforces mandatory Chrome hardening, intrusive ads blocking, default extension blocking, a force-installed approved ad-blocker extension, and every operator-required schema, with no legacy plugins and no recommended-only security policies. | Any organizational unit omits or weakens a required mandatory policy, permits legacy plugins, lacks a force-installed approved ad-blocker, or sets a security policy as recommended-only. | The OrgUnits or Chrome Policy scope was not granted, Google refused or could not answer, no organizational units or Chrome policies exist, or required settings are unset while no other violation was found. |
| Managed ChromeOS and mobile devices run vendor-supported OS releases (`google-workspace.chromeos-mobile-os-eol@2`) | Both device inventories were read in full, maximum sync age is set, every active ChromeOS device has a current or future `autoUpdateThrough` (or fallback `autoUpdateExpiration` / `supportEndDate`), and every active ChromeOS and mobile device has fresh `lastSync` telemetry and a vendor end-of-support date on or after the run's UTC date in the shipped lifecycle catalog or `support_date_overrides` (`ISM-1501`). | Any active ChromeOS device is past `autoUpdateThrough` (or fallback `autoUpdateExpiration` / `supportEndDate`), even with settings unset or missing mobile scope, or any active device runs an OS past its end-of-support date. | Either device scope was not granted, Google refused or could not answer, no active devices exist, required fields are blank, `lastSync` is future or stale, `max_sync_age_days` is unset, or a device runs an OS without a published fixed end-of-support date (such as Android, iOS, or iPadOS) without an override. |
| Managed ChromeOS and mobile devices run latest or previous OS release (`google-workspace.chromeos-mobile-os-release-currency@1`) | Both device inventories were read in full, maximum sync age is set, and every active ChromeOS and mobile device has fresh `lastSync` telemetry and runs a latest or previous (N or N-1) release in the shipped lifecycle catalog or `release_currency_overrides` (`ISM-1407`, judged apart from `ISM-1501`). | Any active ChromeOS or mobile device runs an OS classified as older than the vendor's latest or previous release. | Either device scope was not granted, Google refused or could not answer, no active devices exist, OS version or `lastSync` is blank/future/stale, `max_sync_age_days` is unset, or an OS is unmapped without an override. |
| Managed Chrome browsers and extensions are vendor-supported (`google-workspace.chrome-browser-version-extensions@2`) | Both Chrome Management reports were read in full, every active managed Chrome browser major version has a vendor end-of-support date on or after the run's UTC date in the shipped lifecycle catalog or `support_date_overrides`, no Adobe Flash Player is installed (matched by Chromium PepperFlash component IDs and canonical Flash product names), and no flagged unsupported extension is installed across browser devices, ChromeOS users, or managed profiles (`ISM-1704`). | Any active managed Chrome browser major version is past its end-of-support date, Adobe Flash Player is installed, or any flagged unsupported extension is installed (including disabled apps still present on disk under `ISM-1704`). | The Chrome Management reports scope was not granted, Google refused or could not answer, no active browsers were reported, a version cannot be parsed or is unmapped without an override, or the unsupported extension list is unset while extensions exist. |
| Google Workspace Alert Center alerts triaged within SLA (`google-workspace.alert-center-alerts-triaged@1`) | Alert Center service-account config is present, `alerts.list` was read to the last page, required SLA settings are configured, and zero non-deleted (`deleted != true`) alerts at or above `min_severity` remain `NOT_STARTED` beyond their severity triage SLA (or `IN_PROGRESS` beyond `max_in_progress_hours` when set) from `createTime`. | Any non-deleted alert at or above `min_severity` remains `NOT_STARTED` older than its configured severity triage SLA from `createTime`, or `IN_PROGRESS` older than `max_in_progress_hours` when set. | Service-account config or `apps.alerts` DWD authorization is missing, the Alert Center API is disabled (HTTP 403), HTTP 503/429 exceeds the retry budget, `nextPageToken` pagination truncates, required SLA settings are unset, or an open non-deleted alert has empty `metadata.severity` while `empty_severity_policy` is unset. Partial automated evidence for `ISM-1228`. |
| System-defined security alert rules are active and email monitored recipients (`google-workspace.system-alert-notifications@1`) | Cloud Identity `policies.list` (`rule.system_defined_alerts`) was read to the last page with `cloud-identity.policies.readonly`, `required_alert_rules` is configured, and every required alert rule is `ACTIVE`, has `alertCenterConfig.status = ENABLED`, and emails at least one recipient (matching `approved_recipients` when configured). | Any required alert rule is missing, `INACTIVE`, has Alert Center delivery `DISABLED`, has empty email `recipients`, or has no recipient matching `approved_recipients` when configured. | The `cloud-identity.policies.readonly` scope was not granted, Google refused with HTTP 403 (e.g. non-super-admin), HTTP 429 exceeded retries, a response mismatched the customer or setting type, `nextPageToken` pagination truncated, a required rule's fields were unreadable, or `required_alert_rules` is unset. Narrow supporting check for `ISM-0123`. |

The leaver test reads no HR system itself: it reads the latest people roster an HR connector recorded for the workspace (today, the roster of the latest Rippling run; see "Rippling setup"), so the HR connector must serve the same workspace as Google Workspace. Each person the roster records as having left is matched to the account whose primary email or one of whose aliases is their work email, without regard to case. A person with no account under that email passes, and so does a suspended or archived account. An account that can still sign in counts against the person once their end date plus the leaver grace days is before the day of the run; until then the person is not due yet, and when nobody who left is due the result is not applicable. Leaver grace days has no default: while it is not set, a person whose account can still sign in after their end date is undecided, the result records insufficient evidence with partial coverage and an evidence gap that says so, and every other person is judged as with any value. An empty user list is an evidence gap too, never a result that judges anyone. The result names the roster it read, when it was read and from which HR system. A complete roster keeps deciding this test until a newer run of the HR connector replaces it, so check the roster's date on the result. A roster read in part lists nobody, so the result is insufficient evidence until the HR connector reads the whole roster again.

An incomplete listing or a scope Google did not grant is never a pass. The result names the missing scope, with the coverage reason (`missing_permission`, `rate_limit` or `source_unavailable`) recorded on the check. Google's own default policies are counted and not judged. A group's policy is judged within the organizational unit it is scoped to, and never takes the place of the unit's own policy or of another group's. Google applies the policy of a unit to the units below it that set none of their own, so the enforcement test also judges each active account's own `isEnforcedIn2Sv`, which Google derives from every policy that applies to it. The result shows how many accounts of each organizational unit are not covered.

Each test's settings are set on its own page under **Tests**, in its **Settings** section, by a member whose presets grant `test_settings` (administrators and compliance managers). Every change is recorded in Activity with the value before and after it, and applies from the next run. Each result records the values it was judged with, and replay judges with those recorded values, never the current ones.

| Test | Setting | Meaning | Default |
| --- | --- | --- | --- |
| All active users enrolled | Excluded accounts | Google Directory user IDs the test does not judge, such as service accounts. The result lists each as excluded. | None: not set until an operator sets it or confirms none |
| Enforcement in force | Excluded accounts | The same, for the enforcement test. | None: not set until an operator sets it or confirms none |
| Super admin count | Break-glass accounts | Google Directory user IDs of the emergency super admin accounts the count leaves out. | None: not set until an operator sets it or confirms none |
| Super admin count | Super admins allowed | The fewest and the most active super admins that pass. | 2 to 8, from the CISA SCuBA Google Workspace baseline (GWS.COMMONCONTROLS.6.2v1: two to eight super admin accounts) |
| Accounts of people who left | Leaver grace days | The whole days after a person's end date that the account of someone who left may still sign in; 0 means the day after the end date. | None: not set until an operator sets it, because the research states no value |
| Managed Chrome browser security policies enforced | Approved ad-blocker extensions (`ad_blocker_extension_ids`) | 32-character Chrome Web Store extension IDs of approved ad blockers that every organizational unit must force-install (ISM-1485). | None: not set until an operator sets it |
| Managed Chrome browser security policies enforced | Additional required Chrome policy schemas (`required_policy_schemas`) | Additional mandatory `chrome.users.*` policy schemas from your ASD/vendor browser hardening baseline required on every organizational unit (ISM-1412, ISM-1585). | None: not set until an operator sets it or confirms none |
| Managed ChromeOS and mobile devices run vendor-supported OS releases | OS support-date overrides (`support_date_overrides`) | Optional per-workspace overrides to the shipped lifecycle catalog for `ISM-1501` formatted as `<platform>:<version>=<YYYY-MM-DD>` (for example `chromeos:150=2027-03-23`, `android:16=2028-06-01`, `ios:26=2028-09-30`). | Uses the shipped lifecycle catalog by default when unset or confirmed none; platforms with no published fixed EOS date (Android, iOS, iPadOS) evaluate as insufficient evidence unless overridden |
| Managed ChromeOS and mobile devices run vendor-supported OS releases | Maximum device sync age (`max_sync_age_days`) | Maximum days since a managed device's `lastSync` timestamp for its OS version telemetry to be accepted as current (`ISM-1501`). | None: not set until an operator sets it |
| Managed ChromeOS and mobile devices run latest or previous OS release | OS release-currency overrides (`release_currency_overrides`) | Optional per-workspace overrides to the shipped N / N-1 release-currency catalog for `ISM-1407` formatted as `<platform>:<version>=<latest\|previous\|older>` (for example `chromeos:150=previous`). | Uses the shipped lifecycle catalog by default when unset or confirmed none |
| Managed ChromeOS and mobile devices run latest or previous OS release | Maximum device sync age (`max_sync_age_days`) | Maximum days since a managed device's `lastSync` timestamp for its OS version telemetry to be accepted as current (`ISM-1407`). | None: not set until an operator sets it |
| Managed Chrome browsers and extensions are vendor-supported | Chrome support-date overrides (`support_date_overrides`) | Optional per-workspace Chrome browser end-of-support overrides formatted as `chrome:<major>=<YYYY-MM-DD>` or `<major>=<YYYY-MM-DD>` (`ISM-1704`). | Uses the shipped lifecycle catalog by default when unset or confirmed none |
| Managed Chrome browsers and extensions are vendor-supported | Unsupported Chrome extensions (`unsupported_extension_ids`) | 32-character Chrome Web Store extension IDs flagged as vendor-unsupported that must not be installed on any managed browser (`ISM-1704`). | None: not set until an operator sets it or confirms none |
| Google Workspace Alert Center alerts triaged within SLA | Minimum alert severity (`min_severity`) | Lowest Alert Center severity evaluated (`high`, `medium`, or `low`). | None: not set until an operator sets it |
| Google Workspace Alert Center alerts triaged within SLA | High severity triage SLA (hours) (`high_severity_triage_sla_hours`) | Maximum hours a `HIGH` alert may remain `NOT_STARTED` from `createTime`. | None: not set until an operator sets it |
| Google Workspace Alert Center alerts triaged within SLA | Medium severity triage SLA (hours) (`medium_severity_triage_sla_hours`) | Maximum hours a `MEDIUM` alert may remain `NOT_STARTED` from `createTime` (required when `min_severity` is `medium` or `low`). | None: not set until an operator sets it |
| Google Workspace Alert Center alerts triaged within SLA | Low severity triage SLA (hours) (`low_severity_triage_sla_hours`) | Maximum hours a `LOW` alert may remain `NOT_STARTED` from `createTime` (required when `min_severity` is `low`). | None: not set until an operator sets it |
| Google Workspace Alert Center alerts triaged within SLA | Maximum hours in progress (optional) (`max_in_progress_hours`) | Optional maximum hours an alert at or above `min_severity` may remain `IN_PROGRESS` from `createTime`. | None: optional; unset does not block |
| Google Workspace Alert Center alerts triaged within SLA | Empty severity handling policy (`empty_severity_policy`) | Policy when an open alert has empty `metadata.severity` (`treat-as-high`, `treat-as-medium`, `treat-as-low`, `exclude`, or `insufficient-evidence`). | None: blocks only if an open alert has empty severity |
| System-defined security alert rules are active and email monitored recipients | Required system-defined alert rules (`required_alert_rules`) | Display names or policy identifiers of Google Workspace system-defined security alert rules (`rule.system_defined_alerts`) that must be `ACTIVE`, send to Alert Center, and email recipients. | None: not set until an operator sets it |
| System-defined security alert rules are active and email monitored recipients | Approved security notification recipients (`approved_recipients`) | Optional allowlist of approved CISO or security-delegate recipient email addresses or domains (e.g. `secops@example.com`, `example.com`, or `@example.com`); when set, each required rule must email at least one matching address. | None: optional; when unset or confirmed none, any non-empty recipient list passes |

A list that is not set is not the same as an empty one: choose **None** to confirm that no account is excluded or kept for emergencies. While a list is not set, a test whose verdict depends on it records insufficient evidence that names the setting and the accounts found: an account that is not enrolled or not enforced could be one the operator excludes, and any counted super admin could be a break-glass account. A test whose verdict cannot change with the list (every active account enrolled, for example) is judged as usual. A user's ID is the `id` field the Directory API returns for it.

Earlier builds read these four values from the `OPEN_COMPLIANCE_GOOGLE_EXCLUDED_ACCOUNTS`, `OPEN_COMPLIANCE_GOOGLE_BREAK_GLASS_ACCOUNTS`, `OPEN_COMPLIANCE_GOOGLE_MIN_SUPER_ADMINS` and `OPEN_COMPLIANCE_GOOGLE_MAX_SUPER_ADMINS` deployment variables. No release read them, so they are not imported: the server ignores them, and the compose file no longer passes them.

A result lists the failing, excluded and counted accounts and the count per organizational unit, not every active user, so an export of a large tenant stays within the 64 KiB limit of a connector record. When the excluded, break-glass or counted accounts would take a record past that limit, the last ones are left out and one observation counts them; a list setting holds at most what one 16 KiB change carries. Download and replay it as described under "Replay a connector check". No response, log or export carries a token.

Records of the `@1` versions of these three tests carry no settings and no judged inputs; they still export and replay as recorded. `@2` records carry the settings and what each test judged before it left out the operator's lists, and replay judges them again with the recorded lists, the enforcement test included.

### Disconnect and revocation

**Disconnect**, on the Google Workspace screen (`POST /api/connectors/google-workspace/disconnect`) or on the Connectors screen (`POST /api/connectors/inventory/google_workspace/disconnect`), revokes the stored token at Google's revocation endpoint, deletes the sealed token, stops the schedule, marks the connector disconnected and records Activity. Both screens do the same, and a disconnect takes the same lock on the connector as consent: a consent still waiting for Google's answer when a disconnect completes is refused and stores nothing, also after a reconnect. **Reconnect** on the Connectors screen lets an operator approve access again with a new consent. When Google does not confirm the revocation, the token is still deleted and the screen asks the administrator to remove Open Compliance from the Google account's third-party access. When Google refuses a stored token on its own (the administrator removed access, or an administrator role was taken away), the next scheduled run deletes the token, records connection health as revoked and records insufficient evidence; earlier runs and checks stay. The schedule stays on, so every later run also records insufficient evidence until an operator reconnects or turns the schedule off. The screen says so, and that any operator in the workspace can reconnect; turning the schedule on again needs stored access.

### Upgrading from the selected list

Earlier releases checked a list of up to 25 user IDs in `OPEN_COMPLIANCE_GOOGLE_USER_IDS`. On the first start after the upgrade, the server seeds the roster from that list once and records when it did; the screen shows the date. After that the variable is ignored and can be removed. Accounts the first collection finds beyond the seeded list appear as **New administrator, not yet in roster** until an operator accepts or excludes them. Seeding runs once: a later start with a different list changes nothing. Runs recorded under the selected list keep their receipts, exports and checks.

Each run is also recorded as an Evidence check through the shared connector contract, so it can be reviewed, linked to a control revision and selected for an audit engagement like a GitHub check. The collection and `latest` responses name it in `checkId`. The check records the customer and roster accounts, collection time and source coverage separately from the outcome. Partial or unknown coverage never records a passing result. Delivering the same run twice keeps one check. The `latest` response also reports connection health. A revoked or degraded connection is recorded on its own and never changes a stored result. Runs saved before this upgrade keep their receipts and exports, and gain a check when the server starts.

### Replay an exported Directory run

Runs of the administrator roster are exported from their check page as a connector record (see below). Runs recorded under the earlier selected list keep their own export: a signed-in workspace operator can download a specific run with a same-origin POST to `/api/connectors/google-workspace/runs/{id}/export`. Use the stored run ID from the collection response. The JSON download contains private customer and user IDs, the recording time, configured roster, observation flags, source coverage and recorded rule result. Keep it in private evidence storage. Deliver the response's `X-Content-SHA256` value through a trusted channel for the recipient.

With the exported file and the pinned digest, replay the rule with networking disabled and a read-only mount.

```sh
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$PWD/google-directory-run.json,target=/run.json,readonly" \
  open-compliance-verifier verify-google-directory /run.json "$expected_digest"
```

The verifier checks the exact exported bytes, validates the selected scope, then recomputes the recorded rule version. Incomplete collections replay as insufficient evidence. The digest authenticates the bytes only to the extent that the recipient trusts its source.

### Replay a connector check

Any check recorded through the connector contract can be downloaded with a same-origin POST of `{"workspaceId": "<workspace>"}` to `/api/checks/{id}/connector-record`. Operators and reviewers with a grant for the check can download it. The JSON contains the rule identity and version, target, collection run, source coverage, outcome and observations, with an `X-Content-SHA256` integrity pin. Replay it offline with `open-compliance-api verify-connector-check <file> <sha256:digest>`. The verifier confirms that the check ID addresses exactly this record, that the rule version is known, and that partial or unknown coverage does not report a passing outcome.

## Okta setup

The Okta connector collects administrator multi-factor evidence for the administrator roster an operator confirms: for each administrator, whether a factor that proves possession of a device or key is enrolled, and whether the Okta Admin Console authentication policy requires two factors for them. Enrollment and enforcement are reported as separate results and never merged. It reads one Okta org through an API service app that signs in with a private key; it uses no user token and writes nothing to Okta.

### Connect Okta step by step

The **Connect Okta** form asks for **Org address**, **Service app client ID**, **Private key** and, when the app has more than one key, **Key ID**. You need an Okta super administrator. This takes about ten minutes.

1. **Org address:** your Okta address without the `-admin` part, such as `https://example.okta.com`.
2. In the Okta Admin Console, go to **Applications and Resources** > **Applications** > **Create App Integration**. Unless you use the Integrator Free Plan, choose **Classic experience**. Choose **API Services** > **Next**, name the app (for example, `Open Compliance`) and choose **Save**.
3. On **General**, copy the **Client ID**. Under **Client Credentials** choose **Edit**, set **Client authentication** to **Public key/Private key**, keep **Save keys in Okta**, choose **Add key** > **Generate new key**, and choose **PEM**. Copy the private key now: Okta shows it once. Choose **Done**, then **Save** and confirm with **Save**. If selected, clear **Require Demonstrating Proof of Possession (DPoP) header in token requests**. Choose **Save**.
4. On **Okta API Scopes**, choose **Grant** for `okta.users.read`, `okta.roles.read`, `okta.groups.read` and `okta.policies.read`. Add `okta.logStreams.read` for the log streaming check.
5. On **Admin Roles**, choose **Edit assignments** and add **Read-only Administrator**. Also add a custom admin role with the permission **View roles, resources, and admin assignments** ([Create the API service app](#create-the-api-service-app), step 4, says why). Choose **Save Changes**.
6. In Open Compliance, open **Connectors** > **Okta**, choose **Connect Okta**, fill the values and paste the whole PEM key, from `-----BEGIN` to `END … KEY-----`, or choose **Choose file** under **Private key** and pick the saved key file. Choose **Save and connect**.
7. On the **Okta** page choose **Run now**, then confirm or exclude each administrator under the roster, and run again.

Connected looks like this: the page reads **Connected** with the last run. A scope the app lacks is named on the page and in the run, and the tests that need it read insufficient evidence.

### Create the API service app

A super administrator does these steps once. Okta allows only a super administrator to grant API scopes to an app and to rotate its keys after grants are in place.

1. In the Okta Admin Console, go to **Applications and Resources** > **Applications** > **Create App Integration**. Unless you use the Integrator Free Plan, choose **Classic experience**. Choose **API Services** > **Next**, name the app (for example, `Open Compliance`) and choose **Save**.
2. On the app's **General** tab, set **Client authentication** to **Public key/Private key** and add a key. Either let Okta generate the key pair and copy the private key in PEM format, or create your own RSA or P-256 key pair and paste the public key. Note the key's **KID**. If **Require Demonstrating Proof of Possession (DPoP) header in token requests** is selected, clear it: the connector does not send DPoP proofs.
3. On the **Okta API Scopes** tab, grant the four read-only administrator scopes below (and optionally `okta.logStreams.read` for the Log Streaming check) and nothing broader:

   | Scope | What it lets the check read |
   | --- | --- |
   | `okta.users.read` | Each administrator's status, enrolled factors, authenticator enrollments (Identity Engine only) and groups (`/api/v1/users/{id}`, `/factors`, `/authenticator-enrollments`, `/groups`). |
   | `okta.roles.read` | Who holds an admin role, and the roles each user and group holds (`/api/v1/iam/assignees/users`, `/api/v1/users/{id}/roles`, `/api/v1/groups/{id}/roles`). |
   | `okta.groups.read` | Every group and its members, to find roles held through a group (`/api/v1/groups`, `/api/v1/groups/{id}/users`). |
   | `okta.policies.read` | The Okta Admin Console authentication policy and its rules (`/api/v1/policies?type=ACCESS_POLICY`, `/api/v1/policies/{id}/app`, `/api/v1/policies/{id}/rules`). |
   | `okta.logStreams.read` | Optional: lists configured Okta Log Streams (`GET /api/v1/logStreams`) for `okta.log-streaming-enabled` (AWS EventBridge or Splunk Cloud). Non-secret destination metadata only; Splunk HEC tokens are never read, stored, or logged. Omitting this scope degrades only `okta.log-streaming-enabled` without affecting `okta.admin-mfa`. |

4. On the **Admin Roles** tab, choose **Edit assignments** and assign the app the **Read-only Administrator** role. Okta's role comparison does not list viewing administrators for that role, so also assign a custom admin role with the permission **View roles, resources, and admin assignments** (`okta.iam.read`). Choose **Save Changes**. A service app is limited to the admin roles assigned to it, whatever its scopes allow.

A run asks Okta for a token with all four administrator scopes. When the app lacks one, Okta refuses the whole request, so the connector asks for each scope on its own, reads every part the granted scopes allow, and names each missing scope on the Okta screen and in the run's receipt. A run that misses an administrator scope never passes `okta.admin-mfa`. The optional `okta.logStreams.read` scope is requested in a separate token call so omitting it affects only `okta.log-streaming-enabled` and leaves `okta.admin-mfa` and connection health unaffected.

### Connect the server

The connector refuses to start in public demo mode. Put only the private key in a file readable by the app container's UID 10001 and mount it read-only. The key is read from the file when each run starts, so replacing the file needs no restart. The key, the signed client assertion and the access token stay in memory: they are never stored, returned, logged or written to a receipt.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_OKTA_WORKSPACE` | The workspace that owns the connector. |
| `OPEN_COMPLIANCE_OKTA_ORG_URL` | The org's address, for example `https://northwind.okta.com`, with no path. |
| `OPEN_COMPLIANCE_OKTA_CLIENT_ID` | The service app's client ID. |
| `OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE` | The container path of the private key file (PEM, RSA or P-256). With Docker Compose and `deploy/compose/okta.yaml`, set this in `.env` to the host path; the overlay mounts it read-only at `/run/secrets/okta_private_key`. |
| `OPEN_COMPLIANCE_OKTA_KEY_ID` | Optional: the key's KID, which Okta needs when the app has more than one key. |

With Docker Compose, add the settings above to `.env` beside `compose.yaml` (keeping the private key file outside the checkout, readable by UID 10001). `compose.yaml` forwards all five settings, and `deploy/compose/okta.yaml` mounts the private key file read-only as a Compose secret. Check the settings, then recreate the app (`check-deployment` reports `okta: configured`; `check-deployment --live` and **Setup check** name any missing setting or unreadable key file without printing the key):

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/okta.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/okta.yaml up -d
```

The schedule is not a setting: an operator sets it on the Okta screen. Nothing runs on a schedule until an operator chooses **Enable schedule** and saves an interval of 1 to 168 hours (the form offers 24 hours) (`POST /api/connectors/okta/schedule`). The first scheduled run starts at the next poll and the check then runs at that interval, in UTC. Once the schedule is on, **Edit schedule** and **Disable schedule** in the screen's menu change the interval or turn it off. **Run now** runs the check on demand whether or not a schedule is on. While the connector is disconnected under **Connectors**, neither Run now nor the schedule reads the org, and the schedule cannot be turned on. Every schedule change is an Activity entry.

The Connectors screen lists Okta with its connection health, last run, next run (only while the schedule is on) and the private key file as its secret reference. Its name there opens the Okta screen.

### Rotate the key

1. On the app's **General** tab, add a second key and download its private key (or paste a new public key).
2. Write the new private key to the server, either over the same file or to a new file named in `OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE`, and set `OPEN_COMPLIANCE_OKTA_KEY_ID` to the new KID. A changed setting needs a restart; a replaced file does not.
3. Choose **Run now** on the Okta screen and confirm the run signed in and connection health is healthy.
4. Deactivate the old key in Okta, then delete it.

An expired, deactivated or deleted key makes Okta refuse the token request: the run reads nothing, connection health turns failing and the result is insufficient evidence.

### Administrator roster

Each run reads who holds an admin role: users with a role assigned directly (`/api/v1/iam/assignees/users` and each user's roles) and every member of every group that holds a role. Every listing is read until Okta returns no `next` link, whether the link comes in the `Link` header (absolute or relative to the page) or in the body's `_links`. A later page that fails and a `next` link that cannot be read are a pagination gap, and a link to another host or back to a page already read is refused as an invalid answer; either way the run is insufficient evidence, never a pass on the accounts already read. When Okta answers that the rate limit is reached, the connector waits until the window in `x-rate-limit-reset` has passed and asks again, as long as that is before the run's time is up; a reset it cannot read, one in the past or one past the end of the run stops the listing as rate limited, which is insufficient evidence too. The administrators found are compared with the roster an operator confirmed on the Okta screen (`POST /api/connectors/okta/roster/{userId}`):

- **Add to roster** puts an administrator in the roster; the check then evaluates the account.
- **Exclude** accepts an administrator outside the roster, with a reason and an expiry date. The exclusion covers the account until the end of that day, UTC. Every exclusion in force is listed in every receipt with its reason and expiry, even when the role listings did not finish, and the account is not evaluated; after the expiry it is a difference again.
- **Remove from roster** takes an account out of the roster, or ends an exclusion.

An administrator outside the roster with no exclusion in force, and a roster account that no longer holds a role, are differences: coverage stays incomplete and the run is insufficient evidence until an operator decides. Every decision is an Activity entry.

### What a run decides

For each active roster account:

- **Enrollment** is met when the account has an active factor that proves possession of a device or key: Okta Verify push (`push`) or FastPass (`signed_nonce`), a software or hardware one-time password (`token:software:totp`, `token:hotp`, `token:hardware`, `token`), a security key or biometric authenticator (`webauthn`, `u2f`), a Duo factor (`web`), or SMS or a voice call (`sms`, `call`). A security question, email and a password never count, and neither does a factor type this release does not list. The check does not require a phishing-resistant factor. An account whose only counted factors are SMS or voice calls is enrolled and passes; the Okta screen and the receipt say `SMS or voice only` for it, so the operator can see the weaker accounts without the check calling them unprotected.
- **Engine.** The factor list shows only the factors the user's enrollment policy allows, so on an Okta Identity Engine org the connector also reads the account's authenticator enrollments when no factor counts. Authenticator enrollments are an Identity Engine API. Before it reads any account, each run asks the org which engine it runs, with one request to `/.well-known/okta-organization` that needs no token: its `pipeline` is `idx` for Identity Engine and `v1` for Classic Engine, and the receipt records the answer.
  - **Classic Engine:** the connector does not call authenticator enrollments. The factor list is the whole record there, so an account with no counted factor is not enrolled.
  - **Identity Engine:** an active phone enrollment (SMS or voice call) decides enrolled, marked `SMS or voice only`; an active enrollment of another kind than password, security question, email or phone leaves enrollment not decided, which is insufficient evidence for that account; otherwise the account is not enrolled. A 404 from authenticator enrollments is insufficient evidence for the run, not "no enrollments".
  - **Engine not known:** when the org does not answer or names a pipeline this release does not know, the connector asks for the enrollments as on Identity Engine, and a 404 stops the account reads the same way. A 404 is never read as "no enrollments" without knowing the engine.
- **Enforcement** is met when every active rule of the Okta Admin Console authentication policy that allows access and admits the account (its people condition names the account or one of its groups, or names nobody) requires two factors (`ASSURANCE` with `2FA`). A rule that admits the account with one factor means not enforced. A rule that uses another verification method, a policy that could not be read, or no rule that admits the account means enforcement is not decided. The receipt and the account's observation name the rule that decided: the first rule by priority that allows one factor, otherwise the first that uses another method, otherwise the first rule that admits the account.

The run passes when every active roster account is enrolled and enforced, every listing was read in full, every scope was granted and the roster has no open difference. It fails when any active roster account is not enrolled or not enforced, even if another part was incomplete. Otherwise it is insufficient evidence; an empty roster is insufficient evidence too. Deactivated and suspended roster accounts are listed on their own and left out of the pass condition.

Each run is recorded as an Evidence check through the shared connector contract (rule `okta.admin-mfa`), with health recorded on its own. The check is mapped to the starter controls **Administrator two-step verification** and **Privileged access restricted**.

Each run also records the optional **Okta Log Streaming** check (`okta.log-streaming-enabled@1`) by reading `GET /api/v1/logStreams` (paginated with `limit=200` and RFC 5988 `Link` `next` cursors). It passes when at least one log stream has `status == "ACTIVE"` and matches any optional operator Settings configured on the test's page (`required_stream_type`: `aws_eventbridge` or `splunk_cloud_logstreaming`; `allowed_stream_names`: case-insensitive allowlist of stream names). It fails when zero log streams exist, every stream is `INACTIVE`, or no active stream matches the configured filters. It records insufficient evidence (without affecting `okta.admin-mfa`) when `okta.logStreams.read` is not granted (HTTP 403 / `invalid_scope`), HTTP 429 rate-limit retries exceed the run deadline, or `Link` pagination truncates or returns malformed data. Only non-secret destination metadata (`accountId`/`region`/`eventSourceName` for AWS EventBridge; `host`/`edition` for Splunk Cloud) is recorded; Splunk HEC tokens are never stored, logged, or exported. This check provides partial automated evidence for Essential Eight `ISM-1815` (exports events before Okta's 90-day System Log expiry; destination-side immutability is verified separately) and `ISM-1228` (exports identity events; downstream SIEM analysis is verified separately), and is mapped to the starter controls **Logging and monitoring** and **Records protection and retention**.

### Replay a run

Each run keeps a receipt with everything the rule read: the roster and exclusions, the engine the org published, the administrators and how each holds a role, each account's status, factors and groups, the Admin Console policy rules, the missing scopes and the errors that stopped a listing. The receipt names its rule version and replays offline to the same outcome. The check itself is exported and verified like any connector check (see [Replay a connector check](#replay-a-connector-check)).

### Check it works

1. With a consenting Okta test org, set up the app as above, start the server and open **Setup check** as a workspace operator. The **Okta connection** line confirms the settings are present and the private key file is readable without printing the key (or names any missing setting or unreadable file), and **Okta connector workspace** confirms the configured workspace exists.
2. Open **Okta** from **Connectors**. The screen lists the four scopes.
3. Choose **Run again** (or **Run now**). Every administrator found appears outside the roster; add each one to the roster or exclude it, then run again.
4. Expect a pass only when every roster administrator has an enrolled factor that counts and the Admin Console policy requires two factors. Take one scope away from the app and run again: the screen names the missing scope and the result is insufficient evidence.

## Rippling setup

The Rippling connector reads one Rippling company's people roster and the devices Rippling IT manages. From the roster it lists the joiners and leavers of any period an operator chooses, and it runs two checks: from the devices, every managed, active device on a platform in scope reports its disk encrypted and has synced with device management recently; from the workers, every worker who left has an end date recorded. It reads with an API token that holds only read scopes and writes nothing to Rippling. Each run also records the roster in the common people roster of the workspace, which the people tests of other connectors read, such as the Google Workspace leaver test; a run that read the roster in part records it as read in part, so those tests decide nothing until a later run reads it in full. Multiple HR connectors (`Rippling`, `BambooHR`, and `Deel`) may be connected for the same workspace at the same time — for example employees in Rippling and contractors in Deel. Open Compliance composes all connected, non-disconnected HR rosters into one shared people roster (`hr_rosters`) for every downstream offboarding, account-linking, policy-distribution, and people-joins check: disjoint work emails carry per-person HR source provenance, an active record overrides a leaver record for the same work email across systems, and any conflicting statuses, dates, attributes, or incomplete connected HR sources fail closed (`insufficient_evidence`) until resolved or until an unused HR connector is disconnected on **Connectors** (`POST /api/connectors/inventory/{provider}/disconnect`).

### Connect Rippling step by step

Your company needs the [Rippling API SKU](https://developer.rippling.com/documentation/rest-api/guides/departments). The **Connect Rippling** form asks for one value: **API token**.

1. Sign in to Rippling as a user with the **Create and manage API Tokens** permission who will stay with the company, ideally a dedicated service admin. Rippling revokes a token when its owner leaves. The user's permission profile must see every worker, department and device; the device check needs Rippling IT.
2. Go to **Developer** > **API credentials** > **New API token**. Fill in **Name**, **Unique identifier** and **API version**.
3. Select only `workers.read`, `departments.read` and `devices.read`, and no `.read-write` scope ([Create the API token](#create-the-api-token) says why each is needed).
4. Choose **Create** and copy the token immediately. [Rippling shows it only once](https://developer.rippling.com/documentation/rest-api/essentials/quickstart).
5. In Open Compliance, open **Connectors** > **Rippling**, choose **Connect Rippling**, paste the token and choose **Save and connect**.

The server reads Rippling right after the save and then every 24 hours; a token unused for more than 30 days expires, so keep the schedule on. Connected looks like this: the **Rippling** row on **Connectors** reads **Connected**, and the page shows the people roster and the device check.

### Create the API token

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

The device check needs Rippling IT. [Rippling’s token page](https://developer.rippling.com/documentation/rest-api/essentials/api-tokens) says some APIs need a separate entitlement from the Rippling account manager.

### Connect the server

The connector refuses to start in public demo mode. Put only the token in a file readable by the app container's UID 10001 and mount it read-only. The token is read from the file when each run starts, so replacing the file needs no restart. It stays in memory: it is never stored, returned, logged or written to a receipt.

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

The schedule is not a setting: an operator sets it on the Rippling screen. Nothing runs on a schedule until an operator chooses **Enable schedule** and saves an interval of 1 to 168 hours (`POST /api/connectors/rippling/schedule`). Once it is on, **Edit schedule** and **Disable schedule** in the screen's menu change or stop it. **Run now** runs the check on demand. Every schedule change is an Activity entry.

### People roster

Each run lists every worker, then every department, following `next_link` until Rippling returns none. A link to another host or back to a page already read is refused as an invalid answer, and a later page that fails is a pagination gap. A request names no fields: it asks for a page of 100 and Rippling sends every field the token may see, so the connector keeps only the fields it reads and drops the rest as it reads a page. Before it reads any record of a page, it checks the page's `__meta.redacted_fields` against the fields it keeps. When the token owner's permission profile hides one of them, that listing stops there, whatever shape the hidden field has in the records: the scope counts as granted, and what needs the listing is insufficient evidence. A hidden field the connector does not read changes nothing. A record served on two pages counts once, as it was read last.

A roster is complete only when both listings were read in full. A roster read in part lists nobody, matches nobody when another source looks a person up, and is never used to decide.

When Rippling answers that the rate limit is reached, the connector waits as long as `Retry-After` asks, in seconds or as an HTTP date, and asks again. A `Retry-After` of zero, or a date already past, asks for no wait, so the connector waits the backoff the Google Workspace reads follow instead: one second, doubling each time up to sixteen. A request is asked again at most five times, then the listing stops as rate limited. A wait that would end after the run's time is up, an answer with no `Retry-After`, and one that cannot be read (not whole seconds and not a date, a negative number, or one too large) stop the listing as rate limited at once.

A token Rippling refuses is revoked, and the connection's health says so, when every listing failed, one of them for the token, and none read anything. A listing that answered, even with no record, read the company, so a refusal on another listing leaves the run recorded as it read. A listing that stopped for another reason before it read anything leaves its scope not checked.

Each person is kept with their Rippling ID, status (`ACTIVE` is active, `TERMINATED` is a leaver, `HIRED`, `ACCEPTED` and `INIT` have not started), start and end dates, work email, manager, department and title. No personal email, address, birth date, pay or other field is kept.

**Joiners and leavers** on the Rippling screen lists the people whose start or end date falls in the period an operator chooses, both days included (`GET /api/connectors/rippling/joiners-and-leavers?from=YYYY-MM-DD&to=YYYY-MM-DD`). There is no default period. The list comes from the latest run's roster; when that roster was not read in full the API answers `409 roster_incomplete` and the screen lists nobody.

### What the device check decides

The check reads every device and decides each one in this order:

- Only what Rippling states excludes a device. One Rippling says is unmanaged, one whose lifecycle state is other than `ACTIVE`, and one on a platform outside the platforms in scope configured on the test's Settings page are out of scope and not listed.
- While a parameter is not set, every other device is **Not decided**.
- A device Rippling does not say is managed is **Management not reported**, one with no lifecycle state is **Lifecycle not reported**, and one with no platform, or one the connector does not know, is **Unknown platform**.
- A device that last synced longer ago than the sync window, or never, is **Sync too old**, whatever encryption state it reports.
- Otherwise a device that reports its disk encrypted is **Encrypted**, one that reports it not encrypted is **Not encrypted**, and one that reports no state is **No encryption state**.

While a parameter is not set, the run is insufficient evidence. Otherwise it fails when any device in scope is not encrypted, even if another part was incomplete. It passes when every device in scope is encrypted, the worker and device listings were read in full, and at least one device is in scope. Anything else is insufficient evidence.

The recorded check counts every device in scope. It lists each device that is not encrypted first, then each undecided one, then each encrypted one, as many as the exported check holds; one more line says how many devices are counted and not listed, and the run's receipt holds each of them.

Each run records two Evidence checks through the shared connector contract, with health recorded on its own. The disk encryption check (rule `rippling.device-disk-encryption`) is mapped to the starter controls for endpoint management and encryption. The end date check (rule `rippling.leavers-have-end-date`) reads the same workers listing: it passes when every worker whose status is `TERMINATED` has an end date, fails naming each one without, is not applicable when nobody is terminated, and is insufficient evidence when the workers listing was not read in full. It needs no setting, and it belongs to the leavers and movers starter control.

### Replay a run

Each run keeps a receipt with everything the rule read: the parameters, the workers, departments and devices, the missing scopes and the errors that stopped a listing. The receipt names its rule version and replays offline to the same outcome. The check itself is exported and verified like any connector check (see [Replay a connector check](#replay-a-connector-check)).

### Check it works

1. With a consenting Rippling test company, create the token as above, add the settings, start the server and open **Setup check** as a workspace operator. The **Rippling connection** line confirms the settings are present and the token file is readable without printing the token (or names any missing setting or unreadable file), and **Rippling connector workspace** confirms the configured workspace exists.
2. Open **Rippling** from **Connectors**. The screen lists the connector's tests and its three scopes. Open the disk encryption test's **Settings** page under **Tests** to set the platforms in scope and the MDM-sync window.
3. Run the connector on demand. When the run ends, the screen shows the outcome, how many devices in scope are encrypted, one row for each device in scope, and the roster's counts by status. Choose a period under **Joiners and leavers** and choose **Show**.
4. Find both checks, disk encryption and end dates, under **Evidence** and both tests in **Tests**. Take `devices.read` away from the token and run again: the screen names the missing scope and the disk encryption result is insufficient evidence.

## Google Cloud setup

The Google Cloud connector reads the configuration of the selected projects, or of every project in an organization, through a read-only service account, and runs its tests when an operator chooses **Run now** and on the schedule the operator sets on the Google Cloud screen. Each test records one result per project, with connection health, source coverage and outcome kept apart. A project, API or permission that could not be read leaves that project's test as insufficient evidence; it never passes. The connector calls only read methods (list, get, `getIamPolicy` and `testIamPermissions`) and never stores a Google token: each run mints short-lived tokens and forgets them.

Google Cloud holds provider credentials, so the server refuses its settings in public demo mode, and **Setup check** names the reason.

### Connect Google Cloud step by step

In **Connect Google Cloud**, choose the scope with **Organization ID** or **Projects** and provide a **Service account key**. This takes about ten minutes. You need a Google account that may change IAM on the projects, or on the organization.

**1. Choose what Open Compliance reads**

- **A few projects:** you fill **Projects**. In the [Google Cloud console](https://console.cloud.google.com), open the project picker at the top of the page. Copy the value in the **ID** column, such as `my-app-prod`. Do not use the project name or the project number.
- **Every project of an organization:** you fill **Organization ID**. Open the project picker, select the organization (the row with the building icon) and copy its **ID**, a number such as `123456789012`. `gcloud organizations list` shows it too.
- Enter at most one of these two fields. If you leave both blank, the server uses the valid `project_id` in the service account key. Enter the scope explicitly when the key belongs to a different project.

**2. Create the read-only service account and its key**

For one project, the commands on the connection page create a new service account (`open-compliance-project-reader`) and one custom role (`openComplianceProjectReader`). Reserve both names for this connector. Rerunning the commands replaces the custom role’s permissions with the list below and reuses the service account. Review its other bindings first, since they remain in effect. If a matching `key.json` is still present, the commands download it again. Move any unrelated file aside before retrying. If you already saved the connection, avoid creating another key. The role grants only the project reads listed below, without log contents or organization discovery. Enable the APIs for the services you check, including Compute Engine, OS Config, Backup and DR, GKE, App Engine, Web Security Scanner and Security Command Center where applicable.

For multiple projects or an organization, review the broader grants below before using the deployment script. Both paths require permission to enable APIs, create custom roles, create service accounts and keys, and grant access at the selected scope. If key creation is blocked, see step 3 below.

1. In the Google Cloud console, choose **Activate Cloud Shell**.
2. Download the setup script and run it. For projects:

   ```sh
   curl -fsSLO https://raw.githubusercontent.com/1lker/openCompliance/main/deploy/gcp/setup-read-only.sh
   bash setup-read-only.sh --projects my-app-prod,my-app-staging --key-file key.json
   ```

   For an organization, name the project that holds the service account with `--host-project`:

   ```sh
   bash setup-read-only.sh --organization 123456789012 --host-project my-ops-project --key-file key.json
   ```

3. The script turns on the read APIs, creates the service account `open-compliance-reader@<host project>.iam.gserviceaccount.com`, and gives it eight Google read-only roles and one custom role, `openComplianceReadOnly` ([Access the tests need](#access-the-tests-need) lists them). It gives no basic role, but Security Reviewer includes log access. Then it writes one JSON key for that account to `key.json`, readable only by you, and prints what to enter in the form. It refuses to overwrite a file that already exists, and is otherwise safe to run again; a second run names the keys the account already has.
4. Download the key to your computer: `cloudshell download key.json`.
5. With `--organization`, the script turns the APIs on only in the host project. Turn them on in each other project with the `gcloud services enable` command under [Set up with the script](#set-up-with-the-script). A project where an API is off shows that API's tests as insufficient evidence, not as passed.

`--operator` and `--workspace` are only needed without `--key-file`, when you [set it up on the server](#set-up-with-the-script) with impersonation instead of a key. To do the same by hand, follow [The same steps with gcloud](#the-same-steps-with-gcloud), then create the key in Cloud Shell:

```sh
gcloud iam service-accounts keys create key.json \
  --iam-account=open-compliance-reader@my-ops-project.iam.gserviceaccount.com
```

Or in the console: **IAM & Admin** > **Service Accounts** > `open-compliance-reader` > **Keys** > **Add key** > **Create new key** > **JSON** > **Create**. The browser downloads the file.

**3. If Google refuses the key**

If the script stops because Google does not allow key creation, your organization enforces the policy **Disable service account key creation** (`iam.managed.disableServiceAccountKeyCreation`, or the older `iam.disableServiceAccountKeyCreation`). Google turns it on by default for organizations created since May 2024. You have two choices:

- Ask an **Organization Policy Administrator** to open **IAM & Admin** > **Organization policies** with the host project selected, open the policy, choose **Manage policy** > **Override parent's policy** and set it to **Not enforced** for that project only. Run the script again with a new file name, then set the policy back. The key keeps working.
- Use no key: set the connector up on the server with impersonation or the identity of a Google Cloud VM ([Connect the server](#connect-the-server), `OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT` or `OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY`). The app form only takes a key.

**4. Connect it in Open Compliance**

1. Open **Connectors** > **Google Cloud** and choose **Connect Google Cloud**.
2. Fill **Organization ID** or **Projects** from step 1, the same values you gave the script. Projects are separated by commas.
3. Under **Service account key**, choose **Choose file** and pick `key.json`. Or paste the whole content of the file, from the first `{` to the last `}` (`cat key.json` in Cloud Shell).
4. Choose **Save and connect**. The key is encrypted on the server and never shown again.
5. Delete the key file: `rm key.json` in Cloud Shell, and the downloaded copy on your computer.

**5. Check that it works**

1. On the **Google Cloud** page, choose **Verify connection**. It lists each project and any permission or API a project is missing. Fix those and verify again.
2. The server reads every project right after the save and then every 24 hours. Choose **Run now** to read again at once, and change the schedule on the same page.
3. Connected looks like this: the **Google Cloud** row on **Connectors** reads **Connected**, and each test on the page has one result per project. A result reads insufficient evidence when a project, API or permission could not be read; it never passes by default.

| What you see | What to do |
| --- | --- |
| Set exactly one of projects and organization | Empty either **Organization ID** or **Projects**. |
| Projects must list Google Cloud project IDs | Use the **ID** column of the project picker, not the name or number. |
| A project misses a permission | Run the script again for that project, or for the organization. |
| A test names an API that is off | Turn that API on in that project (`gcloud services enable <api> --project <project>`). |
| Security Command Center tests are insufficient evidence | Those tests need Security Command Center Premium or Enterprise and the Security Center Management API. |

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_GCP_WORKSPACE` | The workspace that receives the results |
| `OPEN_COMPLIANCE_GCP_PROJECTS` | Comma-separated project IDs, for an account with no organization |
| `OPEN_COMPLIANCE_GCP_ORGANIZATION_ID` | Instead of projects: the numeric organization ID; every active project under it that the service account can see is read |
| `OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT` | The read-only service account that Application Default Credentials (or the host identity when `OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY=true`) impersonate (preferred) |
| `OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE` | Instead of impersonation or host identity: a service account key file on the server |
| `OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY` | Set to `true` (or `1`) on a Google Cloud host to authenticate via the host metadata server (`metadata.google.internal`) instead of an Application Default Credentials file. May be paired with `OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT` to impersonate that account from the host identity, or used alone; cannot be combined with `OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE` |
| `OPEN_COMPLIANCE_GCP_MAX_KEY_AGE_DAYS` | Optional. Oldest a user-managed service account key may be; default 90, the limit of Google's SERVICE_ACCOUNT_KEY_NOT_ROTATED finding and CIS GCP 1.7 |
| `OPEN_COMPLIANCE_GCP_PUBLIC_SOURCE_RANGES` | Optional. Source ranges that count as the internet in firewall rules; default `0.0.0.0/0`, Google's OPEN_FIREWALL condition. Add `::/0` to cover IPv6 |
| `OPEN_COMPLIANCE_GCP_PUBLIC_BUCKETS` | Optional. Buckets served publicly on purpose; they are listed, not failed |
| `OPEN_COMPLIANCE_GCP_REQUIRED_AUDIT_LOG_TYPES` | Optional comma-separated Data Access audit log types required for `allServices`; default `ADMIN_READ,DATA_READ,DATA_WRITE` (from Google's Security Health Analytics `AUDIT_LOGGING_DISABLED` remediation) |
| `OPEN_COMPLIANCE_GCP_ALLOWED_PUBLIC_PROTOCOL_PORTS` | Optional comma-separated protocols or `protocol:port` entries allowed from public source ranges without failing `google-cloud.fw-no-public-all-ports`; default `icmp,sctp:22,tcp:22,tcp:443,tcp:3389,udp:3389` (Google's `OPEN_FIREWALL` first condition) |
| `OPEN_COMPLIANCE_GCP_EXEMPT_FIREWALL_RULES` | Optional comma-separated firewall rule names accepted by the organization (for example GKE-managed rules); listed in evidence, not failed (no default) |
| `OPEN_COMPLIANCE_GCP_PUBLIC_CLOUD_RUN_SERVICES` | Optional comma-separated Cloud Run services served publicly on purpose (full resource name, `<location>/<service>`, or `<service>`); listed in evidence, not failed (no default) |
| `OPEN_COMPLIANCE_GCP_CLOUD_RUN_NON_PUBLIC_INGRESS` | Optional comma-separated restricting Cloud Run `IngressTraffic` values (`INGRESS_TRAFFIC_INTERNAL_ONLY`, `INGRESS_TRAFFIC_NONE`, `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER`) treated as not reachable from the internet; `INGRESS_TRAFFIC_ALL` and `INGRESS_TRAFFIC_UNSPECIFIED` are refused; default `INGRESS_TRAFFIC_INTERNAL_ONLY,INGRESS_TRAFFIC_NONE` |
| `OPEN_COMPLIANCE_GCP_PUBLIC_FUNCTIONS` | Optional comma-separated HTTP Cloud Functions served publicly on purpose (full resource name, `<location>/<function>`, or `<function>`); listed in evidence, not failed (no default) |
| `OPEN_COMPLIANCE_GCP_FUNCTIONS_NON_PUBLIC_INGRESS` | Optional comma-separated restricting Cloud Functions `IngressSettings` values (`ALLOW_INTERNAL_ONLY`, `ALLOW_INTERNAL_AND_GCLB`) treated as not reachable from the internet; `ALLOW_ALL` and `INGRESS_SETTINGS_UNSPECIFIED` are refused; default `ALLOW_INTERNAL_ONLY` |
| `OPEN_COMPLIANCE_GCP_SQL_MIN_RETAINED_BACKUPS` | Optional positive integer minimum retained automated backups required on primary Cloud SQL instances; leave unset to check only that automated backups are enabled (no default) |

Set exactly one of the projects or the organization, and configure one credential mode (`OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT` with an Application Default Credentials file, `OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE`, `OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY=true`, or `OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT` paired with `OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY=true`). An incomplete or malformed set keeps the Google Cloud connector off while the server starts, and the startup log names the setting or the reason; `check-deployment` reports `googleCloud: invalid` until it is fixed. Essential Eight organization parameters are configured per workspace on each test's **Settings** page below, not as deployment environment variables. The schedule is not a setting: an operator sets it on the Google Cloud screen.

### Essential Eight per-workspace test settings

Organization-specific parameters for the fourteen parameterized Google Cloud Essential Eight tests are configured per workspace on each test's **Settings** page under **Tests**, by a member whose presets grant `test_settings` (administrators and compliance managers). Every change is recorded in Activity with its before and after values and applies from the next run. Each check records the settings it was judged with so offline replay reproduces the recorded outcome.

None of these settings carry default values. Leaving a required setting unset evaluates as insufficient evidence naming the setting and its **Settings** page (unconditional resource failures, such as an unrestricted vault, an unlocked retention policy, or a failed backup job, still evaluate as failed). Values outside provider-documented bounds or formats are refused on save with HTTP 400 naming the parameter. `google-cloud.vm-os-version-and-eol` (ISM-1501), `google-cloud.vm-os-release-currency` (ISM-1407), and `google-cloud.unsupported-online-service-runtimes` (ISM-1905) read the shipped versioned lifecycle catalog by default, with optional per-workspace `support_date_overrides` and `release_currency_overrides`.

| Test | Setting key | Purpose and provider-documented bounds | Default and unset behavior |
| --- | --- | --- | --- |
| Backup and DR vaults restrict IAM access and modification to approved backup administrators (`google-cloud.backupdr-vault-iam-controls`) | `approved_backup_admin_principals` | Google Cloud IAM principal identifiers (`user:...`, `group:...`, `serviceAccount:...`, `domain:...`, `principal://...`, `principalSet://...`) approved to hold Backup and DR administration roles; no whitespace or control characters ([IAM Principal Identifiers](https://cloud.google.com/iam/docs/principal-identifiers)). | None: unset evaluates as insufficient evidence (unrestricted or public vaults still fail). Choosing **None** confirms zero approved principals, so any principal holding restricted backup roles fails. |
| Compute Engine VMs comply with designated application control OS policy assignments (`google-cloud.osconfig-app-control-policies`) | `app_control_policy_assignment_ids` | VM Manager OS Policy Assignment IDs (RFC 1035: 1 to 63 characters `[a-z0-9-]`, starting with a letter and not ending with `-`) or full `projects/<project>/locations/<location>/osPolicyAssignments/<id>` resource names ([OS Policy Assignments REST](https://cloud.google.com/compute/docs/osconfig/rest/v1/projects.locations.osPolicyAssignments/create)). | None: unset or confirmed none evaluates as insufficient evidence. |
| Compute Engine VMs run vendor-supported operating system releases (`google-cloud.vm-os-version-and-eol`) | `support_date_overrides` | Optional per-workspace overrides to the shipped versioned OS support-date catalog for `ISM-1501`, formatted as `<shortName>:<version>=<YYYY-MM-DD>` or `<licenseToken>=<YYYY-MM-DD>` (strict 10-character calendar date, single spaces only, no spaces around `:` or `=`, no duplicate keys with conflicting dates). | Uses the shipped versioned lifecycle catalog by default when unset or confirmed none. Platforms whose vendor publishes no end-of-support date evaluate as insufficient evidence unless overridden. |
| Compute Engine VMs run latest or previous operating system releases (`google-cloud.vm-os-release-currency`) | `release_currency_overrides` | Optional per-workspace overrides to the shipped versioned N / N-1 release-currency catalog for `ISM-1407`, formatted as `<shortName>:<version>=<latest\|previous\|older>` or `<licenseToken>=<latest\|previous\|older>` (judged apart from vendor end-of-support dates under `ISM-1501`). | Uses the shipped versioned lifecycle catalog by default when unset or confirmed none. Unmapped platforms evaluate as insufficient evidence unless overridden. |
| Backup and DR backup plans and associations succeed and meet retention and freshness targets (`google-cloud.backupdr-plan-coverage-and-jobs`) | `min_backup_retention_days` | Minimum Backup and DR plan rule retention period in days. Whole number from `1` to `36135` days (1 day to 99 years; [Backup Vault](https://cloud.google.com/backup-disaster-recovery/docs/concepts/backup-vault)). | None: unset evaluates as insufficient evidence (inactive associations or failed backup jobs still fail). |
| Backup and DR backup plans and associations succeed and meet retention and freshness targets (`google-cloud.backupdr-plan-coverage-and-jobs`) | `max_backup_age_hours` | Maximum age in whole hours of the latest successful Backup and DR backup. Positive whole number of hours (`1` or greater; no provider-documented upper bound). | None: unset evaluates as insufficient evidence. |
| Backup and DR vaults enforce irreversible immutability locks (`google-cloud.backupdr-vault-immutability-lock`) | `min_backup_retention_days` | Minimum enforced retention duration in days for active BackupVault locks. Whole number from `1` to `36135` days (1 day to 99 years; [Backup Vault](https://cloud.google.com/backup-disaster-recovery/docs/concepts/backup-vault)). | None: unset evaluates as insufficient evidence (unlocked vaults or zero-retention locks still fail). |
| Backup and DR restore operations succeed within the restore-testing interval (`google-cloud.backupdr-restore-operations`) | `restore_test_interval_days` | Maximum interval in days between completed successful Backup and DR restore operations. Positive whole number (`1` or greater; no provider-documented upper bound). | None: unset evaluates as insufficient evidence. |
| Backup and DR vaults meet security, encryption, and resilience requirements (`google-cloud.backupdr-vault-security-and-resilience`) | `require_backup_vault_cmek` | Whether active BackupVaults must use Customer-Managed Encryption Keys (`true` or `false`). | None: unset evaluates as insufficient evidence (unrestricted vaults or zero enforced retention still fail). |
| Backup and DR vaults meet security, encryption, and resilience requirements (`google-cloud.backupdr-vault-security-and-resilience`) | `allowed_backup_vault_locations` | Google Cloud location IDs permitted for BackupVault resilience: 1 to 63 characters `[a-z0-9-]`, starting and ending alphanumeric ([Cloud Locations](https://cloud.google.com/about/locations)). | None: unset or confirmed none evaluates as insufficient evidence. |
| Cloud Logging centrally collects allowed and blocked application control events (`google-cloud.cloud-logging-app-control-events`) | `app_control_log_window_hours` | Opt-in lookback window in whole hours for Cloud Logging application control events. Positive whole number of hours (`1` or greater; [Cloud Logging entries.list](https://cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list) documents no fixed upper ceiling). | None: unset evaluates as insufficient evidence. Also controls the opt-in `logging.logEntries.list` probe in **Verify connection** and `entries:list` collection during runs. |
| Designated backup Cloud Storage buckets enforce irreversible Bucket Lock (`google-cloud.storage-bucket-lock-immutability`) | `backup_buckets` | Names of Cloud Storage backup buckets that must enforce a locked retention policy. 3 to 63 characters (or up to 222 with dots where every dot-separated label is 1 to 63 characters), `[a-z0-9._-]`, starting and ending alphanumeric, no `..`, not IPv4, and not starting with `goog` or containing `google`/`g00gle` ([Bucket Naming](https://cloud.google.com/storage/docs/buckets#naming)). | None: unset evaluates as insufficient evidence. Choosing **None** confirms no Cloud Storage backup buckets and evaluates as not applicable (even when `min_backup_retention_days` is unset). |
| Designated backup Cloud Storage buckets enforce irreversible Bucket Lock (`google-cloud.storage-bucket-lock-immutability`) | `min_backup_retention_days` | Minimum locked retention period in days for backup Cloud Storage buckets. Whole number from `1` to `36525` days (`3,155,760,000` seconds divided by `86,400`; [Bucket Lock](https://cloud.google.com/storage/docs/bucket-lock)). | None: unset evaluates as insufficient evidence when `backup_buckets` is non-empty (unlocked or zero-retention buckets still fail). |
| Managed Google Cloud online services use supported runtimes and Kubernetes versions (`google-cloud.unsupported-online-service-runtimes`) | `support_date_overrides` | Optional per-workspace overrides to the shipped versioned managed-runtime support-date catalog, formatted as `<service>:<id>=<YYYY-MM-DD>` (`cloud-functions:<runtime>`, `app-engine:<runtime>`, `gke:<major.minor>`) or unqualified `<runtime>=<YYYY-MM-DD>` (service-qualified overrides take precedence; strict 10-character calendar date, no spaces, no duplicate keys with conflicting dates). | Uses the shipped versioned lifecycle catalog by default when unset or confirmed none. Runtimes whose vendor publishes no fixed end-of-support date evaluate as insufficient evidence unless overridden. |
| Security Command Center threat findings are triaged within the SLA (`google-cloud.scc-threat-findings-triaged`) | `min_severity` | Lowest Security Command Center threat finding severity checked against triage SLAs: `low`, `medium`, `high`, or `critical`. `ISM-1228` names no numeric SLA. | None: unset evaluates as insufficient evidence. |
| Security Command Center threat findings are triaged within the SLA (`google-cloud.scc-threat-findings-triaged`) | `critical_triage_sla_hours`, `high_triage_sla_hours`, `medium_triage_sla_hours`, `low_triage_sla_hours` | Maximum age in whole hours, from `createTime` (or `eventTime`), that an active, unmuted `THREAT` finding of that severity may stay open. Positive whole number of hours (`1` or greater). Only severities at or above `min_severity` are needed. | None: an unset SLA at or above `min_severity` evaluates as insufficient evidence; an overdue finding with a set SLA still fails. |
| Server event logs reach a central log store or trigger log-based alerts (`google-cloud.logging-sinks-and-alerts`) | `siem_sink_destinations` | Cloud Logging sink destinations that feed your central log store or SIEM, exactly as the sink shows them: `logging.googleapis.com/...`, `pubsub.googleapis.com/...`, `bigquery.googleapis.com/...`, or `storage.googleapis.com/...` (no spaces, up to 2048 characters; [sink destinations](https://cloud.google.com/logging/docs/export/configure_export_v2#dest-path)). A matching enabled project sink, or a folder or organization sink with `includeChildren`, passes when its filter and exclusions keep Linux `syslog` and Windows `System` and `Security` event logs from Compute Engine. | None: with both settings unset the test evaluates as insufficient evidence while VMs run. Choosing **None** relies on alert policies alone. A project with no running VM passes. |
| Server event logs reach a central log store or trigger log-based alerts (`google-cloud.logging-sinks-and-alerts`) | `log_alert_policies` | Cloud Monitoring alert policies, by display name or `projects/<project>/alertPolicies/<id>` (1 to 512 characters), that must each be enabled, log-based (a log-match condition or a condition on a `logging.googleapis.com` metric), and notify at least one channel. | None: passes when every listed policy is ready, or when a central sink passes. Fails only when every configured path fails; one path failing while the other is unset evaluates as insufficient evidence. |
| Security log buckets are locked and only approved administrators can change them (`google-cloud.logging-bucket-and-sink-immutability`) | `log_buckets` | Cloud Logging bucket IDs that hold your security logs, such as `_Default` or a central `security-logs` bucket: 1 to 100 letters, digits, underscores, hyphens, or periods ([log buckets](https://cloud.google.com/logging/docs/buckets)). Each bucket with that ID, in any location, must be active and locked. `_Required` counts as locked for 400 days. | None: unset evaluates as insufficient evidence. Choosing **None** checks only sinks and administrators. An unlocked named bucket fails whatever else is set. |
| Security log buckets are locked and only approved administrators can change them (`google-cloud.logging-bucket-and-sink-immutability`) | `min_log_retention_days` | Minimum number of days a named log bucket, or a Cloud Storage bucket an enabled log sink exports to, must keep logs. Whole number from `1` to `3650` (the Cloud Logging maximum). | None: unset evaluates as insufficient evidence while a locked bucket needs comparing. A sink to a Cloud Storage bucket without a locked retention policy fails whatever this is. |
| Security log buckets are locked and only approved administrators can change them (`google-cloud.logging-bucket-and-sink-immutability`) | `approved_log_admin_principals` | Google Cloud IAM principals allowed to hold Logging Admin, Logs Configuration Writer, Owner, or Editor on the project or its folders and organization (`user:`, `group:`, `serviceAccount:`, `domain:`, `principal://`, or `principalSet://`). Google-managed service agents are not counted. | None: unset evaluates as insufficient evidence. A public grant (`allUsers`, `allAuthenticatedUsers`) of those roles fails whatever this is. |

Earlier builds read these 13 Google Cloud Essential Eight deployment environment variables, which have been removed and are no longer read by the server; configure their replacements on each test's **Settings** page under **Tests**: `OPEN_COMPLIANCE_GCP_APPROVED_BACKUP_ADMIN_PRINCIPALS` (`approved_backup_admin_principals` on `google-cloud.backupdr-vault-iam-controls`), `OPEN_COMPLIANCE_GCP_APP_CONTROL_POLICY_ASSIGNMENT_IDS` (`app_control_policy_assignment_ids` on `google-cloud.osconfig-app-control-policies`), `OPEN_COMPLIANCE_GCP_SUPPORTED_OS_RELEASES` and `OPEN_COMPLIANCE_GCP_UNSUPPORTED_OS_RELEASES` (replaced on `google-cloud.vm-os-version-and-eol` by the shipped versioned lifecycle catalog plus optional `support_date_overrides`), `OPEN_COMPLIANCE_GCP_MIN_BACKUP_RETENTION_DAYS` (`min_backup_retention_days` on `google-cloud.backupdr-plan-coverage-and-jobs`, `google-cloud.backupdr-vault-immutability-lock`, and `google-cloud.storage-bucket-lock-immutability`), `OPEN_COMPLIANCE_GCP_MAX_BACKUP_AGE_HOURS` (`max_backup_age_hours` on `google-cloud.backupdr-plan-coverage-and-jobs`), `OPEN_COMPLIANCE_GCP_RESTORE_TEST_INTERVAL_DAYS` (`restore_test_interval_days` on `google-cloud.backupdr-restore-operations`), `OPEN_COMPLIANCE_GCP_REQUIRE_BACKUP_VAULT_CMEK` (`require_backup_vault_cmek` on `google-cloud.backupdr-vault-security-and-resilience`), `OPEN_COMPLIANCE_GCP_ALLOWED_BACKUP_VAULT_LOCATIONS` (`allowed_backup_vault_locations` on `google-cloud.backupdr-vault-security-and-resilience`), `OPEN_COMPLIANCE_GCP_APP_CONTROL_LOG_WINDOW_HOURS` (`app_control_log_window_hours` on `google-cloud.cloud-logging-app-control-events`), `OPEN_COMPLIANCE_GCP_BACKUP_BUCKETS` (`backup_buckets` on `google-cloud.storage-bucket-lock-immutability`), and `OPEN_COMPLIANCE_GCP_SUPPORTED_ONLINE_SERVICE_RUNTIMES` and `OPEN_COMPLIANCE_GCP_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES` (replaced on `google-cloud.unsupported-online-service-runtimes` by the shipped versioned lifecycle catalog plus optional `support_date_overrides`).

### Access the tests need

The one-project commands on the connection page grant these permissions in a custom role:

```text
appengine.services.list
appengine.versions.list
backupdr.backupPlanAssociations.list
backupdr.backupPlans.list
backupdr.backupVaults.list
backupdr.locations.list
backupdr.operations.list
bigquery.datasets.get
cloudfunctions.functions.getIamPolicy
cloudfunctions.functions.list
cloudkms.cryptoKeys.getIamPolicy
cloudkms.cryptoKeys.list
cloudkms.keyRings.getIamPolicy
cloudkms.keyRings.list
cloudkms.locations.list
cloudsecurityscanner.scanruns.list
cloudsecurityscanner.scans.list
cloudsql.instances.list
compute.firewalls.list
compute.instances.list
compute.networks.list
container.clusters.list
essentialcontacts.contacts.list
iam.serviceAccountKeys.list
iam.serviceAccounts.list
logging.buckets.list
logging.sinks.list
monitoring.alertPolicies.list
osconfig.inventories.list
osconfig.osPolicyAssignmentReports.list
osconfig.osPolicyAssignments.list
osconfig.vulnerabilityReports.list
resourcemanager.projects.get
resourcemanager.projects.getIamPolicy
run.locations.list
run.services.getIamPolicy
run.services.list
securitycenter.findings.list
securitycentermanagement.securityCenterServices.list
serviceusage.services.list
storage.buckets.getIamPolicy
storage.buckets.list
```

The deployment script and manual commands below use eight predefined roles and one custom role on each project or the organization. These grants are broader than the reads the client uses. In particular, [Security Reviewer](https://docs.cloud.google.com/iam/docs/roles-permissions/iam#iam.securityReviewer) includes `logging.logEntries.list` and `logging.privateLogEntries.list`.

- **Predefined roles and the reads they cover:**
  - `roles/iam.securityReviewer` — `resourcemanager.projects.getIamPolicy`, `iam.serviceAccounts.list`, `iam.serviceAccountKeys.list`, `storage.buckets.list`, `storage.buckets.getIamPolicy`, `compute.networks.list`, `compute.firewalls.list`, `cloudsql.instances.list`, `run.locations.list`, `run.services.list`, `run.services.getIamPolicy`, `cloudfunctions.functions.list`, `cloudfunctions.functions.getIamPolicy`, `cloudkms.locations.list`, `cloudkms.keyRings.list`, `cloudkms.cryptoKeys.list`, `cloudkms.keyRings.getIamPolicy`, `cloudkms.cryptoKeys.getIamPolicy`, `essentialcontacts.contacts.list` (for `google-cloud.essential-contacts-security`), `monitoring.alertPolicies.list` (for `google-cloud.logging-sinks-and-alerts`), `logging.buckets.list` (for `google-cloud.logging-bucket-and-sink-immutability`), and `securitycentermanagement.securityCenterServices.list` (for `google-cloud.scc-threat-detection-enabled` and `google-cloud.scc-threat-findings-triaged`), plus `resourcemanager.projects.list`, `resourcemanager.folders.list`, `resourcemanager.organizations.getIamPolicy`, and `resourcemanager.folders.getIamPolicy` in organization scope. With a list of projects the inherited policies are not read, and the basic-roles, audit-logs, and service-account-admin results say so.
  - `roles/osconfig.viewer` — `osconfig.vulnerabilityReports.list`, `osconfig.inventories.list`, `osconfig.osPolicyAssignments.list`, and `osconfig.osPolicyAssignmentReports.list`.
  - `roles/securitycenter.findingsViewer` — `securitycenter.findings.list`.
  - `roles/serviceusage.serviceUsageViewer` — `serviceusage.services.list`.
  - `roles/cloudfunctions.viewer` — `cloudfunctions.functions.list`, `cloudfunctions.functions.getIamPolicy`, and `resourcemanager.projects.get` (`run.services.get` is not used by the connector).
  - `roles/appengine.appViewer` — `appengine.services.list` and `appengine.versions.list`.
  - `roles/container.clusterViewer` — `container.clusters.list`.
  - `roles/bigquery.metadataViewer` — grants `bigquery.datasets.get` (and `resourcemanager.projects.list`) to inspect BigQuery dataset metadata and ACLs for `google-cloud.bq-dataset-not-public` without table data access (`roles/iam.securityReviewer` does not include `bigquery.datasets.get`).
- **Custom role `openComplianceReadOnly` (9 read-only list permissions that overlap with Security Reviewer):**
  - `backupdr.backupVaults.list`, `backupdr.backupPlans.list`, `backupdr.backupPlanAssociations.list`, `backupdr.locations.list`, `backupdr.operations.list` — `roles/backupdr.viewer` includes backup object access and is flagged as a restricted backup role by `google-cloud.backupdr-vault-iam-controls`.
  - `cloudsecurityscanner.scans.list`, `cloudsecurityscanner.scanruns.list` — Web Security Scanner has no read-only predefined viewer role (`roles/cloudsecurityscanner.runner` can start and stop scans).
  - `compute.instances.list` — `roles/compute.viewer` also grants VM screenshots and guest attributes.
  - `logging.sinks.list` — `roles/logging.viewer` grants opt-in log-content reading and `roles/logging.configWriter` grants write access.
- **Opt-in log-content reading:** The one-project role omits `logging.logEntries.list`. Grant it separately only if you enable log-content checks. The deployment script already grants it through Security Reviewer. **Verify connection** probes `logging.logEntries.list` and runs call `entries:list` only when `app_control_log_window_hours` is configured on `google-cloud.cloud-logging-app-control-events`'s **Settings** page. Missing `logging.logEntries.list` makes only `google-cloud.cloud-logging-app-control-events` insufficient evidence and never degrades connector health. To opt in, create a custom role granting `logging.logEntries.list` (or bind `roles/logging.viewer` if your policy allows reading project logs) on the target projects or organization.

The identity that runs Open Compliance needs only **Service Account Token Creator** (`roles/iam.serviceAccountTokenCreator`) on that one service account. Tokens are scoped to `cloud-platform.read-only` and `compute.readonly` where the API accepts them (Resource Manager, Cloud Storage, Compute Engine, and BigQuery); a bucket's allow policy, IAM, Cloud SQL Admin, Cloud Run Admin, Cloud KMS, Backup and DR, OS Config, Service Usage, Security Command Center, Web Security Scanner, Cloud Functions, App Engine, GKE, and Cloud Logging accept `cloud-platform`, and the IAM roles keep every call read-only. [Security Reviewer](https://cloud.google.com/iam/docs/roles-permissions/iam#iam.securityReviewer) · [BigQuery Metadata Viewer](https://cloud.google.com/iam/docs/roles-permissions/bigquery#bigquery.metadataViewer) · [Service account impersonation](https://cloud.google.com/iam/docs/service-account-impersonation) · [generateAccessToken](https://cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateAccessToken)

### Set up with the script

`deploy/gcp/setup-read-only.sh` does every step below — enabling the base read APIs, creating the service account, creating or updating the narrow custom role `openComplianceReadOnly`, binding the eight predefined viewer roles plus `openComplianceReadOnly`, and granting impersonation — and prints the settings to add. Run it as someone who may change IAM and custom roles on the projects or the organization. It is safe to run again.

```sh
deploy/gcp/setup-read-only.sh --projects my-project --operator you@example.com \
  --workspace my-workspace
# or, for an organization:
deploy/gcp/setup-read-only.sh --organization 123456789012 --host-project my-ops-project \
  --operator you@example.com --workspace my-workspace
```

With `--organization`, the script enables the base APIs only in the host project. In every other project where they are off, enable them there so those tests do not report insufficient evidence:

```sh
gcloud services enable serviceusage.googleapis.com storage.googleapis.com \
  sqladmin.googleapis.com logging.googleapis.com run.googleapis.com \
  cloudfunctions.googleapis.com cloudkms.googleapis.com \
  bigquery.googleapis.com essentialcontacts.googleapis.com \
  monitoring.googleapis.com --project OTHER_PROJECT
```

In addition to the core project APIs (`serviceusage.googleapis.com`, `storage.googleapis.com`, `sqladmin.googleapis.com`, and `logging.googleapis.com`), every project read needs these six APIs enabled so those tests do not report insufficient evidence:

- `run.googleapis.com` (Cloud Run Admin API) — needed by `google-cloud.run-no-public-invoker` and to inspect the backing Cloud Run services of 2nd gen Cloud Functions for `google-cloud.functions-no-public-invoker`.
- `cloudfunctions.googleapis.com` (Cloud Functions API) — needed by `google-cloud.functions-no-public-invoker` (and `google-cloud.unsupported-online-service-runtimes`).
- `cloudkms.googleapis.com` (Cloud KMS API) — needed by `google-cloud.kms-key-not-public` to inspect key ring and key IAM policies.
- `bigquery.googleapis.com` (BigQuery API) — needed by `google-cloud.bq-dataset-not-public` to list datasets and read dataset ACLs.
- `essentialcontacts.googleapis.com` (Essential Contacts API, no charge) — needed by `google-cloud.essential-contacts-security` to read the contacts Google resolves for the project, including those set on its folders and organization. With the API off the test reports insufficient evidence naming the project.
- `monitoring.googleapis.com` (Cloud Monitoring API) — needed by `google-cloud.logging-sinks-and-alerts` to list alert policies. With the API off, the test passes only through a central log sink, and otherwise reports insufficient evidence.

`google-cloud.scc-threat-detection-enabled` and `google-cloud.scc-threat-findings-triaged` read the Security Center Management API (`securitycentermanagement.googleapis.com`), which the script leaves as it is, like Security Command Center itself: Event Threat Detection and Virtual Machine Threat Detection come with the Premium and Enterprise tiers. Enable the API in each project read where Security Command Center runs; with it off, or on the Standard tier, the tests report insufficient evidence rather than passing.

### The same steps with gcloud

```sh
HOST=my-project                       # where the service account lives
SA=open-compliance-reader@$HOST.iam.gserviceaccount.com
CUSTOM_ROLE=openComplianceReadOnly
CUSTOM_PERMS="backupdr.backupVaults.list,backupdr.backupPlans.list,backupdr.backupPlanAssociations.list,backupdr.locations.list,backupdr.operations.list,cloudsecurityscanner.scans.list,cloudsecurityscanner.scanruns.list,compute.instances.list,logging.sinks.list"

gcloud services enable iamcredentials.googleapis.com iam.googleapis.com \
  cloudresourcemanager.googleapis.com serviceusage.googleapis.com \
  storage.googleapis.com sqladmin.googleapis.com logging.googleapis.com \
  run.googleapis.com cloudfunctions.googleapis.com \
  cloudkms.googleapis.com bigquery.googleapis.com \
  essentialcontacts.googleapis.com monitoring.googleapis.com --project "$HOST"
gcloud iam service-accounts create open-compliance-reader --project "$HOST" \
  --display-name "Open Compliance read-only"

# Create the narrow custom role on each project (or once with --organization ORG_ID):
gcloud iam roles create "$CUSTOM_ROLE" --project my-project \
  --title "Open Compliance Read-Only Metadata" \
  --description "Least-privilege read-only metadata list permissions for Open Compliance Google Cloud tests. No data or log-content access." \
  --permissions "$CUSTOM_PERMS" --stage GA

# Bind the predefined viewer roles + custom role on each project
# (or once with: gcloud organizations add-iam-policy-binding ORG_ID ... and organizations/ORG_ID/roles/$CUSTOM_ROLE):
for role in \
  roles/iam.securityReviewer \
  roles/osconfig.viewer \
  roles/securitycenter.findingsViewer \
  roles/serviceusage.serviceUsageViewer \
  roles/cloudfunctions.viewer \
  roles/appengine.appViewer \
  roles/container.clusterViewer \
  roles/bigquery.metadataViewer \
  "projects/my-project/roles/$CUSTOM_ROLE"
do
  gcloud projects add-iam-policy-binding my-project \
    --member "serviceAccount:$SA" --role "$role" --condition None
done

gcloud iam service-accounts add-iam-policy-binding "$SA" --project "$HOST" \
  --member user:you@example.com --role roles/iam.serviceAccountTokenCreator
```

The script and these steps leave Compute Engine and optional or paid workload APIs (App Engine, GKE, OS Config, Backup and DR, Security Command Center and its Security Center Management API, Web Security Scanner) as they are: enabling Compute Engine creates the default network in a project that has none, and enabling paid services can incur charges. Cloud Run Admin (`run.googleapis.com`), Cloud Functions (`cloudfunctions.googleapis.com`), Cloud KMS (`cloudkms.googleapis.com`), and BigQuery (`bigquery.googleapis.com`) must be enabled in every project read, or their tests report insufficient evidence rather than passing. Where an optional runtime API (App Engine or GKE) is disabled, the runtime check skips it without degrading connector health; where Compute Engine is off, the network, firewall, and VM tests show insufficient evidence for that project.

### Connect the server

On the host that runs Open Compliance, sign in once as the operator the script named, and make that project the quota project for the token calls:

```sh
gcloud auth application-default login
gcloud auth application-default set-quota-project my-project
```

This writes `~/.config/gcloud/application_default_credentials.json`. By default, `OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT` reads `GOOGLE_APPLICATION_CREDENTIALS` when it is set, otherwise that file, and never falls back silently to the host metadata server. To use the Google Cloud runtime's host metadata identity explicitly, set `OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY=true` (either with `OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT` so the host identity impersonates it, or without it to read directly as the host's service identity). With Docker Compose, add the printed settings and mount the file read-only through the overlay; the file must be readable by the app container's UID 10001:

```sh
export OPEN_COMPLIANCE_GCP_ADC_FILE="$HOME/.config/gcloud/application_default_credentials.json"
docker compose -f compose.yaml -f compose.https.yaml -f deploy/compose/google-cloud.yaml up -d
```

`gcloud auth application-default login --impersonate-service-account` also works: the server uses its source credentials and impersonates the configured account itself. A server without Application Default Credentials can use a key file instead (`OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE`); Google recommends impersonation over keys. With Docker Compose, `compose.yaml` forwards all `OPEN_COMPLIANCE_GCP_*` settings without forwarding ambient `GOOGLE_APPLICATION_CREDENTIALS`, `deploy/compose/google-cloud.yaml` mounts `OPEN_COMPLIANCE_GCP_ADC_FILE` read-only inside the container at `/run/secrets/google_cloud_adc` without requiring `OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT`, and `deploy/compose/google-cloud-credentials.yaml` takes the host file path from `OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE` in `.env` and mounts it read-only inside the container at `/run/secrets/google_cloud_credentials`.

### Check it works

Start from an installation with the settings above in place.

1. Sign in as a workspace operator and open **Setup check**. The **Google Cloud service account** probe mints a token with the configured credential and names what is wrong if it cannot.
2. Open **Google Cloud** in the navigation and choose **Verify connection**. It checks every permission the tests need with `testIamPermissions` for each project and names any that are missing; `POST /api/connectors/google-cloud/verify` also returns `identity` (and `sourceIdentity` when impersonating), and the **Google Cloud** screen shows them under **Access** as **Identity used** and **Source identity**. With `OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY=true`, **Credential** reads **Host metadata identity** and **Identity used** is the service account the host answered as; if `OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT` is also set, **Identity used** is that impersonated account and **Source identity** is the host's own account. With an organization it also checks the permission to read the policy of the organization and of each folder above the projects, because the basic-roles, audit-logs, and service-account-admin tests read those policies.
3. Choose **Run now**. It reads every project once.
4. Choose **Enable schedule**, keep or change the interval (24 hours unless you change it, 1 to 168), and save. The first scheduled run is one interval later; nothing runs on a schedule until you save one.
5. The results appear on the **Google Cloud** screen, one row per test and project, and in **Tests**, where each test shows its controls and framework requirements. Each result is also an Evidence check that can be reviewed and selected for an audit engagement.

## Slack setup

The Slack connector reads the member list of one Slack workspace through a read-only Slack app and runs the Slack tests on a schedule. It asks Slack for two read-only user scopes — `users:read` (the member list, roles, two-factor state and `deleted`) and `users:read.email` (each member's `profile.email`, needed to match people who left against the workspace's HR people roster) — and calls only `auth.test`, `users.list` and, when you disconnect, `auth.revoke` on its own token. It never posts, changes or deletes anything in Slack. The setup kit is [`deploy/slack/app-manifest.json`](../deploy/slack/app-manifest.json): no bot user, no event subscriptions, no slash commands and no write scopes.

### Connect Slack step by step

The **Connect Slack** form asks for **Team ID**, and either **App client ID** with **App client secret** (Open Compliance on HTTPS) or a **User OAuth token** (any address). You need a Slack workspace owner or admin: only their token sees each member's two-factor state.

1. **Team ID:** open Slack in a browser. The address is `https://app.slack.com/client/T…/…`; the part that starts with `T` is the team ID. For an Enterprise organization install use the organization ID, which starts with `E`.
2. Open [api.slack.com/apps](https://api.slack.com/apps) > **Create New App** > **From a manifest**. For an organization-wide Enterprise installation, use the [Enterprise path](#enterprise-organization-optional) instead.
3. Paste [`deploy/slack/app-manifest.json`](../deploy/slack/app-manifest.json). Replace `https://compliance.example.com` in `redirect_urls` with your Open Compliance address. The **Connect Slack** form shows the full redirect address to use. Pick the workspace, choose **Next**, review the summary and choose **Create**.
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

### Create the app from the manifest

1. Open [api.slack.com/apps](https://api.slack.com/apps), choose **Create New App**, then **From a manifest**.
2. Paste `deploy/slack/app-manifest.json`. For the OAuth install, replace `https://compliance.example.com` in `redirect_urls` with your installation's exact public origin, so the URL ends in `/api/connectors/slack/callback`. For the token file, the redirect URL is never used; leave it.
3. Pick the workspace, choose **Next**, review the summary and choose **Create**. Under **OAuth & Permissions** check that the only user token scopes are `users:read` and `users:read.email` and that there are no bot token scopes.
4. Find the team ID: [open Slack in a browser](https://slack.com/help/articles/221769328-Locate-your-Slack-URL-or-ID) and copy the `T…` segment after `/client/`.

### Install it (public HTTPS origin)

1. On **Basic Information**, copy the Client ID and the Client Secret. Put the secret alone in a file readable by the app container's UID 10001 and mount it read-only.
2. Set `OPEN_COMPLIANCE_SLACK_WORKSPACE`, `OPEN_COMPLIANCE_SLACK_TEAM_ID`, `OPEN_COMPLIANCE_SLACK_CLIENT_ID` and `OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE`, then restart.
3. Sign in to Open Compliance as an operator of that workspace, open **Slack**, choose **Connect Slack**, set how often the tests run and, if you want the owner and admin count judged, the largest number of owners and admins you accept. Slack states no number for it, so there is no default.
4. Approve the install in Slack, then choose **Finish connecting Slack**. The install is bound to your session and expires after ten minutes.

Install as a Slack workspace owner or admin: Slack shows each member's two-factor state only to an owner's or admin's token. With another member's token the two-factor tests record insufficient evidence.

### Install it (local run without HTTPS)

1. On the app's **OAuth & Permissions** page choose **Install to Workspace** as a Slack workspace owner or admin, and approve.
2. Under **OAuth Tokens**, copy the **User OAuth Token** (`xoxp-…`) into a private file and set `OPEN_COMPLIANCE_SLACK_TOKEN_FILE` to its path, with `OPEN_COMPLIANCE_SLACK_WORKSPACE` and `OPEN_COMPLIANCE_SLACK_TEAM_ID`. Restart.
3. In Open Compliance open **Slack** and choose **Connect Slack**. The connector checks the token's team against `OPEN_COMPLIANCE_SLACK_TEAM_ID`, seals the token and stores the connection.

### Enterprise organization (optional)

Slack shows whether a member signs in through SSO only through `admin.users.list`, which is "only available to Slack workspaces on an Enterprise plan" and needs the app installed "on the entire org, not on an individual workspace" by an admin or Owner of the Enterprise organization ([admin.users.list](https://docs.slack.dev/reference/methods/admin.users.list)). Slack does not say what an admin scope does on a workspace that is not Enterprise, so the connector asks for it only when you choose this path.

1. Create the app from [`deploy/slack/app-manifest-enterprise.json`](../deploy/slack/app-manifest-enterprise.json) instead: user scopes `users:read`, `users:read.email` and `admin.users:read`, org-level deployment on, still no bot user, events or write scopes.
2. Set `OPEN_COMPLIANCE_SLACK_TEAM_ID` to the organization ID (`E…`).
3. In Open Compliance choose **Connect Slack**, tick **Enterprise organization**, and tick **Our identity provider enforces MFA** only if the identity provider behind Slack SSO requires multi-factor authentication at sign-in (that provider is tested by its own connector).
4. Approve the install in Slack as an Org Owner or Org Admin, on the whole organization. With the token file, install the app on the organization from the app's settings page and use that user token.

On this path a member passes with two-factor authentication on, or with SSO where you confirmed that the identity provider enforces MFA. A member with neither fails. A member who signs in through SSO without that confirmation is insufficient evidence. **Edit schedule** changes the confirmation; changing the install path needs a new install.

The Slack screen offers this path (the **Enterprise organization** choice, and **Reconnect through the Enterprise install** for a workspace on Enterprise connected without `admin.users:read`) only when `OPEN_COMPLIANCE_SLACK_TEAM_ID` is the organization ID: an org-level install names the organization, not a workspace, so a server that accepts a `T…` workspace ID refuses it. Under a workspace ID the screen says what to change first: create the app from `app-manifest-enterprise.json` and set `OPEN_COMPLIANCE_SLACK_TEAM_ID` to the `E…` ID.

The tests read one workspace: the one `auth.test` names for the token. Its ID is the target of every Slack check, and the Slack screen names it under **Tests read**. Reading every workspace of the organization (`admin.users.list` without `team_id`) is not part of this release.

An install that does not finish (cancelled in Slack, expired, for another team, or Slack unavailable) returns to the Slack screen, which says why.

### The tests and the plan they depend on

| Test | Reads | Starter controls | Plan |
| --- | --- | --- | --- |
| Slack owner and admin two-factor authentication | `users.list` (`users:read`); on the Enterprise path also `admin.users.list` (`admin.users:read`) | Two-step verification for administrators, Privileged access restricted | Any plan for two-factor state. SSO sign-in state only on the Enterprise path |
| Slack member two-factor authentication | As above | Authentication standard | As above |
| Slack owners and admins within the limit | `users.list` (`users:read`); on the Enterprise path also the organization's admins and owners from `admin.users.list` with `include_admins` and `include_owners` (`admin.users:read`) | Privileged access restricted | Any plan for workspace roles; organization roles only on the Enterprise path |
| Slack accounts of people who left are deactivated (`slack.leavers-deactivated@1`) | `users.list` (`users:read` and `users:read.email`) and the workspace's latest HR people roster; on the Enterprise path also `admin.users.list` (including `is_active=false`, `admin.users:read`) for `is_active` and `deactivated_ts` | Access removal for leavers and movers | Any plan for `deleted` and `profile.email`; `is_active` and `deactivated_ts` on the Enterprise path |

The leaver test reads no HR system itself: it reads the latest people roster an HR connector recorded for the workspace (today, the roster of the latest Rippling run; see "Rippling setup"), matching each person recorded as having left to the Slack account with their work email without regard to case. Without `users:read.email`, with no HR roster, or with a roster read in part, it records insufficient evidence and never passes. A person who left with no Slack account or a deactivated one (`deleted` true, or `is_active` false on the Enterprise path) passes; an active Slack account after their end date plus **Leaver grace days** fails. **Leaver grace days** (`leaver_grace_days`) is set on the test's own page under **Tests** and has no default because the research states no value; while it is unset, any active account after the person's end date is undecided and records insufficient evidence with partial coverage.

The plan comes from `auth.test`: it names an Enterprise organization and does not tell Free, Pro and Business+ apart. Outside the Enterprise path a member without two-factor authentication is insufficient evidence, never a failure, because whether they sign in through SSO is not exposed on their plan; the result names the plan. There the two-factor tests can pass or stay unproven, but cannot fail, and the Slack screen says so. A listing that stops early (a refused scope, a rate limit, Slack unavailable) or lists no active member is insufficient evidence too, the run is recorded as incomplete, and the schedule keeps running. When Slack limits requests it names a wait in `Retry-After`; the connector waits that long and asks again while the run's time allows.

### Disconnect

**Disconnect** on the Slack screen calls `auth.revoke` on the connector's token and then deletes the sealed token. If Slack cannot be reached, nothing is deleted; try again. A reconnect that stores a different token also revokes the earlier one. To remove the app entirely, also delete it at [api.slack.com/apps](https://api.slack.com/apps).

### Check it works

1. `check-deployment` reports `slack: configured`; otherwise the Slack connector stays off and the startup log names the setting to fix.
2. **Verify connection** on the Slack screen: it shows the team, the plan and the granted scopes, and names any scope the tests need that the token lacks.
3. **Run now**: each test records a result in the Tests list, with what it read.
4. The results appear on the Slack screen, in **Tests** and in **Evidence**; scheduled runs follow at the interval you set.

## Email domain setup

The Email domains connector reads the public DNS records of the domains an organization sends mail from. It needs no credentials, no provider account and no deployment setting. The API server only needs outbound DNS through its operating system resolver. It runs only in private workspaces; the public demo has no email domains.

1. Open **Email domains** and choose **Add domain**. Enter the domain, for example `example.com`; enter an international name in its `xn--` form, which the form shows when you type the name in its own script. For a domain that never sends mail (a parked domain), tick **This domain never sends mail**.
2. List the DKIM selectors each sending domain signs with, one per line or separated by commas. DNS cannot list them, so enter the ones your mail platform publishes. Google Workspace uses `google` unless the Admin console shows another. Microsoft 365 uses `selector1` and `selector2`. A domain with no selector still gets its SPF and DMARC tests; its DKIM tests report insufficient evidence until a selector is added.
3. Choose **Run now** to read every listed domain. Nothing runs on its own until you choose **Enable schedule** and save an interval (the form offers 24 hours; 1 to 168 hours are accepted). Every listed domain is then read again after each interval, and **Edit schedule** changes it.

Each domain shows one result per test: SPF record published, SPF fails unapproved senders, SPF within the 10-lookup limit, DKIM key published, DKIM key strength (RSA keys of 2048 bits or more), DMARC record published, DMARC policy reject, DMARC subdomain policy, DMARC aggregate and failure report addresses, DMARC report destinations authorised, and, for parked domains, a record set that refuses all mail. Open a result to see the records as read, where and when they were read, and how to fix it. Each run is recorded as Evidence checks through the shared connector contract, so results can be reviewed, linked to controls and exported like any other check.

A lookup that fails or times out is insufficient evidence, never a pass. A run reads for at most the run lease that scheduled GitHub collection uses (180 seconds); a name it could not read by then is insufficient evidence, and the run still records what it read. Another run can start only when that lease has ended, and only the newest run records. The DNSSEC status of each domain is shown where the resolver can determine it: validated, not signed, or not determinable. Not determinable is never reported as signed. A resolver that cannot carry DNSSEC data still answers the record lookups.

### Check it works

1. Add a domain you control and run it. The screen should list the domain with a result for each test and the time of the last run.
2. Publish or change a record in DNS (for example set a DMARC policy to `reject`), wait for the record's TTL to pass, choose **Run now** and confirm the matching result changes.
3. To see a failed lookup, run the domain while the server cannot reach DNS. The results read insufficient evidence and the last run is marked as incomplete.

The deployment kit needs no change: there are no environment variables, secrets or overlay files for this connector.

## Credential management

Operators manage enabled connectors on the **Connectors** screen (`/?view=connectors`, API `/api/connectors/inventory`). It lists each provider with its selected resources, where its secret is read from, its connection health, the last attempt, the last complete run and the next scheduled run. Environment settings are the bootstrap: a connector nobody has changed uses them unchanged. After a rotation the inventory's reference is the active one: startup, every scheduled run, manual capture, the setup check and `check-deployment` sign with it, and the `*_FILE` key is no longer read. A connector secret never stops the server: when the active key cannot be read, the server starts, GitHub health shows failing with the reason, and collection waits until the file is readable again or another reference is rotated in. A restored file needs no restart: manual capture and Verify read it again on their next use, and a scheduled run reads it when it starts. `check-deployment` reports GitHub as invalid while the key in force cannot be read or holds no RSA private key.

| Setting | Purpose |
| --- | --- |
| `OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY` | Absolute path of the directory every runtime secret reference must resolve inside, for example `/run/secrets` in Docker Compose. Without it, rotation on the Connectors screen is unavailable and the `*_FILE` settings stay the only source. The directory must be owned by the operator and not shared with other services. |

- **Change scope** sets the GitHub repositories the connector may read. Names compare case-insensitively, as on GitHub. Scheduled runs, manual capture and date windows collect only the configured repository and only while it is selected; the screen marks it as collected, and shows no next run while it is left out.
- **Rotate secret** takes a file name or a path inside the secret directory, never the secret itself. A reference with `..`, a path outside the directory, a symbolic link at any step, a hard link, anything but a regular file, or a file over 4 KiB (a 4096-bit RSA key in PEM is about 3.3 KB) is refused. Mount key files directly, not through links. The new key passes a dry read first, against every selected repository, or against the installation when none is selected; the next run uses it without a restart, and the replaced reference is kept until a run with the new one completes. GitHub Apps accept two private keys at once, so delete the old key in GitHub only after the screen no longer lists a previous reference.
- **Disconnect** stops every new run, scheduled or manual, and records who disconnected and when. Earlier runs, checks and receipts stay readable and exportable. **Reconnect** resumes collection with the recorded selection and reference.
- Health is its own state (healthy, degraded, failing, disconnected), separate from source coverage and check results. Every change is an Activity event; secret values never appear in responses, logs, Activity or the database.
- Google Workspace appears with its customer account and its client secret file; its scope and secret still come from the deployment settings, and its administrator roster is confirmed on the Google Workspace screen.

Support local deployment with operator-managed secret files or service environment injection. Docker Compose deployments can use the same documented key names with their preferred secret manager. Credential rotation must revalidate the scope and preserve evidence from previous runs.

## Optional Doppler injection

Doppler can inject server environment variables for a deployment that already uses it. Use the dedicated Open Compliance workspace and its `open-compliance` project, with a config in the appropriate `dev`, `stg`, or `prd` environment. Authenticate the CLI to that workspace or use a service token scoped to one of its configs. Project names can repeat across workspaces, so verify the credential's workspace before selecting the project and config. Keep the credential on the host.

Compose accepts `OPEN_COMPLIANCE_DATABASE_URL` as an optional direct override for the application. To keep the URL in a mounted file, use the external PostgreSQL overlay. [External PostgreSQL configuration](self-hosting.md#use-external-postgresql) The defaults keep the synthetic demo usable without a secret manager. Connector-specific keys will be documented when each connector ships. After setting the desired server environment in Doppler, an authorized operator can run:

```sh
doppler run --project open-compliance --config dev -- docker compose up -d
```

Use a config-scoped read-only service token for noninteractive deployments and keep it in the host or pipeline's secret store. Verify environment resolution without printing values, and recreate the app service after rotating a secret it reads at startup. [Doppler CLI](https://docs.doppler.com/docs/cli) · [Doppler service tokens](https://docs.doppler.com/docs/service-tokens)

## Azure setup

The Azure connector reads the subscriptions you list with a read-only identity and runs its tests on a schedule, one check per test and subscription. In the public demo the connector stays off, and the startup log names the reason. Any other setting it refuses is named there too, and the setup check reports the Azure configuration as invalid. The identity needs the built-in **Reader** role on each subscription for Azure Resource Manager reads, plus the read-only Microsoft Graph application permission **`User.Read.All`** (with tenant admin consent) for the two RBAC user checks (`azure-rbac-no-guest-owners` and `azure-rbac-no-disabled-accounts`), and it grants no write permissions. Without `User.Read.All` consent, those two checks report insufficient evidence naming `User.Read.All` while all ARM tests continue to run. When the Microsoft Entra ID connector is connected for the same workspace and tenant, **Backup vault RBAC access controls** also resolves group-assigned vault roles to their transitive members through the Entra ID connector's existing `GroupMember.ReadBasic.All` access.

### Connect Azure step by step

The **Connect Azure** form asks for **Tenant ID**, **Subscriptions**, **Client ID**, and a **Client secret** (or a **Client certificate**). Use subscriptions in the same tenant. You need permission to register apps (for example, Application Developer) and assign roles on each subscription (Role Based Access Control Administrator, Owner or User Access Administrator). The CLI consent command requires a Global Administrator. If consent fails, a Privileged Role Administrator can grant it in the Microsoft Entra admin center under **App registrations** > the app > **API permissions** > **Grant admin consent**.

If a VM references a data collection rule outside the subscriptions covered by Reader, grant the app `Microsoft.Insights/dataCollectionRules/read` on that rule so the server log checks can read it.

**1. Run the setup script**

1. In the [Azure portal](https://portal.azure.com), open **Cloud Shell** (the `>_` button at the top) and choose **Bash**.
2. Find your subscription IDs: `az account list --output table` shows them in the **SubscriptionId** column.
3. Run:

   ```sh
   git clone --depth 1 https://github.com/1lker/openCompliance && cd openCompliance
   deploy/azure/setup-read-only.sh <subscription-id> [<subscription-id> ...]
   ```

   It creates the app registration `open-compliance-read-only`, gives it **Reader** on each subscription, adds the read-only Microsoft Graph permission `User.Read.All` with admin consent, and writes a new client secret to `open-compliance-azure-client-secret`. It prints the tenant ID and client ID.
4. Show the secret: `cat open-compliance-azure-client-secret`. Delete the file once it is saved in Open Compliance.

By hand in the portal: **Microsoft Entra ID** > **App registrations** > **New registration** (single tenant). Copy **Application (client) ID** and **Directory (tenant) ID** from **Overview**. Under **API permissions** > **Add a permission** > **Microsoft Graph** > **Application permissions**, select `User.Read.All`, choose **Add permissions** and grant admin consent. Under **Certificates & secrets** > **Client secrets** > **New client secret**, create a secret and copy its **Value**. In each subscription, open **Access control (IAM)** > **Add** > **Add role assignment**, select **Reader** and assign it to the app.

**2. Connect it in Open Compliance**

1. Open **Connectors** > **Azure** and choose **Connect Azure**.
2. Fill **Tenant ID**, **Subscriptions** (comma-separated), **Client ID** and **Client secret**.
3. Choose **Save and connect**.

**3. Check that it works**

The server reads every subscription right after the save and then every 24 hours. Connected looks like this: the **Azure** row on **Connectors** reads **Connected**, and each test shows one result per subscription. Without the Graph consent, only the two guest and disabled account tests read insufficient evidence naming `User.Read.All`.

| What you see | What to do |
| --- | --- |
| A subscription is refused | It belongs to another tenant, or the app has no **Reader** role on it. |
| The secret is refused | Secrets expire. Create a new one in **Certificates & secrets** and save it again. |

### Create the read-only identity

Sign in with the Azure CLI as someone who may create app registrations and assign roles on the subscriptions (Owner or User Access Administrator) — and, to grant tenant admin consent for Microsoft Graph `User.Read.All` in the same run, a Privileged Role Administrator or Global Administrator — then run the script with the subscription IDs:

```sh
az login
deploy/azure/setup-read-only.sh <subscription-id> [<subscription-id> ...]
```

It creates the app registration `open-compliance-read-only` and its service principal, assigns **Reader** on each subscription (for Azure Resource Manager reads), adds the read-only Microsoft Graph application permission **`User.Read.All`** if not already declared (the least-privileged Microsoft Graph application permission for `GET /v1.0/users/{id}`, needed by `azure-rbac-no-guest-owners` and `azure-rbac-no-disabled-accounts` to read `userType`, `userPrincipalName`, `externalUserState`, `creationType`, `identities`, and `accountEnabled` on user principals holding Azure RBAC roles) and attempts tenant admin consent only when the service principal does not already hold that app role, writes a new client secret to `./open-compliance-azure-client-secret` with mode 0600 without printing it, and prints the settings to add. When `User.Read.All` is already declared or already consented, re-running the script (for example to rotate a secret or add subscriptions) skips those steps and says so. If your account cannot grant tenant admin consent on first setup, the script still finishes setting up the ARM identity and prints the exact `az ad app permission admin-consent` command for a tenant administrator. It refuses a subscription of another tenant, never overwrites an existing secret file and leaves no secret file when Azure refuses to create the secret. It reuses an app registration of that name only when there is exactly one and you own it; otherwise it asks for another `--name`. `--name` and `--secret-file` change the defaults. The client secret expires after the Azure CLI's default lifetime; run the script again before then to add a new one.

The same steps as plain commands:

```sh
tenant=$(az account show --query tenantId --output tsv)
app_id=$(az ad app create --display-name open-compliance-read-only --sign-in-audience AzureADMyOrg --query appId --output tsv)
principal=$(az ad sp create --id "$app_id" --query id --output tsv)
# Built-in Reader on each subscription for Azure Resource Manager reads
for subscription in <subscription-id> ...; do
  az role assignment create --assignee-object-id "$principal" --assignee-principal-type ServicePrincipal \
    --role "Reader" --scope "/subscriptions/$subscription"
done
# Microsoft Graph User.Read.All (application permission) for azure-rbac-no-guest-owners
# and azure-rbac-no-disabled-accounts to read user profile fields via GET /v1.0/users/{id}
az ad app permission add --id "$app_id" \
  --api 00000003-0000-0000-c000-000000000000 \
  --api-permissions df021288-bdef-4463-88db-98f22de89214=Role
# Tenant admin consent (requires Privileged Role Administrator or Global Administrator)
az ad app permission admin-consent --id "$app_id"
(umask 077; az ad app credential reset --id "$app_id" --append --display-name open-compliance \
  --query password --output tsv > open-compliance-azure-client-secret)
```

To use a certificate instead of a secret, create one with `az ad app credential reset --id "$app_id" --append --create-cert --keyvault <vault> --cert <name>`, or upload your own with `--cert @certificate.pem`, and give the server a PEM file that holds the certificate and its RSA private key. [Register an application](https://learn.microsoft.com/entra/identity-platform/quickstart-register-app) · [Assign Azure roles with the CLI](https://learn.microsoft.com/azure/role-based-access-control/role-assignments-cli) · [Grant tenant-wide admin consent](https://learn.microsoft.com/entra/identity/enterprise-apps/grant-admin-consent) · [Certificate credentials](https://learn.microsoft.com/entra/identity-platform/certificate-credentials)

### Settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_AZURE_WORKSPACE` | The workspace the checks are recorded in |
| `OPEN_COMPLIANCE_AZURE_TENANT_ID` | The directory (tenant) ID. A listed subscription of another tenant is refused and its tests record insufficient evidence |
| `OPEN_COMPLIANCE_AZURE_SUBSCRIPTIONS` | Comma-separated subscription IDs. Only these are read; there is no tenant-wide discovery |
| `OPEN_COMPLIANCE_AZURE_CLIENT_ID` | The app registration's application (client) ID. Required with a secret or certificate file unless `OPEN_COMPLIANCE_AZURE_USE_AZURE_CLI=true` is set |
| `OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE` or `OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE` | Exactly one, with a client ID: a server-side file holding the client secret, or a PEM file with the certificate and its private key. With Docker Compose, set it in `.env` to the host file path and add `deploy/compose/azure.yaml` (mounts it read-only inside the container at `/run/secrets/azure_client_secret`) or `deploy/compose/azure-certificate.yaml` (mounts it read-only inside the container at `/run/secrets/azure_client_certificate`). The file is read when a token is needed and is never stored or logged |
| `OPEN_COMPLIANCE_AZURE_USE_AZURE_CLI` | Set to `true` (or `1`) to sign in with the host's Azure CLI login (`az login`) instead of an app registration. Cannot be combined with `OPEN_COMPLIANCE_AZURE_CLIENT_ID`, `OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE`, or `OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE` |

Each run asks the tenant's token endpoint for a short-lived Azure Resource Manager token (`https://management.azure.com/.default`) — and, for the two RBAC user checks, a short-lived Microsoft Graph token (`https://graph.microsoft.com/.default`) — with the client credentials grant; a certificate signs a client assertion. Tokens are kept in memory for that run only.

**Local use with the Azure CLI.** On your own machine, sign in with `az login --tenant <tenant-id>` and set the workspace, tenant, subscriptions, and `OPEN_COMPLIANCE_AZURE_USE_AZURE_CLI=true` (leaving out client ID, secret file, and certificate file). The server asks the signed-in CLI for each token and never uses the host CLI unless `OPEN_COMPLIANCE_AZURE_USE_AZURE_CLI=true` is set. Your own account needs Reader on the subscriptions (and Microsoft Graph `User.Read.All` directory read access for the two RBAC user checks).

### Test parameters

Thresholds come from the audited research or from the provider document linked in the table. A setting replaces its default list; include the default values you want to keep. To empty the internet sources, the RDP or SSH ports or the Activity Log categories, set the list to a single comma: the test then records insufficient evidence and names the parameter, until you set values again. The other lists need at least one value.

| Setting | Test | Default |
| --- | --- | --- |
| `OPEN_COMPLIANCE_AZURE_DEFENDER_PLANS` | Defender for Cloud plans on | The plans behind the Defender recommendations that a plan should be enabled: `VirtualMachines,SqlServers,SqlServerVirtualMachines,OpenSourceRelationalDatabases,StorageAccounts,AppServices,KeyVaults,Arm,Containers,Dns,Api` |
| `OPEN_COMPLIANCE_AZURE_ALERT_SEVERITIES` | Defender alert notifications | `High` (any of `High`, `Medium`, `Low`). A contact's minimal severity is a threshold: the contact is sent every alert at or above it, so it passes when it is at or below the most severe accepted value. With `High`, a minimal severity of `Low`, `Medium` or `High` passes; with `Medium`, `Low` and `Medium` pass |
| `OPEN_COMPLIANCE_AZURE_ALERT_ROLES` | Defender alert notifications | `Owner` |
| `OPEN_COMPLIANCE_AZURE_MIN_TLS_VERSION` | Storage minimum TLS version | `TLS1_2` |
| `OPEN_COMPLIANCE_AZURE_INTERNET_SOURCES` | No RDP from the Internet, No SSH from the Internet, No all-ports access from the Internet | `*,Internet,0.0.0.0/0`, compared without case. `*` matches every source and `Internet` is the service tag for the public internet ([security rules reference](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/security-rules/get), [service tags](https://learn.microsoft.com/en-us/azure/virtual-network/service-tags-overview)); `0.0.0.0/0` is every IPv4 address |
| `OPEN_COMPLIANCE_AZURE_RDP_PORTS` | No RDP from the Internet | `3389` ([just-in-time access ports](https://learn.microsoft.com/en-us/azure/defender-for-cloud/just-in-time-access-usage)) |
| `OPEN_COMPLIANCE_AZURE_SSH_PORTS` | No SSH from the Internet | `22` ([just-in-time access ports](https://learn.microsoft.com/en-us/azure/defender-for-cloud/just-in-time-access-usage)) |
| `OPEN_COMPLIANCE_AZURE_SQL_AZURE_SERVICES_EXCEPTIONS` | SQL servers not open to the Internet | Empty. SQL server names or resource IDs on which the allow-Azure-services rule is accepted. A server with that rule and not on this list fails ([the rule admits every Azure service, including other customers'](https://learn.microsoft.com/en-us/azure/azure-sql/database/firewall-configure)) |
| `OPEN_COMPLIANCE_AZURE_ACTIVITY_LOG_CATEGORIES` | Activity Log exported | `Administrative,Alert,Policy,Security` (CIS Microsoft Azure Foundations 2.0.0, 5.1.2, [recommendation text](https://raw.githubusercontent.com/turbot/steampipe-mod-azure-compliance/main/cis_v200/docs/cis_v200_5_1_2.md)) |
| `OPEN_COMPLIANCE_AZURE_ACTIVITY_LOG_DESTINATIONS` | Activity Log exported | Any. Destination kinds a setting must use: `workspace`, `storage`, `event_hub` |
| `OPEN_COMPLIANCE_AZURE_MAX_SUBSCRIPTION_OWNERS` | Subscription Owner count within limit | `3` ([Microsoft Defender for Cloud identity and access recommendations](https://learn.microsoft.com/en-us/azure/defender-for-cloud/recommendations-reference-identity-access)). Positive integer maximum distinct principals holding the Owner role at or above each subscription |

A malformed setting keeps the Azure connector off, and the startup log names the setting.

### Essential Eight per-workspace test settings

Organization-specific parameters for the twelve parameterized Azure Essential Eight tests are configured per workspace on each test's **Settings** page under **Tests**, by a member whose presets grant `test_settings` (administrators and compliance managers). Every change is recorded in Activity with its before and after values and applies from the next run. Each check records the settings it was judged with so offline replay reproduces the recorded outcome.

Required organization-specific settings carry no default values (including `require_backup_mua`, which is unset by default), except the baseline server-log channels on `azure-monitor-server-log-collection-and-alerts` (`required_windows_event_xpaths` defaults to `Security!*` and `required_linux_syslog_facilities` defaults to `auth`, `authpriv`, `syslog`). Leaving a required setting unset evaluates as insufficient evidence naming the setting and its **Settings** page (unconditional resource failures, such as unlocked immutability, non-permanent soft delete, or an unhealthy Defender end-of-support assessment, still evaluate as failed). Values outside provider-documented bounds or formats are refused on save with HTTP 400 naming the parameter. `azure-vm-os-version-and-eol` (`@3`, `ISM-1501`), `azure-vm-os-release-currency` (`@1`, `ISM-1407`), and `azure-unsupported-online-service-runtimes` (`@3`, `ISM-1905`) read the shipped versioned lifecycle catalog by default, with optional per-workspace `support_date_overrides` and `release_currency_overrides`.

| Test | Setting | Purpose and provider-documented bounds | Default and unset behavior |
| --- | --- | --- | --- |
| Backup vault RBAC access controls (`azure-backup-vault-rbac-controls`) | Approved backup admin principals (`approved_backup_admin_principals`) | Microsoft Entra object IDs (GUIDs) approved to hold privileged backup vault RBAC roles ([Entra Directory Objects](https://learn.microsoft.com/en-us/entra/identity-platform/reference-directory-objects)). | None: unset evaluates as insufficient evidence. Choosing **None** confirms zero approved principals (and activates Microsoft Entra ID group resolution), so any principal holding a privileged backup role fails. |
| Machine Configuration hardening compliance (`azure-machine-config-windows-hardening`) | Required Machine Configuration packages (`required_machine_config_packages`) | Custom Azure Machine Configuration (Guest Configuration) package names required to report `Compliant` on every Windows Azure VM. Non-empty package names without control characters. | None: unset or confirmed none evaluates as insufficient evidence. |
| Azure VM vendor-supported operating systems (`azure-vm-os-version-and-eol`) | OS support-date overrides (`support_date_overrides`) | Optional per-workspace overrides to the shipped versioned Azure VM OS support-date catalog for `ISM-1501`, formatted as `<platform>:<version>=<YYYY-MM-DD>` or `<licenseToken>=<YYYY-MM-DD>` (for example `ubuntu-pro-2004-lts=2030-04-30`). | Uses the shipped versioned lifecycle catalog by default when unset or confirmed none. Operating systems without a published fixed end-of-support date (such as Azure Linux 3.0 and Flatcar) and unmapped OS releases evaluate as insufficient evidence unless overridden. |
| Azure VM latest or previous operating system releases (`azure-vm-os-release-currency`) | OS release-currency overrides (`release_currency_overrides`) | Optional per-workspace overrides to the shipped versioned N / N-1 release-currency catalog for `ISM-1407`, formatted as `<platform>:<version>=<latest\|previous\|older>` or `<licenseToken>=<latest\|previous\|older>` (judged apart from vendor end-of-support dates under `ISM-1501`). | Uses the shipped versioned lifecycle catalog by default when unset or confirmed none. Rolling operating systems without discrete N / N-1 release tracks (such as Flatcar) and unmapped OS releases evaluate as insufficient evidence unless overridden. |
| Azure Backup coverage, retention and freshness (`azure-backup-coverage-and-jobs`) | Minimum backup retention (`backup_min_retention_days`) | Minimum Azure Backup policy retention period in days. Whole number from `1` to `36135` days (99 years; [Azure Backup Policy Retention](https://learn.microsoft.com/en-us/azure/backup/backup-azure-manage-vms#modify-backup-policy)). | None: unset evaluates as insufficient evidence (unprotected VMs or failed backups still fail). |
| Azure Backup coverage, retention and freshness (`azure-backup-coverage-and-jobs`) | Maximum backup age (hours) (`backup_max_age_hours`) | Maximum allowed age in whole hours since the latest successful backup for each protected workload. Positive whole number of hours (`1` or greater; no provider-documented upper bound). | None: unset evaluates as insufficient evidence. |
| Azure Backup restore testing jobs (`azure-backup-restore-jobs`) | Restore-testing interval (`backup_restore_test_interval_days`) | Maximum allowed days since the latest completed successful Restore job on each active Azure Backup vault. Positive whole number (`1` or greater; no provider-documented upper bound). | None: unset evaluates as insufficient evidence. |
| Azure Backup restore testing jobs (`azure-backup-restore-jobs`) | Backup job history window (`backup_job_history_days`) | Retained vault backup job history window in days. Positive whole number (`1` or greater; no fixed provider upper bound). | None: required only when zero Restore jobs and no older job history are returned by the vault job API, in which case unset evaluates as insufficient evidence. |
| Backup vault immutability lock (`azure-backup-vault-immutability-lock`) | Require Multi-User Authorization (`require_backup_mua`) | Whether every Azure Backup vault must also attach a Resource Guard proxy for Multi-User Authorization (`true` or `false`). | None: unset by default. Unlocked or disabled immutability or non-permanent soft delete still fails; otherwise unset evaluates as insufficient evidence. |
| Backup vault security and resilience (`azure-backup-vault-security-and-resilience`) | Required backup storage redundancy (`backup_required_redundancy`) | Accepted Azure Backup vault storage redundancy tiers: one or more of `GeoRedundant`, `ZoneRedundant`, `ReadAccessGeoRedundant`, or `ReadAccessGeoZoneRedundant` (case-insensitive on input; [Azure Backup Storage Redundancy](https://learn.microsoft.com/en-us/azure/backup/backup-create-recovery-services-vault#set-storage-redundancy)). | None: unset or confirmed none evaluates as insufficient evidence. |
| Backup vault security and resilience (`azure-backup-vault-security-and-resilience`) | Minimum soft-delete retention (`backup_soft_delete_min_days`) | Minimum Azure Backup vault soft-delete retention period in days. Whole number from `14` to `180` days ([Azure Backup Soft Delete](https://learn.microsoft.com/en-us/azure/backup/soft-delete)). | None: unset evaluates as insufficient evidence. |
| Supported online service runtimes (`azure-unsupported-online-service-runtimes`) | Runtime support-date overrides (`support_date_overrides`) | Optional per-workspace overrides to the shipped versioned Azure runtime support-date catalog for `ISM-1905`, formatted as `<service>:<id>=<YYYY-MM-DD>` (`app-service:<runtime>`, `aks:<major.minor>`) or unqualified `<id>=<YYYY-MM-DD>` (service-qualified overrides take precedence). | Uses the shipped versioned lifecycle catalog by default when unset or confirmed none (unhealthy Defender end-of-support assessments still fail; custom container images evaluate as insufficient evidence unless overridden). |
| Defender security alerts timely triage (`azure-defender-alerts-timely-triage`) | Minimum alert severity (`minimum_severity`), triage SLAs (`high_triage_sla_hours`, `medium_triage_sla_hours`, `low_triage_sla_hours`), and optional `InProgress` cap (`max_in_progress_hours`) | Minimum severity (`High`, `Medium`, or `Low`) and positive whole-hour SLAs (`1` or greater) measured from `timeGeneratedUtc` ([Defender for Cloud Alerts - List](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/alerts/list)). | None: `minimum_severity` and every in-scope severity triage SLA start unset and evaluate as insufficient evidence (`ISM-1228` sets no universal numeric SLA); `max_in_progress_hours` is optional. |
| Event log immutability and access protection (`azure-event-log-immutability-and-access-protection`) | Minimum event log retention (`min_retention_days`), approved log admin principals (`approved_log_admin_principals`), and optional additional log resource IDs (`additional_log_resource_ids`) | Whole number of days (`1` to `65535`; [Immutable Blob Storage](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-time-based-retention-policy-overview), [Log Analytics Workspaces](https://learn.microsoft.com/en-us/rest/api/loganalytics/workspaces/list)), Microsoft Entra object IDs (GUIDs), and ARM resource IDs for additional log Storage Accounts or Log Analytics workspaces. | None: `min_retention_days` and `approved_log_admin_principals` start unset and evaluate as insufficient evidence (`ISM-1815` sets no fixed retention days or admin list); choosing **None** for `approved_log_admin_principals` confirms zero approved principals and activates Entra group resolution; `additional_log_resource_ids` is optional. |
| Azure Monitor server log collection and alerts (`azure-monitor-server-log-collection-and-alerts`) | Required Windows security XPaths (`required_windows_event_xpaths`), Linux syslog facilities (`required_linux_syslog_facilities`), Scheduled Query Rules (`required_scheduled_query_rules`), and SIEM workspaces (`siem_log_analytics_workspace_ids`) | Windows Event Log XPaths (`<Channel>!<Filter>`), `SyslogDataSource` facilities ([Data Collection Rules](https://learn.microsoft.com/en-us/rest/api/monitor/data-collection-rules/create?view=rest-monitor-2024-03-11)), Scheduled Query Rule names/wildcard patterns ([Scheduled Query Rules](https://learn.microsoft.com/en-us/rest/api/monitor/scheduledqueryrules/list-by-subscription)), and Log Analytics workspace ARM IDs. | `required_windows_event_xpaths` defaults to `Security!*` and `required_linux_syslog_facilities` defaults to `auth`, `authpriv`, `syslog` when unset (`none` evaluates as insufficient evidence while matching OS VMs run); at least one of `required_scheduled_query_rules` or `siem_log_analytics_workspace_ids` must be set or the test evaluates as insufficient evidence. Scheduled Query Rules are read per evaluated subscription only; if VMs forward logs to a central Log Analytics workspace in another subscription, list that workspace ID in `siem_log_analytics_workspace_ids`. |

Earlier builds read these 11 Azure Essential Eight deployment environment variables, which have been removed and are no longer read by the server; configure their replacements on each test's **Settings** page under **Tests**: `OPEN_COMPLIANCE_AZURE_APPROVED_BACKUP_ADMIN_PRINCIPALS` (`approved_backup_admin_principals` on `azure-backup-vault-rbac-controls`), `OPEN_COMPLIANCE_AZURE_MACHINE_CONFIG_PACKAGES` (`required_machine_config_packages` on `azure-machine-config-windows-hardening`), `OPEN_COMPLIANCE_AZURE_SUPPORTED_VM_OS_RELEASES` (replaced on `azure-vm-os-version-and-eol` by the shipped versioned lifecycle catalog plus optional `support_date_overrides`), `OPEN_COMPLIANCE_AZURE_BACKUP_MIN_RETENTION_DAYS` (`backup_min_retention_days` on `azure-backup-coverage-and-jobs`), `OPEN_COMPLIANCE_AZURE_BACKUP_MAX_AGE_HOURS` (`backup_max_age_hours` on `azure-backup-coverage-and-jobs`), `OPEN_COMPLIANCE_AZURE_BACKUP_RESTORE_TEST_INTERVAL_DAYS` (`backup_restore_test_interval_days` on `azure-backup-restore-jobs`), `OPEN_COMPLIANCE_AZURE_BACKUP_JOB_HISTORY_DAYS` (`backup_job_history_days` on `azure-backup-restore-jobs`), `OPEN_COMPLIANCE_AZURE_BACKUP_REDUNDANCY` (`backup_required_redundancy` on `azure-backup-vault-security-and-resilience`), `OPEN_COMPLIANCE_AZURE_BACKUP_SOFT_DELETE_MIN_DAYS` (`backup_soft_delete_min_days` on `azure-backup-vault-security-and-resilience`), `OPEN_COMPLIANCE_AZURE_REQUIRE_BACKUP_MUA` (`require_backup_mua` on `azure-backup-vault-immutability-lock`), and `OPEN_COMPLIANCE_AZURE_SUPPORTED_ONLINE_RUNTIMES` (replaced on `azure-unsupported-online-service-runtimes` by the shipped versioned lifecycle catalog plus optional `support_date_overrides`).

### What the tests read

| Test | Reads | Permission |
| --- | --- | --- |
| Defender for Cloud plans on | Pricings | `Microsoft.Security/pricings/read` |
| Defender security contact, Defender alert notifications | Security contacts | `Microsoft.Security/securityContacts/read` |
| Storage accepts HTTPS only, Storage minimum TLS version, No anonymous blob access | Storage accounts | `Microsoft.Storage/storageAccounts/read` |
| No RDP from the Internet, No SSH from the Internet | Network security groups | `Microsoft.Network/networkSecurityGroups/read` |
| SQL servers not open to the Internet | SQL servers and firewall rules | `Microsoft.Sql/servers/read`, `Microsoft.Sql/servers/firewallRules/read` |
| Key vaults recoverable | Key vaults | `Microsoft.KeyVault/vaults/read` |
| Activity Log exported | Subscription diagnostic settings | `Microsoft.Insights/DiagnosticSettings/Read` |
| Defender vulnerability remediation SLA | Defender pricings, assessments, sub-assessments, Resource Graph pending patches and patch assessments, VMs, NICs, public IPs, Load Balancers and Application Gateways | `Microsoft.Security/pricings/read`, `Microsoft.Security/assessments/read`, `Microsoft.Security/assessments/subAssessments/read`, `Microsoft.ResourceGraph/resources/read`, `Microsoft.Compute/virtualMachines/read`, `Microsoft.Compute/virtualMachines/patchAssessmentResults/latest/read`, `Microsoft.Compute/virtualMachines/patchAssessmentResults/latest/softwarePatches/read`, `Microsoft.Network/networkInterfaces/read`, `Microsoft.Network/publicIPAddresses/read`, `Microsoft.Network/loadBalancers/read`, `Microsoft.Network/applicationGateways/read` |
| Backup vault RBAC access controls | Recovery Services and Data Protection vaults, role assignments and role definitions; group-assigned roles are resolved to their transitive members via the workspace's connected Microsoft Entra ID connector | `Microsoft.RecoveryServices/Vaults/read`, `Microsoft.DataProtection/backupVaults/read`, `Microsoft.Authorization/roleAssignments/read`, `Microsoft.Authorization/roleDefinitions/read`, plus Microsoft Graph `GroupMember.ReadBasic.All` via the workspace's connected Microsoft Entra ID connector |
| Machine Configuration hardening compliance | Guest Configuration assignments and Windows VMs | `Microsoft.GuestConfiguration/guestConfigurationAssignments/read`, `Microsoft.Compute/virtualMachines/read` |
| Defender vulnerability scanning coverage | Defender pricings, assessments, Resource Graph patch assessment history, VMs, NICs, public IPs, Load Balancers and Application Gateways | `Microsoft.Security/pricings/read`, `Microsoft.Security/assessments/read`, `Microsoft.ResourceGraph/resources/read`, `Microsoft.Compute/virtualMachines/read`, `Microsoft.Compute/virtualMachines/patchAssessmentResults/latest/read`, `Microsoft.Network/networkInterfaces/read`, `Microsoft.Network/publicIPAddresses/read`, `Microsoft.Network/loadBalancers/read`, `Microsoft.Network/applicationGateways/read` |
| Azure Monitor DCR Windows security logging | Data Collection Rules (local and cross-subscription when associated), associations and Windows VMs | `Microsoft.Insights/dataCollectionRules/read` (also required on the host subscription or DCR resource for cross-subscription DCRs), `Microsoft.Insights/dataCollectionRuleAssociations/read`, `Microsoft.Compute/virtualMachines/read` |
| Azure VM vendor-supported operating systems | Virtual machines and guest instance views | `Microsoft.Compute/virtualMachines/read`, `Microsoft.Compute/virtualMachines/instanceView/read` |
| Azure VM latest or previous operating system releases | Virtual machines and guest instance views | `Microsoft.Compute/virtualMachines/read`, `Microsoft.Compute/virtualMachines/instanceView/read` |
| Azure Backup coverage, retention and freshness | Recovery Services and Data Protection vaults, policies, protected items, backup instances, Data Protection backup jobs and VMs | `Microsoft.RecoveryServices/Vaults/read`, `Microsoft.RecoveryServices/Vaults/backupPolicies/read`, `Microsoft.RecoveryServices/Vaults/backupProtectedItems/read`, `Microsoft.DataProtection/backupVaults/read`, `Microsoft.DataProtection/backupVaults/backupPolicies/read`, `Microsoft.DataProtection/backupVaults/backupInstances/read`, `Microsoft.DataProtection/backupVaults/backupJobs/read`, `Microsoft.Compute/virtualMachines/read` |
| Azure Backup restore testing jobs | Recovery Services and Data Protection vaults, protected items, backup instances and backup jobs | `Microsoft.RecoveryServices/Vaults/read`, `Microsoft.RecoveryServices/Vaults/backupProtectedItems/read`, `Microsoft.RecoveryServices/Vaults/backupJobs/read`, `Microsoft.DataProtection/backupVaults/read`, `Microsoft.DataProtection/backupVaults/backupInstances/read`, `Microsoft.DataProtection/backupVaults/backupJobs/read` |
| Backup vault immutability lock | Recovery Services and Data Protection vaults and Resource Guard proxies | `Microsoft.RecoveryServices/Vaults/read`, `Microsoft.RecoveryServices/Vaults/backupResourceGuardProxies/read`, `Microsoft.DataProtection/backupVaults/read`, `Microsoft.DataProtection/backupVaults/backupResourceGuardProxies/read` |
| Backup vault security and resilience | Recovery Services and Data Protection vaults and backup storage config | `Microsoft.RecoveryServices/Vaults/read`, `Microsoft.RecoveryServices/Vaults/backupstorageconfig/read`, `Microsoft.DataProtection/backupVaults/read` |
| Supported online service runtimes | App Service sites and site configs, AKS clusters and Defender assessments | `Microsoft.Web/sites/read`, `Microsoft.Web/sites/config/read`, `Microsoft.ContainerService/managedClusters/read`, `Microsoft.Security/assessments/read` |
| Subscription Owner count within limit | Subscription role assignments (including inherited management-group assignments) and role definitions | `Microsoft.Authorization/roleAssignments/read`, `Microsoft.Authorization/roleDefinitions/read` |
| No guest holds Owner | All role assignments applying to the subscription (at, above, and inside the subscription, including resource groups and individual resources), role definitions, and Microsoft Graph user profiles (`userType`, `userPrincipalName`, `externalUserState`, `creationType`, `identities`) for user principals holding Owner; fails on `userType` `Guest` and on external B2B accounts with `userType` `Member` identified by `#EXT#` in `userPrincipalName`, `externalUserState`, `creationType` (`Invitation` or `SelfServiceSignUp`), or external B2B `identities` issuers ([B2B user properties](https://learn.microsoft.com/en-us/entra/external-id/user-properties)) | `Microsoft.Authorization/roleAssignments/read`, `Microsoft.Authorization/roleDefinitions/read`, Microsoft Graph application permission `User.Read.All` |
| No disabled account holds a role | All role assignments applying to the subscription (at, above, and inside the subscription, including resource groups and individual resources) and Microsoft Graph user profiles (`accountEnabled`) for user principals holding an Azure RBAC role | `Microsoft.Authorization/roleAssignments/read`, Microsoft Graph application permission `User.Read.All` |
| No all-ports access from the Internet | Network security groups | `Microsoft.Network/networkSecurityGroups/read` |
| SQL server auditing enabled | SQL servers and server auditing settings | `Microsoft.Sql/servers/read`, `Microsoft.Sql/servers/auditingSettings/read` |
| SQL database encryption enabled | SQL servers, user SQL databases and transparent data encryption settings | `Microsoft.Sql/servers/read`, `Microsoft.Sql/servers/databases/read`, `Microsoft.Sql/servers/databases/transparentDataEncryption/read` |
| Defender security alerts timely triage | Defender security alerts and pricing plans | `Microsoft.Security/alerts/read`, `Microsoft.Security/pricings/read` |
| Event log immutability and access protection | Subscription diagnostic settings, Data Collection Rule destinations, referenced and operator-listed log Storage Accounts, blob containers and immutability policies, Log Analytics workspaces, management locks, and direct or inherited RBAC role assignments and definitions (resolving group-assigned roles via Microsoft Entra ID when connected) | `Microsoft.Insights/DiagnosticSettings/Read`, `Microsoft.Insights/dataCollectionRules/read`, `Microsoft.Storage/storageAccounts/read`, `Microsoft.Storage/storageAccounts/blobServices/containers/read`, `Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies/read`, `Microsoft.OperationalInsights/workspaces/read`, `Microsoft.Authorization/locks/read`, `Microsoft.Authorization/roleAssignments/read`, `Microsoft.Authorization/roleDefinitions/read`, plus Microsoft Graph `GroupMember.ReadBasic.All` via the workspace's connected Microsoft Entra ID connector |
| Azure Monitor server log collection and alerts | Running Windows and Linux VMs, instance views, NICs, public IPs, Load Balancers, Application Gateways, local and cross-subscription Data Collection Rules and associations, and subscription Scheduled Query Rules | `Microsoft.Compute/virtualMachines/read`, `Microsoft.Compute/virtualMachines/instanceView/read`, `Microsoft.Network/networkInterfaces/read`, `Microsoft.Network/publicIPAddresses/read`, `Microsoft.Network/loadBalancers/read`, `Microsoft.Network/applicationGateways/read`, `Microsoft.Insights/dataCollectionRules/read` (also on the host subscription or DCR for cross-subscription DCRs), `Microsoft.Insights/dataCollectionRuleAssociations/read`, `Microsoft.Insights/scheduledQueryRules/read` |

Every run also reads the subscription itself (`Microsoft.Resources/subscriptions/read`) to confirm its tenant and that it is Enabled. A subscription that cannot be read, belongs to another tenant or is not Enabled, a refused listing, a rate limit or a listing that stops before its last page records insufficient evidence and names the reason; it never passes. A failure seen in the part that was read stays a failure. Health, coverage and outcome are recorded separately.

**Serverless Azure SQL databases:** Reading the transparent data encryption setting (`azure-sql-tde-enabled`) resumes an auto-paused serverless Azure SQL database ([serverless compute tier overview](https://learn.microsoft.com/en-us/azure/azure-sql/database/serverless-tier-overview)).

### Check it works

1. Start the server with the settings above and open **Azure connection** from the evidence workspace as an operator. Without the settings the screen says the connector is not set up.
2. Choose **Verify connection**. It checks both Azure Resource Manager subscription permissions and Microsoft Graph `User.Read.All` tenant admin consent: it gets tokens from the credential source in use, confirms each subscription is readable and in the configured tenant, reads the identity's effective ARM permissions there, probes Microsoft Graph for `User.Read.All` consent (needed by `azure-rbac-no-guest-owners` and `azure-rbac-no-disabled-accounts`), and names each missing permission (`POST /api/connectors/azure/verify` also returns `identity`, the signed-in CLI user or service principal ID, and the **Azure connection** screen shows it under **Access** as **Identity used**, beside **Signs in with**). The **Setup check** reports the same check as one probe; when it passes, it says which credential source signs in: the client secret file, the certificate file or the Azure CLI login. Microsoft Entra ID `GroupMember.ReadBasic.All` (needed to resolve group-assigned roles in `azure-backup-vault-rbac-controls` and `azure-event-log-immutability-and-access-protection` when an allowlist is configured) is checked when the tests run (**Run now** and scheduled runs) through the Microsoft Entra ID connector. Verify connection refuses a connector disconnected on **Connectors**.
3. Choose **Run now**. The run reads each subscription and records one check per test. A run cut off by a server restart shows when it started and that it stopped, and **Run again** starts a new one.
4. Choose **Enable schedule**, keep or change the interval (1 to 168 hours; the form starts at 24) and save. Scheduled runs then follow every interval; a run that cannot read records insufficient evidence and the schedule keeps running. Only an operator turns it off (`PUT /api/connectors/azure/schedule` with `intervalHours` and `enabled`).
5. The results appear per subscription on **Azure connection**, each test in **Test catalog** with its cadence, and the connector on **Connectors** with its health and run times. Disconnecting it there stops every new run until it is reconnected.

## Microsoft Entra ID setup

The Microsoft Entra ID connector reads one tenant through an app registration and records eleven checks: **Administrator MFA**, **Backup role assignments restricted**, **Directory device operating systems vendor-supported** (`ISM-1501`), **Directory device operating systems on latest or previous release** (`ISM-1407`), **Microsoft 365 Backup policies and retention**, **Microsoft 365 Backup restore sessions verified**, **SharePoint and OneDrive external sharing restricted** (`microsoft-entra-id-m365-sharepoint-external-sharing`), **Microsoft 365 security alerts resolved within SLA** (`microsoft-entra-id-m365-security-alerts-triage`), **Microsoft 365 Secure Score controls implemented** (`microsoft-entra-id-m365-secure-score-controls`), **Microsoft Purview Unified Audit Log activity observed** (`microsoft-entra-id-m365-audit-log-activity`), and **Entra ID Protection risk detections triaged within SLA** (`microsoft-entra-id-risk-detections-triaged`). It lists who holds a privileged directory role (active, eligible through Privileged Identity Management, or through a group), reads for each selected account whether it is enabled, MFA capable, and subject to security defaults or Conditional Access MFA, and reads directory devices, Microsoft 365 Backup status, policies, and restore sessions, SharePoint and OneDrive tenant external sharing settings, Defender XDR security alerts, Microsoft Secure Score snapshots and control profiles, Purview Unified Audit Log search queries and records, and Microsoft Entra ID Protection risk detections where permitted. Every request is a Microsoft Graph `v1.0` HTTP `GET` request; the connector writes nothing to the tenant and requests **no write-capable permission by default**. Like the GitHub, Google Workspace, AWS and Azure connectors it is not available in the public demo: there the connector stays off, and the startup log names a setting it cannot accept.

### Connect Microsoft Entra ID step by step

The **Connect Microsoft Entra ID** form asks for **Tenant ID**, **Client ID**, and a **Client secret** (or a **Client certificate**). You need a Global Administrator or Privileged Role Administrator to grant consent.

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **App registrations** > **New registration**. Use an account that can register apps, such as an **Application Developer**. Name it `open-compliance-read-only`, select **Single tenant only** for your tenant, and choose **Register**.
2. On **Overview**, copy **Application (client) ID** and **Directory (tenant) ID**.
3. Open **API permissions** > **Add a permission** > **Microsoft Graph** > **Application permissions**. Select `RoleManagement.Read.Directory`, `GroupMember.ReadBasic.All`, `User.Read.All`, `AuditLog.Read.All` and `Policy.Read.All` for the administrator MFA check. For additional checks, select only the corresponding [permissions](#microsoft-entra-id-permissions). Choose **Add permissions**.
4. Choose **Grant admin consent for** your tenant, and confirm. Every permission must show a green tick.
5. Open **Certificates & secrets** > **Client secrets** > **New client secret**, choose an expiry and **Add**. Copy the **Value** now (not the Secret ID): Microsoft shows it only once. For a certificate instead, choose **Certificates & secrets** > **Certificates** > **Upload certificate**. Upload only the public certificate to Microsoft. Supply the PEM containing the certificate and RSA private key to Open Compliance.
6. In Open Compliance, open **Connectors** > **Microsoft Entra ID**, choose **Connect Microsoft Entra ID**, fill the three values and choose **Save and connect**.
7. On the **Microsoft Entra ID** page, choose **Run now**. The run lists every directory role holder. Confirm or exclude each administrator, then run again.

Connected looks like this: the page reads **Connected** with the last run, and each check has a result. A check whose permission or licence is missing reads insufficient evidence that names it.

### Create the app registration

1. In the Microsoft Entra admin center, open **Entra ID** > **App registrations** and choose **New registration**. Select **Single tenant only** for your tenant and give it a name such as `open-compliance-read-only`. Copy the **Application (client) ID** and the **Directory (tenant) ID**.
2. Open **API permissions**, choose **Add a permission**, **Microsoft Graph**, **Application permissions**, and add only the permissions for your checks in [the table below](#microsoft-entra-id-permissions). They are application permissions: no person signs in, and the app reads only what these permissions allow.
3. Choose **Grant admin consent for** your tenant. Tenant-wide admin consent for Microsoft Graph application permissions needs a Privileged Role Administrator (a Global Administrator can also grant it). Without consent every read is refused and the result is insufficient evidence.
4. Open **Certificates & secrets** and create a client secret, or upload a certificate. Write a secret to a file on the server that only the app user can read (mode `0600`), or give the server a PEM file that holds the certificate and its RSA private key. The certificate must be RSA: Microsoft signs a certificate sign-in with `PS256`, an RSA signature ([certificate credentials](https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials)). With a key of another type, such as an elliptic curve key, no run can sign in, and the screen says the key is not an RSA key. The secret value is shown once; copy it before leaving the page, and create a new one before it expires.
5. After the app starts, open **Connectors → Microsoft Entra ID** as an operator, run the check to list directory role holders, and confirm or exclude each administrator on the screen. Roster decisions take effect on the next run with no server restart.

[Register an application](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app) · [Grant tenant-wide admin consent](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-admin-consent) · [Certificate credentials](https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials)

### Microsoft Entra ID settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_ENTRA_WORKSPACE` | The workspace the check is recorded in |
| `OPEN_COMPLIANCE_ENTRA_TENANT_ID` | The directory (tenant) ID, a GUID |
| `OPEN_COMPLIANCE_ENTRA_CLIENT_ID` | The app registration's application (client) ID, a GUID |
| `OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE` or `OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE` | Exactly one: a server-side file holding the client secret, or a PEM file with the RSA certificate and its private key. With Docker Compose, set it in `.env` to the host path and add `deploy/compose/entra.yaml` (client secret at `/run/secrets/entra_client_secret`) or `deploy/compose/entra-certificate.yaml` (certificate PEM at `/run/secrets/entra_client_certificate`). The file is read when a token is needed and is never stored or logged |
| `OPEN_COMPLIANCE_ENTRA_ACCOUNTS` *(retired, optional)* | Not required for new installations and never blocks startup or readiness regardless of value. While set, the server logs one warning line at startup without printing its value, and `check-deployment --live` / **Setup check** reports a warning that the setting is no longer read and can be removed. On an upgrade where a workspace has no Microsoft Entra ID roster yet, valid comma-separated object IDs are carried over once at startup as confirmed roster entries with the reason `"Carried over from the server setting"` and no expiry, and the setting is ignored afterwards. Remove it and manage the roster on the **Microsoft Entra ID** screen |

With Docker Compose, add the required settings above to `.env` beside `compose.yaml` (keeping the secret or certificate file outside the checkout, readable by UID 10001). `compose.yaml` forwards the connector settings (including `OPEN_COMPLIANCE_ENTRA_ACCOUNTS` for one-time carry-over on upgraded installs); add `-f deploy/compose/entra.yaml` for a client secret or `-f deploy/compose/entra-certificate.yaml` for a certificate PEM file so the file is mounted read-only as a Compose secret. Check the settings, then recreate the app (`check-deployment` reports `entra: configured`; `check-deployment --live` and **Setup check** name any missing setting or unreadable credential file without printing the secret or key):

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/entra.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/entra.yaml up -d
```

Replace `deploy/compose/entra.yaml` with `deploy/compose/entra-certificate.yaml` when authenticating with a client certificate.

Each run asks the tenant's token endpoint for a short-lived Microsoft Graph token (`https://graph.microsoft.com/.default`) with the client credentials grant; a certificate signs a client assertion. Tokens stay in memory for that run. The secret, the certificate and the token never reach the browser, the logs, the checks or the receipts. Recreate the application service after changing a setting.

### Microsoft Entra ID permissions

Every permission is a read-only application permission on Microsoft Graph `v1.0`; no write-capable permission is requested by default. Some of the facts they unlock need a licence on the tenant.

| Permission | Fact it unlocks | Licence it needs |
| --- | --- | --- |
| `RoleManagement.Read.Directory` | Active directory role assignments and role names | None |
| `RoleEligibilitySchedule.Read.Directory` | Eligible role assignments through Privileged Identity Management. [Graph also accepts `RoleManagement.Read.Directory`](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleeligibilityscheduleinstances?view=graph-rest-1.0), so the app above needs no separate eligibility grant. | Microsoft Entra ID P2 or Microsoft Entra ID Governance |
| `GroupMember.ReadBasic.All` | Members of groups that hold a role | None |
| `User.Read.All` | Whether each account is enabled and whether it is a guest | None |
| `AuditLog.Read.All` | Registration details: MFA capable, MFA registered and the methods registered | Microsoft Entra ID P1 or P2 |
| `Policy.Read.All` | Security defaults and Conditional Access policies, which say whether MFA is enforced | Microsoft Entra ID P1 for Conditional Access |
| `Device.Read.All` | Directory device operating systems, versions and approximate last sign-in times | None |
| `BackupRestore-Control.Read.All` | Microsoft 365 Backup Storage service status | Microsoft 365 Backup Storage and a registered Backup Controller app |
| `BackupRestore-Configuration.Read.All` | Microsoft 365 Backup protection policies and retention settings | Microsoft 365 Backup Storage and a registered Backup Controller app |
| `BackupRestore-Restore.Read.All` | Microsoft 365 Backup restore sessions and artifact outcomes | Microsoft 365 Backup Storage and a registered Backup Controller app |
| `SharePointTenantSettings.Read.All` | SharePoint and OneDrive tenant external sharing capability, domain restrictions, and legacy protocol settings | Microsoft 365 plan with SharePoint Online |
| `SecurityAlert.Read.All` | Active Microsoft Defender XDR and Microsoft 365 security alerts | Microsoft Defender XDR / Microsoft 365 Defender |
| `SecurityEvents.Read.All` | Microsoft Secure Score snapshots and control profiles | Microsoft 365 tenant with Microsoft Secure Score |
| `AuditLogsQuery-Exchange.Read.All` | Microsoft Purview Unified Audit Log search queries and Exchange audit records | Microsoft Purview Audit (Standard: 180-day default, off by default on Business Basic, Standard, and Premium plans and unmanaged trials; Premium: 1-year default on E5/Purview Suite); global cloud only |
| `AuditLogsQuery-SharePoint.Read.All` | Microsoft Purview Unified Audit Log search queries and SharePoint audit records | Microsoft Purview Audit (Standard: 180-day default, off by default on Business Basic, Standard, and Premium plans and unmanaged trials; Premium: 1-year default on E5/Purview Suite); global cloud only |
| `AuditLogsQuery-OneDrive.Read.All` | Microsoft Purview Unified Audit Log search queries and OneDrive audit records | Microsoft Purview Audit (Standard: 180-day default, off by default on Business Basic, Standard, and Premium plans and unmanaged trials; Premium: 1-year default on E5/Purview Suite); global cloud only |
| `AuditLogsQuery-Entra.Read.All` | Microsoft Purview Unified Audit Log search queries and Microsoft Entra ID audit records | Microsoft Purview Audit (Standard: 180-day default, off by default on Business Basic, Standard, and Premium plans and unmanaged trials; Premium: 1-year default on E5/Purview Suite); global cloud only |
| `IdentityRiskEvent.Read.All` | Microsoft Entra ID Protection risk detections and triage state (`GET /v1.0/identityProtection/riskDetections?$top=500`) | [Microsoft Entra ID P1 or P2](https://learn.microsoft.com/en-us/graph/api/riskdetection-list?view=graph-rest-1.0) for API access |

Microsoft documents a 403 as a missing permission or a missing licence ([Microsoft Graph error responses](https://learn.microsoft.com/en-us/graph/errors)), and the answer does not say which. A refused read therefore names both: the screen says the fact was not observed, which permission unlocks it and which licence it needs. It is never a failure. The permissions are the screen's **Access** list, shown also before the connector is set up.

- **Optional workload isolation:** The Microsoft Graph `/solutions/backupRestore` endpoints are restricted to registered Backup Controller applications; standard tenant app registrations receive `403 Forbidden`, so the Microsoft 365 Backup tests degrade cleanly to `insufficient_evidence`. Likewise, when optional Microsoft 365 permissions (`SharePointTenantSettings.Read.All`, `SecurityAlert.Read.All`, `SecurityEvents.Read.All`, `AuditLogsQuery-*.Read.All`) or Microsoft Entra ID Protection (`IdentityRiskEvent.Read.All`, which requires Microsoft Entra ID P2) are not consented (`403`) or a workload is not licensed on the tenant (`404`/`403`), only the affected checks record `insufficient_evidence` (never `passed` and never `failed`), without affecting existing Microsoft Entra ID checks or degrading Entra ID connection health.
- **Essential Eight test settings:** Configure operator settings for the Essential Eight Entra ID tests (`Backup role assignments restricted`, `Directory device operating systems vendor-supported` using the shipped lifecycle catalog plus optional `support_date_overrides` and `active_device_window_days`, `Directory device operating systems on latest or previous release` using the shipped lifecycle catalog plus optional `release_currency_overrides` and `active_device_window_days`, `Microsoft 365 Backup policies and retention`, and `Microsoft 365 Backup restore sessions verified`) on each test's page under **Tests**.
- **Microsoft 365 test settings (all start unset):** Open each Microsoft 365 test under **Tests** (or from the **Tests** table on the Microsoft Entra ID connection page) to configure its workspace policy settings before expecting a `passed` or `failed` outcome:
  - **SharePoint and OneDrive external sharing restricted** (`microsoft-entra-id-m365-sharepoint-external-sharing`): `max_sharing_capability` (`disabled`, `existing-guests-only`, or `authenticated-guests-only`; anonymous `externalUserAndGuestSharing` links fail under every option), `required_domain_restriction_mode` (`none`, `allow-list`, `block-list`, or `allow-or-block-list`), and `require_legacy_auth_disabled` (`true` or `false`).
  - **Microsoft 365 security alerts resolved within SLA** (`microsoft-entra-id-m365-security-alerts-triage`): `alert_severities` (any non-empty subset of `high`, `medium`, `low`, `informational`) and `max_open_alert_age_hours` (positive whole hours).
  - **Microsoft 365 Secure Score controls implemented** (`microsoft-entra-id-m365-secure-score-controls`): `required_control_names` (Microsoft Secure Score control IDs) and `max_snapshot_age_days` (positive whole days).
  - **Microsoft Purview Unified Audit Log activity observed** (`microsoft-entra-id-m365-audit-log-activity`): `required_audit_workloads` (any non-empty subset of `exchange`, `sharepoint`, `onedrive`, `entra`) and `audit_activity_window_days` (positive whole days).
- **Entra ID Protection test settings (all start unset):** Open **Entra ID Protection risk detections triaged within SLA** (`microsoft-entra-id-risk-detections-triaged`) under **Tests** to set `min_risk_level` (`high`, `medium`, or `low`) and whole-hour triage SLAs (`high_risk_sla_hours`, plus `medium_risk_sla_hours` when `medium` or `low` is in scope and `low_risk_sla_hours` when `low` is in scope). `ISM-1228` states no universal numeric SLA, so unset parameters yield `insufficient_evidence`.
- **Microsoft Graph `v1.0` scope boundaries:**
  - **SharePoint and OneDrive sharing:** `GET /v1.0/admin/sharepoint/settings` (and `beta`) does not expose `OneDriveSharingCapability`, anonymous link expiry (`RequireAnonymousLinksExpireInDays`), or default link permissions. SharePoint Online PowerShell is not used because it has no read-only application permission.
  - **Microsoft Secure Score:** `GET /v1.0/security/secureScores` and `GET /v1.0/security/secureScoreControlProfiles` report aggregated daily posture telemetry that lags policy changes; they are not raw Exchange Online or Purview policy proof, and any non-default portal `controlStateUpdates` override (such as `ThirdParty`, `Alternate`, `Ignored`, or `RiskAccepted`) never settles to passing even when Microsoft awards full points (`score == maxScore`), because Microsoft has no visibility into the completeness of third-party or alternate implementations.
  - **Microsoft Purview Unified Audit Log:** `GET /v1.0/security/auditLog/queries` lists only search queries created under the **same Entra app registration authentication context**; interactive searches run in the Microsoft Purview compliance portal UI are not visible to an app-only client credentials token. Because Open Compliance stays strictly HTTP `GET`-only, schedule audit log search queries under the same app registration for records to appear. Empty, undecided, or truncated scanned query (`isRecordCountLimitExceeded: true`) results record `insufficient_evidence` with incomplete coverage (`pagination_gap` for truncated scanned queries, or `source_unavailable` for zero-query or undecided runs) — never `passed`, never a false `failed`, and never reading as covered — because they cannot distinguish disabled Unified Audit Logging (off by default on Business Basic, Standard, and Premium plans and unmanaged trials) from low activity, query truncation, or missing app-context search jobs. Reading `UnifiedAuditLogIngestionEnabled` directly requires Exchange Online PowerShell (`Get-AdminAuditLogConfig`), which is not included.
  - **Entra ID Protection risk detections:** `GET /v1.0/identityProtection/riskDetections?$top=500` returning HTTP `200` with an empty list (`{"value": []}`) passes with evidence that Microsoft returned no detections; this is an inherent Microsoft Graph boundary because Entra ID P1 tenants with no detections also return `200 {"value": []}` with no SKU header. However, any returned detection (regardless of `riskState`) whose `riskLevel` is `hidden`, `unknownFutureValue`, or missing (`null`) leaves the check not assessed (`insufficient_evidence`, `out_of_licence`) because Microsoft Entra ID P2 is needed.
  - **UTCM snapshots not requested by default:** Microsoft Graph Tenant Configuration Management (UTCM) snapshots require write-capable `ConfigurationMonitoring.ReadWrite.All` plus additional service principal provisioning and are not requested by default.

### What the check decides

An account passes when it is enabled, holds a directory role, **is MFA capable** (`isMfaCapable`) and MFA is enforced for it. Being registered for MFA (`isMfaRegistered`) is weaker: a registered account that is not capable fails, and the screen shows it as `Registered, not capable`. **MFA registered** is the line under **MFA capable** in the same column, with the methods Microsoft lists for the account when it has registered any, and left out where MFA capable already says it (`Not registered`, `Not observed`); on a narrow screen it is its own fact. MFA capable and MFA enforced are separate columns and separate counts, each as `satisfied of total` accounts, never a percentage.

- **Enforced** means security defaults are on, or an enabled Conditional Access policy requires MFA for the account on all cloud apps: the `mfa` control, or an authentication strength that satisfies MFA. Under `OR`, a policy whose other controls (terms of use, a compliant device and the like) are not MFA does not require it; a custom control, an authentication strength that does not say it satisfies MFA, or several controls with neither `AND` nor `OR` leave it open. A policy that targets groups or narrows sign-ins by location, platform, device, authentication flow, application filter, risk, insider risk or client app leaves enforcement `Not determined` for the account, never enforced.
- **Eligible roles** count as held for the roster and for MFA capability: the account can become an administrator. Conditional Access applies to a role only while it is active, so a policy that targets roles covers an account only through an active assignment, directly or through a group. An account that is only eligible, and that no policy for its user, a group or all users covers, reads `Not determined`.
- **Scoped roles**, assigned to an administrative unit or to one directory object such as an app registration rather than to the whole tenant (`directoryScopeId` other than `/`), count as held for the roster and for MFA capability: the account administers part of the directory. Its row and the receipt name the scope. Conditional Access does not apply a role condition to a scoped assignment ([Microsoft: users and groups in Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-users-groups)), so a policy that targets roles covers an account only through a tenant-wide role, and a scoped administrator is judged by the policies for its user, its groups and all users, like any other.
- **Disabled accounts** are listed and excluded, as are selected accounts that hold no role. An excluded account is not counted in either total.
- **Other role holders, not evaluated** lists every directory role holder that the check does not evaluate: **guests**, **service principals** (including if present in the roster), **excluded accounts** covered by an unexpired exclusion with a recorded reason and expiry date, and **unselected member accounts** outside the confirmed roster. Guests and service principals in the confirmed roster are never evaluated or counted as selected; they remain listed apart and appear in **Differences**, keeping coverage partial (`unconfirmed_roster`) until removed. Member accounts holding a directory role outside the confirmed roster with no exclusion in force—and confirmed roster accounts that no longer hold a role—also appear as roster differences and keep coverage partial (`unconfirmed_roster`, storing a pass as insufficient evidence without degrading connection health) until an operator adds, excludes (with a reason and expiry date), or removes them on the **Microsoft Entra ID** screen. An exclusion covers the account through the end of its expiry date, UTC, and automatically reopens as a difference after the expiry passes. Each roster decision is kept immutably in decision history and recorded in **Workspace Activity** (`entra_roster_changed`).
- **Missing enforcement data is insufficient evidence**, as is a role listing, group, account or registration read that could not be completed, an open roster difference, and a roster in which no account holds a role. A failure seen in the part that was read stays a failure.
- **Registration details can lag up to 36 hours** behind a change ([Microsoft: authentication methods activity](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity)). The screen says so and shows the time each fact was read.

### Runs, schedule and results

Open **Microsoft Entra ID** in the evidence workspace as an operator. **Run now** starts a run; the screen shows it in progress and the result when it ends. One run reads the tenant at a time: while a run is in progress, scheduled or started with Run now, Run now says so and starts nothing. **Enable schedule** sets an interval of 1 to 168 hours; the form starts at 24, a daily check, and **Run now** checks again after a change. An operator saves the schedule on this screen, and scheduled runs start at the next poll and repeat at that interval, in UTC, until the operator turns it off. A run that cannot read records insufficient evidence and the schedule carries on. While the connector is disconnected under **Connectors**, neither Run now nor the schedule reads the tenant, and earlier results stay. Each run records a connector check with the tenant, its coverage and the outcome of each account in its observations.

### Check it works

1. Add the settings above, start the app and sign in as an operator of the workspace. Without the settings the screen says the connector is not set up.
2. Open **Setup check**. The **Microsoft Entra ID connection** line confirms the settings are present and the client secret or RSA certificate file is readable without printing it (or names any missing setting or unreadable file), and **Microsoft Entra ID connector workspace** confirms the configured workspace exists.
3. Open **Connectors → Microsoft Entra ID**. It shows the tenant, the app's client ID, whether it signs in with a secret or a certificate, and the administrator roster.
4. Run the connector on demand to discover directory role holders, then confirm or exclude each administrator on the screen and run again with no server restart. When the run ends, the result shows its outcome, its coverage, the time it was checked, how many accounts are MFA capable and how many have MFA enforced, and one row for each confirmed roster account with its roles, capability, enforcement and outcome. A fact Microsoft refused is named with its permission and licence.
5. Choose **Enable schedule**, keep 24 hours or change it, and save, so the check keeps running.
6. Find the check under **Evidence** and the test in **Tests**, with the controls and framework requirements it supports. The connector appears on **Connectors** with its health and run times; disconnecting it there stops every new run until it is reconnected.

## JumpCloud setup

The JumpCloud connector reads one JumpCloud organisation through an administrator API key (`x-api-key`) and records five read-only checks: **JumpCloud administrator MFA** (`jumpcloud.admin-mfa`), **JumpCloud users MFA configured** (`jumpcloud.users-mfa-configured`), **JumpCloud leavers suspended** (`jumpcloud.leavers-suspended`), **JumpCloud Directory Insights enabled** (`jumpcloud.directory-insights-enabled`), and **JumpCloud disk encryption** (`jumpcloud.disk-encryption`). When the organisation manages devices in JumpCloud MDM, it also feeds the shared device roster (`device_rosters`) used by endpoint EDR sensor-coverage checks (such as CrowdStrike Falcon and Microsoft Defender for Endpoint). It writes nothing to JumpCloud (`POST /insights/directory/v1/events/count` is a read-only event count query) and **never** calls recovery-key endpoints (`GET /api/v2/systems/{system_id}/fdekey`). Like the other identity and device connectors, it requires `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`, and refuses to start in public demo mode.

### Connect JumpCloud step by step

The **Connect JumpCloud** form asks for **Administrator API key** and, for an organisation in the EU or India, **Region** (`eu` or `in`).

1. As an **Administrator with Billing**, open the JumpCloud Admin Portal, go to **Settings** > **Administrators** > **+ Admin** > **As New** and add a dedicated administrator with the **Read Only** role and **Enable API access** on ([Required read-only scopes](#required-read-only-scopes)).
2. Sign in to the Admin Portal as that administrator. Open the account name at the bottom left > **My API Key** > **Generate New API Key**. The key starts with `jca_` and expires after 90 days by default. Note its expiry date.
3. In Open Compliance, open **Connectors** > **JumpCloud**, choose **Connect JumpCloud**, paste the key, set **Region** to `eu` or `in` if your organisation is in the EU or India, and choose **Save and connect**.
4. On the **JumpCloud** page, choose **Connect JumpCloud** once more. The server checks the key and seals it. A multi-tenant (MSP) administrator also picks the organisation there.

Connected looks like this: the **JumpCloud** row on **Connectors** reads **Connected**, and the five checks show results after the first run.

### Required read-only scopes

Create a dedicated read-only administrator account in the JumpCloud Admin Portal and generate its API key (`x-api-key`):

1. Sign in as an **Administrator with Billing**, open **Settings > Administrators > + Admin > As New**, assign the built-in **`Read Only`** role (or a narrower Custom Admin Role created under **Settings > Administrators > Custom Roles** covering only the read permissions below — **not** a Command Runner role, which receives HTTP `403` from Directory Insights, and **never** grant recovery-key retrieval permissions such as `GET /api/v2/systems/{system_id}/fdekey`), and check **Enable API access** (API access is disabled by default for new administrators).
2. Sign in to the JumpCloud Admin Portal as that dedicated administrator and open **bottom-left account name > My API Key > Generate New API Key** (keys use the `jca_` prefix).
3. Plan API key rotation: newly generated JumpCloud API keys default to a **90-day expiration** (configurable to 30, 60, or 90 days, Custom up to 365 days, or No Expiration; JumpCloud sends daily warning emails before expiry).

> **Prerequisites & scope notes:** JumpCloud also offers OAuth 2.0 Service Accounts under **Settings > Service Accounts**; Open Compliance authenticates with an administrator API key (`x-api-key`). `jumpcloud.directory-insights-enabled` requires a qualifying JumpCloud package plan with Directory Insights enabled. `jumpcloud.disk-encryption` reads `/api/systems` (included in JumpCloud MDM) and, where licensed, System Insights disk encryption / BitLocker tables (paid **System Insights** add-on). Without System Insights (or when System Insights returns no rows for a computer), `/api/systems` `fde` (`active`, `keyPresent`) still decides macOS and Windows computers, while Linux computers and computers without `fde.active` stay undecided until System Insights is enabled. Never grant access to recovery-key endpoints (`GET /api/v2/systems/{system_id}/fdekey`); Open Compliance never requests, parses, or stores recovery keys. The `.readonly` strings in the table below are JumpCloud OpenAPI `x-scopes` diagnostic identifiers reported by Open Compliance on HTTP `403`, not Admin Portal UI checkboxes.

| Scope (`x-scopes`) | What it lets the connector read | Tests that require it |
| --- | --- | --- |
| `organizations.readonly` | Lists accessible organisations (`GET /api/organizations`, `sort=_id`) and reads organisation settings (`GET /api/organizations/{id}`), including `settings.requireAdminMFA`, `settings.features.directoryInsights.enabled`, and `settings.features.directoryInsightsPremium`. | `jumpcloud.admin-mfa`, `jumpcloud.directory-insights-enabled` |
| `providers.readonly` | Provider (MSP) tenants only: lists provider administrators (`GET /api/v2/providers/{provider_id}/administrators`, `sort=id`) with `suspended`, `roleName`/`roleNames`, and `enableMultiFactor`. | `jumpcloud.admin-mfa` (provider tenants) |
| `users.readonly` | Pages through system users (`GET /api/systemusers`, `limit=100`, `sort=_id`, stopping on a short page) with `activated`, `suspended`, `mfa`, `totp_enabled`, `enable_user_portal_multifactor`, and `mfaEnrollment`. Conditional Access Policies are not read. | `jumpcloud.users-mfa-configured`, `jumpcloud.leavers-suspended` |
| `directoryinsights.readonly` | Probes Directory Insights (`POST /insights/directory/v1/events/count`) over the documented 90-day retention window and records only the returned event count. Requires a qualifying JumpCloud package plan with Directory Insights enabled (HTTP `402` / `out_of_licence` otherwise) and a non-Command Runner administrator role (Command Runner roles receive HTTP `403`). | `jumpcloud.directory-insights-enabled` |
| `systems.readonly` | Pages through managed systems (`GET /api/systems`, `limit=100`, `sort=_id`) for `hostname`, `displayName`, `serialNumber`, `os`, `version`/`osVersionDetail`, `active` (display only), `lastContact`, and `fde` (`active`, `keyPresent` — never calls `/fdekey`). Also feeds the shared device roster when JumpCloud manages devices in the workspace. | `jumpcloud.disk-encryption`, shared device roster |
| `systeminsights.readonly` | Pages through System Insights disk encryption (`GET /api/v2/systeminsights/disk_encryption`, macOS/Linux, `sort=system_id,name,uuid`) and BitLocker (`GET /api/v2/systeminsights/bitlocker_info`, Windows, `sort=system_id,device_id,drive_letter,persistent_volume_id`) arrays (`limit=10000`). Adds per-volume detail where the paid System Insights add-on is licensed; without System Insights, macOS and Windows computers are still judged from `/api/systems` `fde` while Linux computers and computers missing `fde.active` stay undecided. | `jumpcloud.disk-encryption` |

Whenever a run receives HTTP `403 Forbidden` on an endpoint, the affected check records insufficient evidence with coverage reason `missing_permission` and names the exact missing scope above.

### JumpCloud server settings

Put only the JumpCloud administrator API key in a private file on the server readable by the app container's UID 10001 (mode `0600`). Open Compliance never accepts the API key in a browser or HTTP request body: when an operator connects, the server reads the key from `OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE`, verifies it against JumpCloud, and seals it at rest in PostgreSQL with AES-256-GCM under a key derived from `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` (`open-compliance/jumpcloud-api-key/v1`, bound to the workspace and organisation ID as associated data). The API key never appears in responses, logs, Activity entries, checks, or receipts.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE` | The private workspace that owns the JumpCloud connection (`demo` is refused). |
| `OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE` | Path to the server-side file containing the JumpCloud administrator API key, read at connect time and sealed at rest. With Docker Compose, add `deploy/compose/jumpcloud.yaml` alongside `compose.encryption-secret.yaml` and set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/jumpcloud_api_key`. |
| `OPEN_COMPLIANCE_JUMPCLOUD_REGION` | Optional API region: `us` (default, Console `https://console.jumpcloud.com`, Directory Insights `https://api.jumpcloud.com`), `eu` (Console `https://console.eu.jumpcloud.com`, Directory Insights `https://api.eu.jumpcloud.com`), or `in` (Console `https://console.in.jumpcloud.com`, Directory Insights `https://api.in.jumpcloud.com`). |
| `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` | Required server encryption secret used to seal the JumpCloud API key at rest. |

`open-compliance-api check-deployment`, `open-compliance-api check-deployment --live`, and **Setup check** (`GET /api/workspace/setup-check`) verify these settings, the server encryption secret, the configured workspace (`jumpcloud_workspace`), and that `OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE` is readable and holds a valid API key (`jumpcloud_connection`) without printing or logging its contents.

### Connecting single-organisation vs multi-tenant (MSP) tenants

A workspace operator connects via `POST /api/connectors/jumpcloud/connect`:

- **Single-organisation administrator:** omit `orgId` and `providerId`. The server resolves the organisation from `GET /api/organizations` and connects without sending an `x-org-id` header.
- **Multi-tenant (MSP) administrator:** JumpCloud returns multiple organisations from `GET /api/organizations` and requires the target organisation ID in the `x-org-id` header on org-scoped endpoints (`/api/organizations/{id}`, `/api/systemusers`, `/api/systems`, `/api/v2/systeminsights/disk_encryption`, `/api/v2/systeminsights/bitlocker_info`, `/insights/directory/v1/events/count`). Pass `orgId` (so org-scoped requests send `x-org-id`) and pass `providerId` so `jumpcloud.admin-mfa` can list provider administrators via `GET /api/v2/providers/{provider_id}/administrators` (which omits `x-org-id` because JumpCloud's v2 API documents HTTP `403` when `x-org-id` is sent on unsupported routes). Omitting `orgId` on a multi-organisation key returns HTTP `409` (`jumpcloud_org_id_required`).

### Single-organisation administrator MFA limitation (manual evidence required)

JumpCloud's API exposes no documented endpoint for a single-organisation tenant to list administrators or each administrator's MFA enrolment state. Because of this gap:

- When `settings.requireAdminMFA` is `false`, `jumpcloud.admin-mfa` fails.
- When `settings.requireAdminMFA` is `true` on a **single-organisation tenant**, `jumpcloud.admin-mfa` **never passes on the flag alone as per-administrator proof**: it records **insufficient evidence**, explains that JumpCloud does not expose a single-organisation administrator listing, and asks an operator to upload a screenshot of the JumpCloud Admin Portal **Administrators** list as manual evidence.
- On a **provider (MSP) tenant** with `providerId` configured and `providers.readonly` granted, `jumpcloud.admin-mfa` passes only when `settings.requireAdminMFA` is `true` and every active (non-suspended) provider administrator has `enableMultiFactor: true`. Any active administrator with `enableMultiFactor: false` fails the check.
- **Global MFA Requirement & Sign in with Google caveat:** `settings.requireAdminMFA` reflects JumpCloud's Admin Portal Global MFA Requirement under **Settings > Security > Admin Accounts**. JumpCloud's Admin Portal Global MFA Requirement does **not** apply to administrators signing in with **Sign in with Google**, who rely on MFA configured on their Google account instead.

### Directory Insights and System Insights HTTP 402 and retention

- **Directory Insights HTTP `402 Payment Required`:** JumpCloud returns HTTP `402` from `POST /insights/directory/v1/events/count` when Directory Insights is not enabled for the organisation. Open Compliance records this as `out_of_licence` — distinct from HTTP `401` (revoked/reset API key) and HTTP `403` (missing `directoryinsights.readonly` scope) — and never marks `directoryinsights.readonly` as missing on a `402`. When `settings.features.directoryInsights.enabled` is `false` or absent, `jumpcloud.directory-insights-enabled` fails.
- **System Insights licensing:** When the System Insights add-on is not enabled on the organisation's JumpCloud plan, macOS and Windows computers that report `fde.active` in `/api/systems` are still judged directly from JumpCloud's systems inventory without degrading connection health or marking the run incomplete. Linux computers and any computer missing `fde.active` stay undecided (`out_of_licence`) until System Insights is enabled, and `systeminsights.readonly` is never marked as missing when the add-on is unlicensed.
- **90-day retention:** JumpCloud Directory Insights retains administrator and sign-in events for 90 days (JumpCloud Directory Insights API 1.0 specification). If your audit period exceeds 90 days, export Directory Insights events to long-term storage (for example, Amazon S3 via JumpCloud's AWS Serverless Application) and attach that export configuration as manual evidence.

### Resetting or rotating the API key

**Warning:** Newly generated JumpCloud API keys default to a **90-day expiration** (configurable to 30, 60, or 90 days, Custom up to 365 days, or No Expiration), and resetting or letting the API key expire in the JumpCloud Admin Portal immediately invalidates the old key and breaks the JumpCloud connection. JumpCloud responds with HTTP `401 Unauthorized`, which Open Compliance records as `Revoked` connection health (`reason: null`, never `missing_permission`), `latestRun.failure: "key_refused"` on collection runs, and HTTP `409 Conflict` (`jumpcloud_api_key_refused`) on `POST /api/connectors/jumpcloud/verify` and `POST /api/connectors/jumpcloud/connect`. To rotate or recover after a reset, write the new API key to `OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE` on the server and call `POST /api/connectors/jumpcloud/connect` again so the new key is verified and sealed. Re-running `connect` replaces the stored connection settings (`orgId`, `providerId`, `intervalHours`, and `enabled`), so re-supply `orgId`, `providerId`, and your schedule settings if your connection uses them.

### Test settings, shared device roster, schedule, disconnect and offline replay

- **User MFA exclusions (`jumpcloud.users-mfa-configured`):** set **Excluded service accounts** (`excluded_accounts`) on the test's page under **Tests** to exclude JumpCloud system user IDs of non-human service accounts. Every other active user (`activated: true` and `suspended: false`) must have MFA configured (`mfa.configured: true` when the `mfa` object is present, or `totp_enabled: true` when `mfa` is absent), no MFA exclusion (`mfa.exclusion != true`), **and** per-user User Portal MFA required (`enable_user_portal_multifactor: true`; `false` fails and an absent field records insufficient evidence). `totp_enabled: false` never fails a user on its own when `mfa.configured: true` because WebAuthn, Push, and JumpCloud Go users carry it. Conditional Access Policies (**Security > Conditional Access Policies**) are not read by this connector (they require additional `authn.readonly` and group-read scopes), and `mfa.configured` counts SMS enrolment (`mfaEnrollment.smsStatus`, recorded in observations) alongside TOTP, Push, WebAuthn, and JumpCloud Go.
- **Leavers suspended (`jumpcloud.leavers-suspended`):** reads the latest complete people roster recorded by an HR connector in the same workspace (such as Rippling) and matches leavers by work email (case-insensitively). Set **Leaver grace days** (`leaver_grace_days`, no default) on the test's page under **Tests**. Without a complete HR people roster, or when a leaver is still active after their end date while grace days is unset, the check records insufficient evidence stating why.
- **Disk encryption (`jumpcloud.disk-encryption`):** set **Check-in age window** (`max_days_since_last_checkin`, starts unset and records insufficient evidence with `setting_not_set` until set) and optional **Excluded systems** (`excluded_system_ids`, JumpCloud system IDs) on the test's page under **Tests**. Every managed macOS, Windows, and Linux computer in `/api/systems` stays in scope even when `system.active` is `false` (sleeping laptops are judged by `lastContact` against `max_days_since_last_checkin`). On macOS and Windows, `/api/systems` `fde` (`active`, `keyPresent`) decides encryption status when System Insights is not licensed or returns no rows for a computer; where System Insights is licensed and returns rows, it adds per-volume detail (Windows checks `C:` BitLocker rows, or all reported volumes when `C:` is absent, for `protection_status = 1` and `conversion_status = 1`; macOS requires `fde.active = true` and at least one encrypted `disk_encryption` volume row). On Linux, System Insights `disk_encryption` must report at least one encrypted volume row without `fde.active = false` (JumpCloud does not escrow Linux recovery keys, so `fde.keyPresent = false` only fails macOS and Windows). Missing serial numbers record insufficient evidence (without masking confirmed non-encryption), and System Insights systems absent from `/api/systems` fail.
- **Shared device roster (`device_rosters`) for EDR coverage:** `device_rosters` composes every active (non-disconnected) MDM connector's latest roster into one fleet for CrowdStrike Falcon and Microsoft Defender for Endpoint sensor-coverage checks (failing closed if any contributing MDM is incomplete, namespacing provider-local IDs, and deduplicating dual-enrolled computers by normalized serial number or Entra device ID). A complete JumpCloud run with at least one managed system records JumpCloud's fleet (including sleeping laptops with `active: false`). When JumpCloud drops back to identity-only (zero enrolled systems or HTTP `403` on `/api/systems`) or is disconnected, JumpCloud removes its `device_rosters` row so it stops contributing while other active MDMs continue unaffected; switching JumpCloud organizations via `POST /api/connectors/jumpcloud/connect` also removes the previous organization's `device_rosters` row so the new organization contributes only after its next run records a roster. A transient `/api/systems` error while JumpCloud still manages systems marks its row incomplete so EDR checks fail closed.
- **Schedule and disconnect:** `POST /api/connectors/jumpcloud/connect` accepts optional `intervalHours` (1 to 168) and `enabled: true` to configure and start scheduled collection immediately; when omitted, scheduled collection starts off until enabled via `POST /api/connectors/jumpcloud/schedule`. Calling either `POST /api/connectors/jumpcloud/disconnect` or `POST /api/connectors/inventory/jumpcloud/disconnect` marks JumpCloud disconnected in the connector inventory, deletes the sealed API key and connection row, records `NotConfigured` connection health, and stops manual and scheduled collection immediately while keeping earlier runs, checks, and receipts readable. After disconnecting, `connect` and `schedule` with `enabled: true` return HTTP `409 Conflict` (`connector_disconnected`), while `verify`, `runs`, and `schedule` with `enabled: false` return HTTP `404 Not Found` (`not_found`) because disconnect deletes the stored connection and sealed API key; call `POST /api/connectors/inventory/jumpcloud/reconnect` and `connect` again to resume collection.
- **Offline replay:** every run stores a receipt containing the observed inputs and settings snapshot (with zero API key or recovery-key material) and records five connector checks that can be exported (`POST /api/checks/{id}/connector-record`) and replayed offline with `open-compliance-api verify-connector-check <file> <sha256:digest>`. Historical 4-rule JumpCloud receipts continue to deserialize and replay offline without modification.

## Supabase setup

The Supabase connector reads one Supabase organization over HTTPS (`https://api.supabase.com`) using a read-only **Scoped Personal Access Token** (`sbp_fc...`) and runs 15 security checks: **Organization Owners and Administrators MFA**, **Organization members MFA**, **Organization leavers removed**, **Database network restrictions applied**, **Postgres SSL/TLS enforcement enabled**, **Automated database backups enabled**, **Security Advisor RLS and Data API protection**, **Security Advisor no critical findings**, **Storage buckets not public**, **Point-in-Time Recovery (PITR) enabled**, **Project Auth MFA enabled**, **Leaked password protection**, **Minimum password length**, **Email confirmation**, and **Refresh token rotation**.

It issues strictly HTTP `GET` requests, never follows HTTP redirects (so the `Authorization` header cannot leak across origins), and writes nothing to Supabase. In public demo mode the connector stays off, and an invalid setting keeps it off with a startup log line naming the setting.

### Connect Supabase step by step

The **Connect Supabase** form asks for **Organization slug** and **Scoped access token**.

1. **Organization slug:** open your organization in the [Supabase Dashboard](https://supabase.com/dashboard). The slug is the part after `/org/` in the address.
2. Open **Account Settings** > **Access Tokens** and create a [scoped personal access token](https://supabase.com/docs/guides/platform/personal-access-tokens) (`sbp_fc…`). Select only this organization and all its projects. Set an expiry. The token cannot extend the [member’s access](https://supabase.com/docs/guides/platform/access-control). A project subset can leave projects outside the connector’s view.
3. Start with **No access**. The [**Read-only** preset includes secrets](https://supabase.com/blog/scope-your-personal-access-tokens). Select **Read only** individually for the nine entries in [Supabase permissions](#supabase-permissions). Leave everything else unchecked, including secret permissions and every **Read and write** option. Never use a legacy full-access token.
4. Copy the token into **Connectors** > **Supabase** > **Connect Supabase** along with the organization slug. Choose **Save and connect**. Confirm the project scope, permissions and results after the first run.
5. For server configuration instead, put the token in a file outside the checkout readable only by the application user (for example mode `0400`). The connector reads this file at the start of each run.

### Supabase settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_SUPABASE_WORKSPACE` | The workspace that owns the connector and receives its checks (cannot be `demo`) |
| `OPEN_COMPLIANCE_SUPABASE_ORG_SLUG` | The target Supabase organization slug (1–128 ASCII letters, digits, `-`, or `_`) |
| `OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE` | Path to the server-side file holding the read-only Scoped PAT (`sbp_fc...`). With Docker Compose and `deploy/compose/supabase.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/supabase_token` |

### Supabase permissions

Use the [full permission matrix](https://supabase.com/docs/guides/platform/personal-access-tokens#permission-scopes) and select **Read only** for each label below. The connector does not list organizations or account-wide projects. Project settings, Action runs, Analytics config, Logs, Usage analytics, SQL snippets and all other unlisted permissions are unnecessary. No Auth hook or user access is required. A refused permission leaves the affected evidence incomplete.

| Permission (`x-fga-permissions`) | Dashboard label | Exact reason / checks unlocked |
| --- | --- | --- |
| `members_read` | [Organization members (Read only)](https://supabase.com/docs/reference/api/v2-list-organization-members) | Lists organization members (`GET /v2/organizations/{slug}/members` with [v1 fallback](https://supabase.com/docs/reference/api/v1-list-organization-members)) with their roles and `mfa_enabled` status for **Organization Owners and Administrators MFA**, **Organization members MFA**, and **Organization leavers removed**. |
| `organization_admin_read` | [Organization settings (Read only)](https://supabase.com/docs/reference/api/v1-get-an-organization) | Reads organization name and billing plan (`GET /v1/organizations/{slug}`) so Free-plan and unlicensed features degrade cleanly to `insufficient_evidence` (`out_of_licence`) for **Automated database backups enabled**, **Point-in-Time Recovery (PITR) enabled**, **Leaked password protection**, and **Security Advisor no critical findings**. |
| `organization_projects_read` | [Organization projects (Read only)](https://supabase.com/docs/reference/api/v1-get-all-projects-for-organization) | Enumerates organization projects via `GET /v1/organizations/{slug}/projects` (preserving `is_branch` so preview branches are skipped) for all project-scoped checks. |
| `database_network_restrictions_read` | [Network restrictions (Read only)](https://supabase.com/docs/reference/api/v1-get-network-restrictions) | Reads `GET /v1/projects/{ref}/network-restrictions` to check entitlement, applied status, and IPv4/IPv6 CIDR allowlists for **Database network restrictions applied**. |
| `database_ssl_config_read` | [SSL enforcement (Read only)](https://supabase.com/docs/reference/api/v1-get-ssl-enforcement-config) | Reads `GET /v1/projects/{ref}/ssl-enforcement` to verify `currentConfig.database` and `appliedSuccessfully` for **Postgres SSL/TLS enforcement enabled**. |
| `backups_read` | [Backups (Read only)](https://supabase.com/docs/reference/api/v1-list-all-backups) | Reads `GET /v1/projects/{ref}/database/backups` to verify completed daily backups, WAL-G status, and PITR physical backup timestamps for **Automated database backups enabled** and **Point-in-Time Recovery (PITR) enabled**. |
| `advisors_read` | [Advisors (Read only)](https://supabase.com/docs/reference/api/v1-get-security-advisors) | Reads `GET /v1/projects/{ref}/advisors/security` to detect ERROR-level RLS/Data API exposure lints (including `insecure_queue_exposed_in_api`), WARN-level `rls_policy_always_true`, and unresolved ERROR-level security findings. |
| `storage_read` | [Storage (Read only)](https://supabase.com/docs/reference/api/v1-list-all-buckets) | Lists Storage bucket metadata (`GET /v1/projects/{ref}/storage/buckets`) to check each bucket's `public` flag for **Storage buckets not public**. |
| `auth_config_read` | [Auth config (Read only)](https://supabase.com/docs/reference/api/v1-get-auth-service-config) | Reads only MFA, password, email confirmation and refresh rotation settings from `GET /v1/projects/{ref}/config/auth`. Secret fields are ignored. |

### What the checks establish

- [Password security](https://supabase.com/docs/guides/auth/password-security) recommends at least eight characters and makes leaked password protection available from Pro. The connector checks `password_min_length >= 8` and `password_hibp_enabled = true` separately. A Free plan or an unknown plan leaves the latter check without sufficient evidence.
- The [Auth configuration](https://supabase.com/docs/reference/api/v1-get-auth-service-config) checks require `mailer_autoconfirm = false` for [email confirmation](https://supabase.com/docs/guides/auth/general-configuration) and `refresh_token_rotation_enabled = true` for [session refresh](https://supabase.com/docs/guides/auth/sessions). These are project settings. They do not establish that individual users have confirmed addresses or enrolled in MFA. A missing setting cannot establish a pass.
- [Security Advisor](https://supabase.com/docs/reference/api/v1-get-security-advisors) reports findings. A clean report cannot establish [RLS](https://supabase.com/docs/guides/database/postgres/row-level-security) on every table. Review tables outside Advisor coverage separately. The connector does not request **Database**, submit [SQL](https://supabase.com/docs/reference/api/v1-read-only-query), read customer rows or retrieve keys.

Preview branches (`is_branch: true`) are skipped during project enumeration, and non-`ACTIVE_HEALTHY` (for example paused) projects record `insufficient_evidence` rather than failing.

### Plan requirements and add-on gates

The connector records confirmed plan restrictions as insufficient evidence (`out_of_licence`) separately from operational errors and check failures. See [backups and PITR](https://supabase.com/docs/guides/platform/backups), [network restrictions](https://supabase.com/docs/guides/platform/network-restrictions) and [SSL enforcement](https://supabase.com/docs/guides/platform/ssl-enforcement).

- A Free plan leaves managed backups and PITR unverified. The PITR check treats `pitr_enabled: false` as unavailable and checks WAL-G and physical backup timestamps when enabled.
- Network and SSL checks require applied settings. An unavailable project or unreadable configuration cannot establish a pass.
- **Note on SSO and MFA:** Per policy, organization SSO accounts (`is_sso_user: true`) still require Supabase account-level `mfa_enabled: true` in `supabase-org-admins-mfa` and `supabase-org-members-mfa`. Organization-level leaver checks (`supabase-org-leavers-removed`) join against the shared HR people roster in `hr_rosters` and treat duplicate SSO + non-SSO accounts sharing a leaver's email as unremoved access.

### Rate limits and pagination

See [Management API rate limits](https://supabase.com/docs/reference/api/introduction).

- **429 handling:** When Supabase returns `429 Too Many Requests`, the client honors `Retry-After` (delay-seconds or HTTP-date) or `X-RateLimit-Reset` within the run's lease budget; without a valid wait header or if the budget would be exceeded, the affected check records `insufficient_evidence` with coverage reason `rate_limit`.
- **Pagination integrity:** Organization members follow `links.next` cursor pagination on Management API v2 (same-origin checked, loop-guarded, falling back to v1 on 404/405/410/501), and projects use v1 `offset`/`limit` (page size 100). Any mid-pagination failure records `insufficient_evidence` with `pagination_gap` and never passes on partial data.

### Test settings, runs, and disconnection

Two checks carry organization-specific operator settings on their **Tests** pages with no invented defaults:

- **Leaver grace days** (`leaver_grace_days` on `supabase-org-leavers-removed`): whole days after an HR leaver's `end_date` before remaining Supabase membership fails (`0` means the day after `end_date`). Starts unset.
- **Intentionally public buckets** (`intentionally_public_buckets` on `supabase-storage-buckets-not-public`): normalized list of `project_ref/bucket_name` (or `bucket_name`) entries approved to be public, or confirmed **none**. Starts unset; when no bucket is public the test passes even while unset.

Each recorded check carries its recorded settings and replays offline via `Receipt::replay` and `POST /api/checks/{id}/connector-record`. Operators can run checks on demand (`POST /api/connectors/supabase/runs`), enable a schedule between 1 and 168 hours (`POST /api/connectors/supabase/schedule`), and disconnect or reconnect Supabase under **Connectors** without losing historical checks or receipts.

## Vercel setup

The Vercel connector reads one Vercel team through a read-only Team-scoped Access Token and records ten security checks: **Vercel team Owner count within allowed range**, **People who left are removed from the Vercel team**, **SAML Single Sign-On enforced on the Vercel team**, **Enterprise Audit Log Drain enabled and healthy**, **Vercel Web Application Firewall enabled on every project**, **Preview deployments protected on every non-exempt project**, **Git Fork Protection enabled on every Git-connected project**, **Active TLS certificates valid for custom domains**, **No secret environment variable stored readable or plaintext**, and **Production secrets separated from preview and development**. It issues only HTTP `GET` requests to `https://api.vercel.com`, disables redirects so credentials never cross origins, reads only environment variable metadata, and discards raw environment variable values and drain delivery secrets during decoding. Like the other server-side connectors, it is unavailable in public demo mode.

### Connect Vercel step by step

The **Connect Vercel** form asks for **Team ID** and **Team access token**.

1. **Team ID:** in Vercel, open the team, then **Settings** > **General**, and copy **Team ID** (`team_…`).
2. Add a dedicated member with the **Viewer** role (Enterprise **Viewer**, or **Pro Viewer** on Pro) under **Settings** > **Members**, and turn on two-factor authentication for it.
3. Signed in as that member, open **Account Settings** > **Tokens** and choose **Create**. In **Scope** choose your team and **All Projects**, not a single project: a project token cannot read members, certificates or team settings. Set an expiry date. Do not use a full-account token.
4. Copy the token.
5. In Open Compliance, open **Connectors** > **Vercel**, choose **Connect Vercel**, fill both values and choose **Save and connect**.

Connected looks like this: the **Vercel** row on **Connectors** reads **Connected** and the ten checks show results. A feature your Vercel plan lacks reads insufficient evidence, never failed.

### Create a dedicated Viewer service account and Team-scoped token

1. Create a dedicated Vercel service account rather than tying collection to an employee's account (removing a team member immediately invalidates their tokens). On Enterprise Managed Users (EMU) teams, provision the service account in your identity provider on a verified domain and sign in once via SAML SSO.
2. Assign the least-privileged Viewer role for your plan under **Team Settings > Members**:
   - **Enterprise:** assign **Enterprise Viewer** (`VIEWER`).
   - **Pro:** assign **Pro Viewer** (`VIEWER_FOR_PLUS`, unlimited free Viewer seats).
   - **Hobby:** single-user personal account only (no multi-member RBAC).
3. Enable Two-Factor Authentication (TOTP authenticator app) on the service account. Teams with Two-Factor Authentication Enforcement reject tokens whose owner lacks 2FA, and Vercel mandates TOTP across all accounts by January 20, 2027.
4. Open **Account Settings > Tokens** (`https://vercel.com/account/tokens`) as the service account, choose **Create**, select the target team and **All Projects** (**Team-scoped Access Token**), and set a finite expiration date. Do not use a **Project-scoped** token (refused on team endpoints) or a **Full Account** token (spans every team and conflicts with SAML-enforced teams).
5. Copy the Team ID from **Team Settings > General** (`team_...`). Save the token value alone in a server-side file outside the checkout, owned by the app user with mode `0400` (for example `/secure/open-compliance/vercel-token`). Rotating the token replaces the file on disk and applies on the next run without restarting the server.

[Vercel Access Tokens](https://vercel.com/docs/accounts/access-tokens) · [Vercel Access Roles](https://vercel.com/docs/rbac/access-roles) · [Team-Level Roles](https://vercel.com/docs/rbac/access-roles/team-level-roles)

### Vercel settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_VERCEL_WORKSPACE` | The workspace that owns the connector (cannot be `demo`) |
| `OPEN_COMPLIANCE_VERCEL_TEAM_ID` | The Vercel Team ID (`ASCII` letters, digits, `-` or `_`, up to 128 characters) |
| `OPEN_COMPLIANCE_VERCEL_TOKEN_FILE` | Path to a server-side file holding the Team-scoped Access Token. Read in memory per run and never stored, logged or returned. With Docker Compose and `deploy/compose/vercel.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/vercel_token` |

Configure operator parameters for the six parameterized tests (**Allowed team Owners** on `vercel-team-owner-count`, **Leaver grace days** on `vercel-leavers-removed`, **Public preview projects** on `vercel-preview-deployment-protection`, **Minimum certificate days remaining** on `vercel-tls-certificates-valid`, and **Exempt environment variable keys** on `vercel-env-no-readable-secrets` and `vercel-production-secrets-separated`) on each test's **Settings** page under **Tests**. None carries an invented default: `exempt_env_keys` starts empty (`vercel-env-no-readable-secrets` allows non-sensitive `type: "plain"` variables when `visibility: "config"` or when using a browser-public prefix (`NEXT_PUBLIC_`, `VITE_`, or `PUBLIC_`) without `readable-secret` in `securityIssues`, while sensitive-named keys, `readable-secret` findings, and `type: "plain"` variables lacking both Config visibility and a browser-public prefix still fail), and unset required parameters stay `insufficient_evidence` whenever the verdict depends on them. To evaluate `vercel-leavers-removed`, connect at least one HR connector so the shared people roster (`hr_rosters`) is populated.

### Permissions and Viewer RBAC caveats

GA Vercel Access Tokens inherit the creating user's RBAC role and carry no per-token read-only toggle (`VIEWER` and `VIEWER_FOR_PLUS` hold zero write permissions across infrastructure, team settings, firewall, domains, drains, environment variables and billing). Where a Viewer role lacks access to a specific endpoint, the affected check degrades cleanly to `insufficient_evidence` (`missing_permission`) naming the exact Vercel permission rather than requiring a write-capable `SECURITY`, `MEMBER` or `OWNER` token.

| Permission | Purpose | Enterprise `VIEWER` | Pro `VIEWER_FOR_PLUS` |
| --- | --- | --- | --- |
| `team:read` | Team plan, deployment protection defaults and production secret policy (`GET /v2/teams/{teamId}`) | Granted | Granted |
| `teamFellowMembership:list` | Confirmed team members, OWNER counts and pending invitations (`GET /v3/teams/{teamId}/members`) | Granted | Granted |
| `samlConfig:read` | SAML SSO connection state and `saml.enforced` flag on `GET /v2/teams/{teamId}` | Omitted in Vercel's RBAC matrix (`OWNER`/`SECURITY`); if `saml` is hidden, check stays `insufficient_evidence` | Same (SAML SSO is also a paid add-on on Pro) |
| `drain:list,read` | Enterprise Audit Log Drains and delivery health (`GET /v1/drains?includeDeliveryStats=true`) | Granted | Omitted (Audit Log Drains are Enterprise-only; degrades to `out_of_licence`) |
| `project:list,read` | Project list, Git Fork Protection and Deployment Protection (`GET /v10/projects`) | Granted | Granted |
| `ipBlocking:list,read` | Active Vercel WAF firewall configuration (`GET /v1/security/firewall/config/active`: `firewallEnabled`, `managedRules`, OWASP `crs`, custom `rules`, and `ips`) | Granted | Omitted in Vercel's RBAC matrix (`403` degrades `vercel-waf-enabled` to `insufficient_evidence` naming `ipBlocking:list,read`) |
| `defaultDeploymentProtection:read` | Team default Deployment Protection settings | Granted | Granted |
| `domainCertificate:list,read` | Active TLS certificates and expiration dates (`GET /v8/certs`) | Granted | Granted |
| `projectDomain:list,read` | Verified custom project domains (`GET /v9/projects/{idOrName}/domains`) | Granted | Granted |
| `projectEnvVars:list,read` | Project environment variable metadata only (`GET /v10/projects/{idOrName}/env`, never values) | Omitted in `/api/v5/user/all-permissions` (`403` or `hiddenProductionEnvCount > 0` degrades cleanly to `insufficient_evidence`) | Same |
| `sharedEnvVars:list,read` | Team shared environment variable metadata only (`GET /v1/env`, never values) | Omitted in `/api/v5/user/all-permissions` (`403` degrades cleanly to `insufficient_evidence`) | Same |

### Plan limits

Features unavailable on the team's Vercel plan always evaluate to `insufficient_evidence` with reason `out_of_licence`, never `failed`:

- **Hobby:** Single personal seat with no team RBAC, SAML SSO or Audit Log Drains. `vercel-team-owner-count`, `vercel-leavers-removed`, `vercel-saml-sso-enforced` and `vercel-audit-log-drain-enabled-and-healthy` report `out_of_licence`. `vercel-production-secrets-separated` reports `out_of_licence` when `disjunctiveProductionSecretPolicy` is absent on Hobby (while per-variable production/preview secret overlap still runs and fails if violated); on Pro and Enterprise, `disjunctiveProductionSecretPolicy` must be `"on"` alongside per-variable target separation. `vercel-waf-enabled` verifies both `firewallEnabled: true` and at least one active enforcing WAF protection (`managedRules`, OWASP Core Ruleset `crs` groups, custom `rules`, or `ips`, excluding log-only rules); because OWASP Core Ruleset is unavailable on Hobby, Hobby projects with `firewallEnabled: true` and no enforcing custom, IP, or managed rules report `out_of_licence` rather than failing. Project, Deployment Protection, Git Fork Protection, TLS certificate and environment variable metadata checks apply across all plans.
- **Pro:** Includes team RBAC (`VIEWER_FOR_PLUS` free seats). SAML SSO is a $300/month paid add-on: when `saml` is absent on Pro, `vercel-saml-sso-enforced` reports `out_of_licence`. Audit Log Drains are Enterprise-only, so `vercel-audit-log-drain-enabled-and-healthy` always reports `out_of_licence` on Pro without degrading connection health. OWASP Core Ruleset is available on Pro only for projects upgraded to the paid **Priority projects** add-on (**Settings > General > Project Tier**): standard Pro projects with `firewallEnabled: true` and no enforcing custom rules, IP blocks, or managed rulesets report `out_of_licence`, whereas Pro Priority projects with empty or log-only WAF configurations fail `vercel-waf-enabled`.
- **Enterprise:** Includes `VIEWER`, SAML SSO, Directory Sync (SCIM), Audit Logs, Audit Log Drains (`schemas.audit_log`), and OWASP Core Ruleset on all projects (`vercel-waf-enabled` fails when `firewallEnabled: false` or when any Enterprise project has zero active enforcing WAF protections across `managedRules`, `crs`, custom `rules`, and `ips`, including log-only configurations).

### Rate limits

Vercel enforces isolated per-endpoint rate limits (`GET /v2/teams/{teamId}`: 600/60s, `GET /v3/teams/{teamId}/members`: 120/60s, `GET /v1/drains`: 100/60s, `GET /v8/certs`: 500/60s, `GET /v9/projects/{idOrName}/domains`: 500/60s, `GET /v10/projects/{idOrName}/env`: 500/60s). On HTTP `429`, the connector honors `Retry-After` (or `X-RateLimit-Reset`) within the run's lease budget and otherwise records `insufficient_evidence` with `rate_limit` rather than passing on partial data.

### Manual evidence items

Vercel's public REST API omits current-state read endpoints for several security controls; track these through manual evidence uploads. The names in backticks are suggested labels for that evidence, not tests in the catalogue:

- **Team 2FA enforcement and per-member MFA (`vercel-team-2fa-enforcement-and-member-mfa`):** Neither `GET /v2/teams/{teamId}` nor `GET /v3/teams/{teamId}/members` returns team 2FA enforcement status or per-member 2FA enrollment. Capture screenshots of **Team Settings > Security & Privacy > Two-Factor Authentication Enforcement** and **Team Settings > Members** filtered by disabled 2FA (or export **Security Dashboard > Export CSV** for `members-no-mfa`), or rely on enforced SAML SSO paired with a connected identity provider's MFA check while reviewing any non-SSO service accounts.
- **Enterprise Audit Log CSV exports:** Vercel provides no public REST endpoint to pull Enterprise Audit Logs, and dashboard CSV exports under **Team Settings > Security & Privacy > Audit Log** cover only the trailing 90 days. Teams without an active Audit Log Drain exporting to external storage or a SIEM should export CSV logs at least every 90 days and attach them as manual evidence.
- **Team-wide Personal Access Token (PAT) inventory:** `GET /v6/user/tokens` returns only the authenticated caller's own tokens. Use **Security Dashboard > Export CSV** (`Personal access tokens that never expire`) to review non-expiring member tokens.

### Check it works

1. Start Open Compliance with the settings above and sign in as a workspace operator.
2. Open **Vercel** (`GET /api/connectors/vercel`). Before the first run it shows the configured Team ID and all permissions with `granted: null`.
3. Choose **Run now** (`POST /api/connectors/vercel/runs`). All ten checks are recorded under **Tests** and **Evidence**, each with an offline-verifiable portable check record.
4. Choose **Enable schedule** (`POST /api/connectors/vercel/schedule` with an interval of 1 to 168 hours) to keep running on a UTC schedule. Disconnecting Vercel on **Connectors** stops manual runs, schedule enablement and scheduled runs until reconnected.

## Cloudflare setup

The Cloudflare connector reads one Cloudflare account through a custom read-only **Account API Token** (`cfat_...`) and records ten security checks: **Cloudflare account enforces two-factor authentication**, **Cloudflare administrators have two-factor authentication enabled**, **Every active Cloudflare member has two-factor authentication enabled**, **Cloudflare Super Administrator count within allowed range**, **Departed personnel are removed from the Cloudflare account**, **Cloudflare account Audit Logs v2 are active and readable**, **Active Cloudflare zones enforce Full (strict) SSL/TLS mode**, **Active Cloudflare zones enable Always Use HTTPS**, **Active Cloudflare zones enforce Minimum TLS 1.2 or 1.3**, and **Cloudflare WAF Managed Rulesets are deployed and enforcing**. It issues only HTTP `GET` requests to `https://api.cloudflare.com`, disables redirects so the `Authorization` header never crosses origins, and keeps the token in memory for the duration of a run. Like the other server-side connectors, it refuses to start in public demo mode or for the `demo` workspace.

### Connect Cloudflare step by step

The **Connect Cloudflare** form asks for **Account ID** and **Account API token**.

1. **Account ID:** in the Cloudflare dashboard, press `Ctrl+K` (or `Cmd+K`) and choose **Copy account ID**. It is also the 32 characters after `dash.cloudflare.com/` in the address.
2. As a **Super Administrator** or a member with **API Token Provisioning**, open **Manage account > Settings > Account settings > Access management > Account API tokens**. Choose **Create token**, then **Start from scratch** under **Permission policies**. You can grant only permissions you have.
3. Add two policies: one for **Entire Account** with **Account Settings: Read** (add **Account WAF: Read** only for the Enterprise account-level WAF fallback), and one for **All Domains** with **Zone: Read**, **Zone Settings: Read** and **Zone WAF: Read**. Set an expiry. Choose **Review token** > **Create token**.
4. Copy the token now. It appears only once (it starts with `cfat_`).
5. In Open Compliance, open **Connectors** > **Cloudflare**, choose **Connect Cloudflare**, fill both values and choose **Save and connect**.

Connected looks like this: the **Cloudflare** row on **Connectors** reads **Connected** and the checks show results.

### Create a custom Account API Token

Use an **Account API Token** (owned by the Cloudflare account, `cfat_...` prefix) rather than a personal User API Token or the legacy Global API Key. Account API Tokens survive employee offboarding, enforce strict least-privilege read permissions, and are available on every Cloudflare plan.

1. Sign in to the Cloudflare dashboard as a member holding **Super Administrator - All Privileges** or the **API Token Provisioning** role, and select the target account.
2. Copy the 32-character hexadecimal **Account ID** via dashboard Quick Search (`CMD/CTRL + K` -> **Copy account ID**), a domain's **Overview > API** section, or **Workers & Pages > Overview** (or from the dashboard URL `https://dash.cloudflare.com/<account_id>`).
3. Open **Manage account > Settings > Account settings > Access management > Account API tokens**, choose **Create token**, and under **Permission policies** choose **Start from scratch**.
4. Give the token a descriptive name such as `open-compliance-read-only` and configure two read-only permission policies covering only the permissions in the table below (add **Account WAF > Read** if you deploy WAF managed rulesets at the account level for Enterprise-plan zones instead of per zone):
   - Policy 1 — scope **`Entire Account`**: **Account Settings > Read** *(and optional, Enterprise account-level WAF only: **Account WAF > Read**)*
   - Choose **Add policy** -> Policy 2 — scope **`All Domains`**: **Zone > Read**, **Zone Settings > Read**, and **Zone WAF > Read**
5. *(Recommended)* Restrict **Client IP Address Filtering** to the egress CIDR of your Open Compliance server and choose a finite **Token expiration** (**7 days**, **30 days**, **90 days**, **1 year**, or **Custom**; avoid **No expiration**) aligned with your credential rotation schedule.
6. Choose **Review token > Create token**. Verify the token before saving if desired (`GET https://api.cloudflare.com/client/v4/accounts/<account_id>/tokens/verify`).
7. Save only the token value in a server-side file outside the checkout, owned by the app user with mode `0400` (for example `/secure/open-compliance/cloudflare-token`). Replacing the file on disk rotates the token on the next run without restarting the server.

[Account API tokens](https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/) · [Find zone and account IDs](https://developers.cloudflare.com/fundamentals/account/find-account-and-zone-ids/) · [API token permissions](https://developers.cloudflare.com/fundamentals/api/reference/permissions/)

### Cloudflare settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE` | The workspace that owns the connector (cannot be `demo`) |
| `OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID` | The Cloudflare Account ID (32-character hex ID, or ASCII letters, digits, `-` and `_`, up to 64 characters) |
| `OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE` | Path to a server-side file holding the custom Account API Token (`cfat_...`). Read in memory per run and never stored, logged or returned. With Docker Compose and `deploy/compose/cloudflare.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/cloudflare_token` |

Configure operator parameters for the seven parameterized tests on each test's **Settings** page under **Tests**:

- **Excluded member emails** (`excluded_member_emails`) on `cloudflare-all-members-2fa`
- **Super Administrators allowed** (`super_admin_count_range`) on `cloudflare-super-admin-count`
- **Leaver grace days** (`leaver_grace_days`) on `cloudflare-leavers-removed`
- **Require audit events within days** (`require_events_in_days`) on `cloudflare-audit-logs-active`
- **Exempt zones** (`exempt_zones`) on `cloudflare-ssl-mode-full-strict`, `cloudflare-always-use-https`, and `cloudflare-min-tls-version`

None of these parameters carries an invented default: whenever a verdict depends on an unset parameter, the check evaluates to `insufficient_evidence` until an operator sets the parameter (or confirms an empty list where applicable). To evaluate `cloudflare-leavers-removed`, connect at least one HR connector (such as Rippling) so the shared people roster (`hr_rosters`) is populated.

### Permissions

Every permission requested by the connector is strictly read-only. If the token lacks one of these permissions, Cloudflare returns HTTP `403` and only the checks that depend on that permission record `insufficient_evidence` (`missing_permission`) naming the exact permission; all other checks still run. HTTP `401` is classified separately as an authentication failure (`token_refused`).

| Permission | Scope | Purpose | Tests using it |
| --- | --- | --- | --- |
| `Account Settings Read` | Account | Reads account settings (`enforce_twofactor`), account members, IAM User Groups and their memberships, and Account Audit Logs v2 | `cloudflare-account-2fa-enforced`, `cloudflare-admins-2fa`, `cloudflare-all-members-2fa`, `cloudflare-super-admin-count`, `cloudflare-leavers-removed`, `cloudflare-audit-logs-active` |
| `Zone Read` | Zone | Lists active zones in the account and reads each zone's plan and entitlements | `cloudflare-ssl-mode-full-strict`, `cloudflare-always-use-https`, `cloudflare-min-tls-version`, `cloudflare-waf-managed-rules-enabled` |
| `Zone Settings Read` | Zone | Reads individual zone TLS settings (`settings/ssl`, `settings/always_use_https`, `settings/min_tls_version`) | `cloudflare-ssl-mode-full-strict`, `cloudflare-always-use-https`, `cloudflare-min-tls-version` |
| `Zone WAF Read` | Zone | Reads the zone Ruleset Engine `http_request_firewall_managed` entrypoint to verify enforcing WAF managed rulesets | `cloudflare-waf-managed-rules-enabled` |
| `Account WAF Read` *(optional, Enterprise zones)* | Account | Reads the account-level `http_request_firewall_managed` entrypoint only when at least one Enterprise-plan zone lacks an enforcing zone-level paid WAF ruleset (omitting it when WAF is deployed per zone does not degrade health or run completeness) | `cloudflare-waf-managed-rules-enabled` *(Enterprise-zone fallback)* |

### Strictly read-only boundary and excluded endpoints

Open Compliance never requests write permissions and never calls deprecated Cloudflare APIs:

- **Logpush is excluded from API collection.** Reading Cloudflare Logpush jobs requires the `Logs Write` permission (`GET /accounts/{account_id}/logpush/jobs` has no read-only scope). Because the connector stays strictly read-only, Logpush SIEM forwarding and external log-retention controls are tracked as manual evidence. Account Audit Logs v2 retain 18 months of events via API on all plans with `Account Settings Read`.
- **Deprecated endpoints are never called.** The connector reads each zone TLS setting individually (`GET /client/v4/zones/{zone_id}/settings/{setting_id}`) rather than the deprecated bulk `GET /zones/{zone_id}/settings` endpoint, and inspects WAF managed rulesets exclusively through the Ruleset Engine (`GET /client/v4/zones/{zone_id}/rulesets/phases/http_request_firewall_managed/entrypoint`) rather than retired `/firewall/rules` or `/firewall/waf/packages` endpoints.

### Plan limits

Features unavailable on a zone's Cloudflare plan always evaluate to `insufficient_evidence` with coverage reason `out_of_licence`, never `failed`:

- **Free plan:** All nine account, audit log, and zone TLS checks (`cloudflare-account-2fa-enforced`, `cloudflare-admins-2fa`, `cloudflare-all-members-2fa`, `cloudflare-super-admin-count`, `cloudflare-leavers-removed`, `cloudflare-audit-logs-active`, `cloudflare-ssl-mode-full-strict`, `cloudflare-always-use-https`, `cloudflare-min-tls-version`) run in full on Free accounts. Note that Cloudflare defaults new zones to **Minimum TLS Version 1.0**, so `cloudflare-min-tls-version` often catches real misconfigurations immediately. Paid WAF managed rulesets (Cloudflare Managed Ruleset and Cloudflare OWASP Core Ruleset) are unavailable on Free zones (the built-in Cloudflare Free Managed Ruleset only covers emergency zero-day patches), so `cloudflare-waf-managed-rules-enabled` records `insufficient_evidence` (`out_of_licence`) for Free zones rather than failing.
- **Pro and Business plans:** Include paid zone-level WAF managed rulesets. `cloudflare-waf-managed-rules-enabled` passes when every active, unpaused zone deploys and enforces Cloudflare Managed Ruleset or Cloudflare OWASP Core Ruleset across full-zone traffic (omitted/empty expression, `true`, or matching the zone name; zone-level `execute` rules scoped to a subset of traffic fail) without disabling the ruleset, overriding its action to `log` or `skip`, or overriding the OWASP Core Ruleset scoring rule (`6179ae15870a4bb7b2d480d4843b323c`) in `action_parameters.overrides.rules[]` to `log`, `skip`, or `enabled: false`.
- **Enterprise plan:** Supports both zone-level and account-level WAF managed rulesets. Account-level WAF rulesets apply strictly to Enterprise-plan zones (including Enterprise zones inside `"standard"` accounts) and are checked only when an Enterprise-plan zone does not deploy an enforcing full-zone managed ruleset at the zone entrypoint (requires optional `Account WAF Read`; if omitted when fallback is needed, records `insufficient_evidence` naming `Account WAF Read`). The same OWASP Core Ruleset scoring-rule override check (`6179ae15870a4bb7b2d480d4843b323c`) applies to account-level rules, and account-level execute rules must use an expression that covers the zone; partial or unprovable scoping expressions evaluate to `insufficient_evidence` rather than passing.

### Two-factor authentication caveat (Email 2FA)

Cloudflare's `settings.enforce_twofactor` and `user.two_factor_authentication_enabled` flags apply to **dashboard logins only** (not API token authentication), do not expose factor strength (WebAuthn hardware key vs TOTP vs Email 2FA), and are satisfied by Cloudflare's **Email 2FA** fallback. Every recorded observation for `cloudflare-account-2fa-enforced`, `cloudflare-admins-2fa`, and `cloudflare-all-members-2fa` states this caveat explicitly. For phishing-resistant MFA assurance, enforce SSO with a phishing-resistant identity provider (such as Okta or Microsoft Entra ID) alongside Cloudflare dashboard 2FA.

### Rate limits

Cloudflare enforces a global API limit of **1,200 requests per 5 minutes** per user/token and **200 requests per second** per client IP across `/client/v4/*` endpoints. On HTTP `429`, the connector honors `Retry-After` (or the `t=` wait in Cloudflare's `Ratelimit` header) when it fits within the run's 180-second lease budget, and otherwise stops cleanly and records `insufficient_evidence` (`rate_limit`). Truncated pagination records `insufficient_evidence` (`pagination_gap`) so partial data never produces a passing verdict.

### Check it works

1. Start Open Compliance with the settings above and sign in as a workspace operator.
2. Open **Cloudflare** (`GET /api/connectors/cloudflare`). Before the first run it shows the configured Account ID and the four read-only permissions with `granted: null`.
3. Choose **Run now** (`POST /api/connectors/cloudflare/runs`). All ten checks are recorded under **Tests** and **Evidence**, each with an offline-verifiable portable check record.
4. Choose **Enable schedule** (`POST /api/connectors/cloudflare/schedule` with an interval of 1 to 168 hours) to keep running on a UTC schedule. Disconnecting Cloudflare on **Connectors** stops manual runs, schedule enablement, and scheduled runs until reconnected.

## Netlify setup

The Netlify connector reads one Netlify team (`account_slug`) over the public Netlify REST API (Swagger v2.65.0) using strictly read-only `GET` requests and records ten security posture checks: **Netlify team Owner count within allowed range**, **Only approved accounts hold the Netlify Owner role**, **People who left are removed from Netlify teams**, **Netlify team audit log is active**, **Every active Netlify site enforces HTTPS**, **Every Netlify custom-domain site has a valid TLS certificate**, **Sensitive Netlify environment variables are marked secret**, **Production Netlify secrets are isolated from non-production contexts**, **Netlify build-time secret scanning is not disabled**, and **Netlify Database backups are current**. Like the other connectors holding provider credentials, it refuses to start in public demo mode.

> **High-privilege token warning:** Netlify does **not** offer read-only tokens, scoped Personal Access Tokens, OAuth2 scopes, service accounts, or a read-only admin role. Any Netlify Personal Access Token (`nfp_...`) inherits the creating user's full UI privileges across all accessible sites and teams. Open Compliance issues only read-only `GET` requests and disables HTTP redirects so the `Authorization` header never leaves `api.netlify.com`, **but the token itself can perform write and administrative actions**. Store the token file with mode `0400` outside the repository, always configure an explicit **Expiration** date when creating the token, and establish a regular rotation schedule. Because the connector reads the token file when each run starts, replacing the file rotates the credential without restarting the server.

### Connect Netlify step by step

The **Connect Netlify** form asks for **Team slug** and **Personal access token**. Netlify has no read-only token: the token can do whatever its owner can. Open Compliance only reads.

1. **Team slug:** open your team in Netlify. The slug is the part after `/teams/` in the address, also shown under **Team settings** > **General**.
2. Sign in as a dedicated account with the **Owner** role on the team (a **Developer** works too, with fewer checks). Team audit logs require Pro or Enterprise. If the team requires SSO, sign in through SSO first.
3. Open **User settings** > **Applications** > **Personal access tokens** > **New access token** and enter a name. If the team uses SAML SSO, tick **Allow access to my SAML-based Netlify team**. Set **Expiration**, select **Generate token** and copy the token (`nfp_…`) before leaving the page.
4. In Open Compliance, open **Connectors** > **Netlify**, choose **Connect Netlify**, fill both values and choose **Save and connect**.

Connected looks like this: the **Netlify** row on **Connectors** reads **Connected** and the checks show results.

### Create a Netlify Personal Access Token

1. Sign in to Netlify as a dedicated compliance or service account holding the **Team Owner** role on the target team (or a **Developer** assigned to all sites if you accept graceful degradation on Owner-only checks; see the role table below).
2. If the team enforces **SAML SSO** (`Only SSO allowed`), sign in through SAML SSO first and check **Allow access to my SAML-based Netlify team** when creating the token. Netlify restricts each SSO-granted token to **one SSO-enforced team**—configure one token per `account_slug`. Note that resetting the user's Netlify password or toggling/deleting Organization SSO invalidates previously created tokens.
3. Open **User settings > Applications > Personal access tokens > New access token**, give it a clear description (for example `open-compliance-evidence-reader`), set an explicit **Expiration** date, select **Generate token**, and copy the `nfp_...` token once.
4. Save only the raw token value to a server-only file readable by the Open Compliance process (for example `/secure/open-compliance/netlify-token`, mode `0400`). Find the team's `account_slug` under **Team settings > General > Team details > Team information** (or in the dashboard URL).

[Netlify API guide](https://docs.netlify.com/api-and-cli-guides/api-guides/get-started-with-api/) · [Netlify roles and permissions](https://docs.netlify.com/manage/accounts-and-billing/team-management/roles-and-permissions/) · [Team SAML SSO](https://docs.netlify.com/manage/security/secure-netlify-access/configure-team-saml-sso/)

### Netlify settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_NETLIFY_WORKSPACE` | The workspace ID that owns the connector (cannot be `demo`) |
| `OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG` | The target Netlify team slug (1–128 ASCII letters, digits, `-`, or `_`; configure one token per `account_slug`) |
| `OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE` | Path to the server-side file holding the Netlify Personal Access Token (`nfp_...`); read at run time, never stored in PostgreSQL, logged, or returned in responses. With Docker Compose and `deploy/compose/netlify.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/netlify_token` |

### Roles, permissions, and graceful degradation

Netlify has no granular API scopes; every API call inherits the creating user's role. The connection screen (`GET /api/connectors/netlify`) surfaces the explicit high-privilege warning (`readOnlyWarning`) and reports whether each required read succeeded on the latest run.

| Role / Permission Label | Endpoints Read | Used By | Graceful Degradation |
| --- | --- | --- | --- |
| `Team Owner or Developer role (account read)` | `GET /api/v1/accounts`, `GET /api/v1/accounts/{account_id}` | Plan tier detection, Owner ID cross-checks | HTTP 401 records `token_refused` and marks connection health `revoked` |
| `Team Owner role (members read)` | `GET /api/v1/{account_slug}/members` | Owner count, approved Owner roster, leaver removal | HTTP 403 (for example on a Developer token) records `insufficient_evidence` (`missing_permission`) naming this role without failing site checks |
| `Team Owner role (audit log read)` | `GET /api/v1/accounts/{account_id}/audit` | Team audit log active (Pro and Enterprise) | HTTP 403 records `insufficient_evidence` (`missing_permission`) naming this role; Free, Personal, and Legacy Starter evaluate to `out_of_licence` |
| `Team Owner or Developer role (sites read)` | `GET /api/v1/{account_slug}/sites` | Site HTTPS enforced, custom-domain discovery, legacy `build_settings.env` key-name scan | Succeeds with Team Owner or a Developer granted access to all in-scope sites |
| `Team Owner or Developer role (TLS certificates read)` | `GET /api/v1/sites/{site_id}/ssl` | Custom-domain TLS certificate validity | Succeeds with Team Owner or Developer on assigned sites |
| `Team Owner role (env vars read)` | `GET /api/v1/user`, `GET /api/v1/accounts/{account_id}/env`, `GET /api/v1/accounts/{account_id}/env?site_id={site_id}` | Sensitive vars marked secret, production secret isolation, secret scanning flags | Netlify omits shared team env vars on HTTP `200` for non-Owner tokens; on plans supporting shared env vars, the connector verifies Team Owner status via `GET /api/v1/user` against `account.owner_ids`/`members` and records `insufficient_evidence` (`missing_permission`) naming this role (and marks `Team Owner role (env vars read)` not granted / connection health `degraded`) whenever Team Owner status cannot be confirmed or on HTTP 403 |
| `Team Owner or Developer role (database snapshots read)` | `GET /api/v1/sites/{site_id}/database/snapshots` | Netlify Database backups current (Credit-based plans) | HTTP 404 on a site means no Netlify Database is provisioned (`not_applicable` if no site uses Netlify DB); Legacy plans evaluate to `out_of_licence` |

### Secret exclusion and endpoint scope

- **No arbitrary environment variable values & secrets scanning boundary:** During JSON parsing, the connector discards `values[].value` for every environment variable and discards all values in legacy `build_settings.env` (retaining only key names, `is_secret`, `scopes`, `values[].context`, and the boolean disabled state of the two exact control keys `SECRETS_SCAN_ENABLED` and `SECRETS_SCAN_SMART_DETECTION_ENABLED`). If `SECRETS_SCAN_ENABLED` or `SECRETS_SCAN_SMART_DETECTION_ENABLED` is marked `is_secret: true` with a redacted API value, `netlify-secrets-scanning-not-disabled` evaluates to `insufficient_evidence` (`source_unavailable`) rather than assuming it is enabled. `netlify-secrets-scanning-not-disabled` inspects **Netlify-managed team and site environment variables only**: it cannot detect `SECRETS_SCAN_*` overrides committed in repository `netlify.toml` (which override UI and account settings at build time), and it records only the presence (not values) of `SECRETS_SCAN_OMIT_PATHS`, `SECRETS_SCAN_OMIT_KEYS`, and `SECRETS_SCAN_SMART_DETECTION_OMIT_VALUES`, so repository `netlify.toml` settings and omission patterns must be verified via repository review and branch protection. Secret values never enter receipts, check records, observations, logs, or API responses.
- **No database credentials:** The connector calls only `GET /api/v1/sites/{site_id}/database/snapshots` and never calls `GET /api/v1/sites/{site_id}/database` or `/database/branches`, which return plaintext Postgres `connection_string` credentials.
- **Pure public Swagger v2.65.0 only:** Undocumented internal UI endpoints and Terraform-provider-only endpoints (Firewall Traffic Rules, Managed WAF, Log Drains, and extra site preview/SSO fields) are intentionally excluded. Team 2FA enforcement and SAML SSO enforcement have no public API endpoint and remain manual evidence.

### Plan limits and out-of-licence handling

Features unavailable on the team's Netlify plan always evaluate to `insufficient_evidence` with reason `out_of_licence`, never `failed`, and do not degrade connection health:

| Plan Tier | Included Checks & Limits | Plan-Gated Behavior |
| --- | --- | --- |
| **Free (Credit-based)** | HTTPS, TLS certificates, Secrets Controller (`is_secret`), `SECRETS_SCAN_ENABLED`, single Owner, Netlify DB snapshots (3-day retention) | Team Audit Log -> `out_of_licence`; smart secret detection skipped (never fails Free); `minOwners > 1` -> `out_of_licence`; `min_snapshot_retention_days > 3` -> `out_of_licence` |
| **Personal (Credit-based)** | Everything on Free plus smart secret detection (`SECRETS_SCAN_SMART_DETECTION_ENABLED`) and Netlify DB 7-day retention | Team Audit Log -> `out_of_licence`; `minOwners > 1` -> `out_of_licence`; `min_snapshot_retention_days > 7` -> `out_of_licence` |
| **Pro (Credit-based)** | All 10 automated checks: multi-member teams, multiple Owners, shared env vars, Team Audit Log (7-day history), Netlify DB 30-day retention | Retention above 30 days -> `out_of_licence` |
| **Enterprise (Credit-based)** | All 10 automated checks with full-history Team Audit Logs and Netlify DB 30-day retention | Full automated coverage |
| **Legacy plans (pre-2025-09-04: Free, Starter, Pro, Enterprise)** | Legacy Pro and Enterprise include Team Audit Logs, shared env vars, multiple Owners, and smart detection; Legacy Free and Starter are single-Owner without audit logs or smart detection | Netlify Database is unavailable on all Legacy plans -> `netlify-database-backups-current` evaluates to `out_of_licence`, never `failed` |

### Rate limits and pagination

- Netlify's general REST API rate limit is **500 requests per minute** (`X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`) with a 30-second server request timeout. On HTTP `429`, the connector honours `Retry-After` or `X-RateLimit-Reset` within the run lease budget with bounded exponential backoff, and classifies exhaustion as `rate_limit` (`insufficient_evidence`).
- List endpoints request `per_page=100` (1-indexed `page`) and follow same-origin RFC 5988 `Link` `rel="next"` headers with loop and page-count guards. Any error after page 1 records `pagination_gap` so partial listings can never pass.

### Test settings and leaver join

Configure operator parameters on each test's **Settings** page under **Tests**:

- `netlify-owner-count`: **Allowed Owner count range** (`owner_count_range`, unset by default).
- `netlify-owner-roster-approved`: **Approved Owner emails** (`approved_owner_emails`, unset by default).
- `netlify-leavers-removed`: **Leaver grace days** (`leaver_grace_days`, unset by default); joins against the workspace's latest complete shared HR roster (`hr_rosters`, for example from Rippling).
- `netlify-account-audit-log-active`: **Maximum silent days** (`max_silent_days`, optional; leave unset to verify active event recording only).
- `netlify-site-https-enforced`: **Excluded site IDs** (`excluded_site_ids`, optional).
- `netlify-site-tls-certificate-valid`: **Minimum certificate days remaining** (`min_cert_days_remaining`, optional; leave unset to fail expired certificates regardless of `state` and require an active `provisioned`, `issued`, or `ready` state).
- `netlify-env-sensitive-vars-marked-secret`: **Non-secret key allowlist** (`non_secret_key_allowlist`, optional, empty by default; case-sensitive Netlify env var key names exempted from heuristic credential-name checks; Netlify's documented framework client-side prefixes `NEXT_PUBLIC_`, `REACT_APP_`, `GATSBY_`, `NUXT_ENV_`, and `VUE_APP_` are also treated as public).
- `netlify-env-production-secrets-isolated`: **Non-secret key allowlist** (`non_secret_key_allowlist`, optional, empty by default; case-sensitive Netlify env var key names exempted from heuristic credential-name checks; variables marked `is_secret: true` remain enforced even if listed).
- `netlify-database-backups-current`: **Maximum snapshot age** (`max_snapshot_age_days`, default 1 day per Netlify's daily scheduled backup documentation) and **Minimum snapshot retention** (`min_snapshot_retention_days`, optional).

### Runs and schedule

- `GET /api/connectors/netlify` reads connection status, `readOnlyWarning`, observed permission status, schedule, and the latest run's ten check summaries.
- `POST /api/connectors/netlify/runs` starts a manual run (`202 Accepted`; refuses concurrent runs with `409 netlify_run_in_progress` and disconnected connectors with `409 connector_disconnected`).
- `POST /api/connectors/netlify/schedule` configures an interval of `1` to `168` hours (`enabled: true` is refused with `409 connector_disconnected` while disconnected).
- Disconnecting Netlify on **Connectors** stops manual runs, schedule enablement, and scheduled ticks immediately without deleting historical runs or checks; reconnecting resumes collection.

## Heroku setup

The Heroku connector reads configuration and identity posture from the Heroku Platform API v3 (`https://api.heroku.com/`) using strictly read-only OAuth scopes (`identity` and `read`). It never requests `read-protected`, `global`, `write`, or `write-protected`, and it never reads runtime config vars (`GET /apps/{app}/config-vars`). Embedded credentials in Cedar log-drain URLs are stripped before storage, Fir telemetry `exporter.headers` values are omitted, and OAuth token values returned by `GET /oauth/authorizations` are never retained. Note that `GET /oauth/authorizations` and `GET /account/keys` inspect only the calling connector account (never the whole team) and may return HTTP 403 under `identity` + `read`, recording **Insufficient evidence** rather than failing; never escalate the token to `global`.

### Connect Heroku step by step

The **Connect Heroku** form asks for one value: **Read-only OAuth token**.

1. Sign in to Heroku as a dedicated user with multi-factor authentication, not a federated SSO user.
2. On your computer, create a read-only token with the Heroku CLI:

   ```sh
   heroku login
   heroku authorizations:create --scope=identity,read --description="Open Compliance read-only"
   ```

   Copy the **Token** it prints. Never add `read-protected`, `global` or a write scope.
3. In Open Compliance, open **Connectors** > **Heroku**, choose **Connect Heroku**, paste the token and choose **Save and connect**.
4. On the **Heroku** page, choose **Connect Heroku** once more. The server checks the token, finds your plan and seals it. Then choose **Run tests**.

A Viewer member reads fewer endpoints; those checks read insufficient evidence, never failed ([Read-only OAuth scopes and RBAC presets](#read-only-oauth-scopes-and-rbac-presets)). Connected looks like this: the **Heroku** row on **Connectors** reads **Connected** and the checks show results.

### Read-only OAuth scopes and RBAC presets

Heroku enforces both the OAuth token scope and the authenticating user's RBAC role. Create a dedicated non-federated Heroku integrations user protected with native MFA (federated SSO accounts cannot issue non-expiring direct OAuth authorizations), then mint a read-only token via:

```sh
heroku authorizations:create --scope=identity,read --description="Open Compliance read-only"
```

Start with the **minimal read-only preset** first and widen only the RBAC role (keeping OAuth scopes fixed at `identity` + `read`) if you want automated coverage for platform checks whose endpoints return HTTP 403 for Viewers. Any 403 endpoint records **Insufficient evidence** naming the required permission and never fails a check.

| Layer | Scope or role | Purpose |
| --- | --- | --- |
| OAuth scope (required) | `identity` | Verifies authenticated account identity via `GET /account` and establishes the personal-app collaborator baseline. |
| OAuth scope (required) | `read` | Verified on connect, verify, and `--live` readiness checks via `GET /apps` (`Range: id ..; max=1;`). Grants read-only access to teams, members, apps, spaces, domains, SNI endpoints, log/telemetry drains, add-ons, stacks, features, and preferences. Excludes writes and runtime config vars. |
| RBAC — Minimal preset (recommended start) | Team `viewer` + Enterprise `view` | Strictly read-only at both OAuth and RBAC layers. Covers member MFA/SSO, leavers, admin bounds, default roles, collaborators, invitations, app locking, stacks, Private Space placement, Internal Routing, custom domains, and Cedar TLS cipher features. |
| RBAC — Optional SAML cert inspection | Team `member` | Adds `GET /teams/{team}/identity-providers` to inspect SAML signing certificate expiry (still constrained to OAuth `read`). |
| RBAC — Optional per-app platform coverage | Per-app `Manage` + `Deploy`/`Operate` | For non-admin accounts: `Manage` reads SNI endpoints (`GET /apps/{app}/sni-endpoints`) and log/telemetry drains (`GET /apps/{app}/log-drains`, `/telemetry-drains`); `Deploy` or `Operate` reads per-app add-ons (`GET /apps/{app}/addons`), while OAuth `read` prevents any write mutation. |
| RBAC — Optional team-level platform coverage | Team `admin` | Required for Private Space inbound rulesets (`GET /spaces/{space}/inbound-ruleset`), team add-ons (`GET /teams/{team}/addons`), and Team Add-on Controls allowlists (`GET /teams/{team}/allowed-addon-services`), while OAuth `read` prevents any write mutation. |
| RBAC — Optional Enterprise Audit Trail | Enterprise `manage` | Adds `GET /enterprise-accounts/{id}/events`, `/archives`, and all-teams discovery (`GET /enterprise-accounts/{id}/teams`). Omit if you prefer Audit Trail tests to stay **Insufficient evidence**. |

Do not grant `read-protected`, `global`, `write`, or `write-protected`, and do not use a single-team authorization (`--team`) for organisation-wide checks (`heroku-connector-account-oauth-tokens-scoped-and-rotated` flags `read-protected` alongside `global`, `write`, and `write-protected`). Note that `heroku-connector-account-oauth-tokens-scoped-and-rotated` (`GET /oauth/authorizations`) and `heroku-connector-account-no-stale-ssh-keys` (`GET /account/keys`) inspect only the calling connector account (never other team members) and record **Insufficient evidence** if Heroku returns HTTP 403 under `identity` + `read`; do **not** escalate the token to `global`. Use `open-compliance-api check-deployment` (and `--live` / **Setup check**) to verify the settings, token file, and both `identity` (`GET /account`) and `read` (`GET /apps` with `Range: id ..; max=1;`) scopes before connecting.

### Environment settings

Configure a server encryption secret (`OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`), and a server-side token file (`OPEN_COMPLIANCE_HEROKU_TOKEN_FILE`) before enabling Heroku. Credentials are loaded solely from operator-managed regular files (not from browser or HTTP request bodies), validated at startup as readable regular files within 4 KiB. With Docker Compose, layer `deploy/compose/heroku.yaml` alongside `compose.encryption-secret.yaml`. The connector refuses to start in public demo mode.

| Setting | Required | Value |
| --- | --- | --- |
| `OPEN_COMPLIANCE_HEROKU_WORKSPACE` | Yes | Private workspace ID that owns the Heroku connection (never `demo`). |
| `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` | Yes | Path to the server encryption secret file (>= 32 bytes) used to seal the Heroku OAuth token at rest under `Purpose::HerokuToken`. |
| `OPEN_COMPLIANCE_HEROKU_TOKEN_FILE` | Yes | Regular server-side file (<= 4 KiB, no trailing symlink) holding the read-only Heroku OAuth Bearer token. Validated at startup and read when **Connect** seals the token in PostgreSQL. |

### Connect, run, schedule, and disconnect

1. **Connect** (`POST /api/connectors/heroku/connect`): supply any optional `plan` and rule `parameters` (`productionApps`, `leaverGraceDays`, `minTeamAdmins`, `maxTeamAdmins`, `allowedEmailDomains`, etc.) — never a raw token in the request body. Open Compliance reads the token from `OPEN_COMPLIANCE_HEROKU_TOKEN_FILE`, verifies both `identity` (`GET /account`) and `read` (`GET /apps` with `Range: id ..; max=1;`) scopes, infers the Heroku plan (`personal`, `teams`, or `enterprise`), seals the token at rest, and records connection health as **Configured**.
2. **Verify** (`POST /api/connectors/heroku/verify`): re-validates the sealed token against both `GET /account` (`identity`) and `GET /apps` with `Range: id ..; max=1;` (`read`) — matching `check-deployment --live` / **Setup check** readiness probing — and refreshes connection health without altering stored check outcomes.
3. **Run tests** (`POST /api/connectors/heroku/runs`): reads the latest workspace HR roster (for `heroku-leavers-removed`), collects read-only Platform API v3 evidence across all 28 checks, stores an offline-replayable receipt, and records every check through the shared connector contract.
4. **Schedule** (`POST /api/connectors/heroku/schedule`): configures an hourly cadence between 1 and 168 hours and optionally updates rule parameters.
5. **Disconnect** (`POST /api/connectors/heroku/disconnect` or `POST /api/connectors/inventory/heroku/disconnect`): deletes the sealed token from `heroku_connections`, disables the schedule, marks the connector disconnected in the connector inventory so no further runs execute, records `NotConfigured` health, and retains earlier check records and receipts for audit history.

### Plan limits and manual evidence

Absent paid plans always record **Insufficient evidence** (`out_of_licence`) and never **Failed**:

- **Personal accounts (no Heroku Teams):** team member MFA/SSO, admin bounds, default team roles, SAML SSO, app locking, pending invitations, and Team Add-on Controls stay **Insufficient evidence**.
- **Common Runtime (no Private Spaces / Shield Spaces):** inbound rulesets, Private Space app isolation, Internal Routing (Cedar-only), Private/Shield data add-on isolation, and Cedar TLS cipher features stay **Insufficient evidence**.
- **Non-Enterprise workspaces:** Enterprise Audit Trail activity/retention and `required_email_domains` stay **Insufficient evidence**. If a non-Enterprise Team omits `two_factor_authentication` on team members, MFA rules also stay **Insufficient evidence**.
- **Entry datastore tiers & Postgres follower exemptions:** Postgres High Availability (`heroku-postgres-high-availability-tier`) verifies HA-eligible Classic plan tiers (Premium, Private, or Shield) on non-exempt production databases and stays **Insufficient evidence** when no HA-eligible Classic Postgres tier exists (or when all production Postgres add-ons are exempted). Because Platform API v3 `/addons` cannot distinguish read followers (which lack standby failover until unfollowed) or verify live `HA Status` (run `heroku pg:info`), operators may list known follower add-ons in `exemptAddons`; note that `exemptAddons` is shared with `heroku-private-space-data-addons-isolated`, so listing a follower exempts it from both HA tier and Private Space data add-on isolation checks (only exempt followers already confirmed isolated in Private/Shield Spaces). Key-Value Store persistence & HA (`heroku-kvs-persistence-and-ha-tier`) stays **Insufficient evidence** when only `mini` plans exist.
- **Outside documented Platform API v3:** PGBackups schedules/restore drills, Postgres major versions, live Postgres `HA Status` (`heroku pg:info`) and live Postgres Advanced HA toggles, BYOK AWS KMS keys, Shield space-level log drains (`heroku drains:get --space`), org-wide user OAuth tokens/SSH keys, and downstream SIEM log retention remain manual evidence.

## Render setup

The Render connector reads one Render workspace through a fine-grained, workspace-scoped
read-only API key (plus an optional read-only Organization Audit log API key on Scale or
Enterprise) and evaluates 29 compliance tests across access control, audit logs, Postgres,
Key Value, services, environments, disks, and log streams. The connector never reads or stores
secrets; however, because Render bundles `View webhooks` (which exposes webhook signing secrets
on `GET /v1/webhooks`) inside `Workspaces > Members, notifications, webhooks, and log and metric streams: Read`,
treat the workspace API key as carrying webhook-secret read authority.

### Connect Render step by step

The **Connect Render** form asks for **API key**, and optionally **Organization ID** with an **Audit log API key** (Scale and Enterprise plans).

1. In the Render Dashboard, open **Account Settings** > **API Keys** > **Create API key** and name the key.
2. Choose fine-grained permissions for your workspace. Choose **Clear all** first. Never choose the **Read only** preset: it can read secrets. Then grant only the rows in [1. Create a fine-grained workspace-scoped API key](#1-create-a-fine-grained-workspace-scoped-api-key).
3. Select **Generate API key** and copy the key. Render shows the full value only once.
4. Optional, on Scale or Enterprise: create an organization audit log key as in [2. Optional: Organization Audit log API key (Scale / Enterprise)](#2-optional-organization-audit-log-api-key-scale--enterprise), and copy your organization ID.
5. In Open Compliance, open **Connectors** > **Render**, choose **Connect Render**, fill the values and choose **Save and connect**.
6. On the **Render** page, choose **Connect Render** once more and pick the workspace. Then run the tests.

Connected looks like this: the **Render** row on **Connectors** reads **Connected** and the tests show results. A feature your plan lacks reads insufficient evidence.

### Security warning: do NOT use the Dashboard "Read only" preset

Render's one-click **Read only** preset exposes plaintext environment variables, secret files,
database passwords, and database export download URLs
([Render guidance](https://render.com/articles/what-a-read-only-render-api-key-can-still-see)).
**Never click the `Read only` preset.** Always click **`Clear all`** first and grant **only**
the minimal `Read` rows below.

By design, this connector **never** reads or stores secrets and **never** calls `GET /v1/webhooks`
(which returns webhook signing secrets), `/connection-info` (database passwords), `/exports` /
`/export` (database dumps), `/env-vars`, or `/secret-files`. Note that Render bundles
`View webhooks` (which exposes `webhook.secret` on `GET /v1/webhooks`) inside
`Workspaces > Members, notifications, webhooks, and log and metric streams: Read`, so the
workspace API key itself carries webhook-secret read authority and must be protected accordingly.

### 1. Create a fine-grained workspace-scoped API key

Open **Account Settings → API Keys → Create API key**
(`https://dashboard.render.com/u/settings?add-api-key`), select your single target Render
workspace, click **`Clear all`**, and grant only these minimal `Read` rows:

| Scoped API key permission row | Required role / plan | Exact reason |
|---|---|---|
| `Workspaces > Members, notifications, webhooks, and log and metric streams: Read` | Any role (`WORKSPACE_VIEWER` on Scale+; `DEVELOPER`/`ADMIN` on Pro+) | Reads workspace owners, team member roster and MFA status, workspace inbound IP rules, and log stream configuration. Render bundles `View webhooks` (`GET /v1/webhooks`, which exposes `webhook.secret`) in this row; the connector never calls `/v1/webhooks`, but treat the key as carrying webhook-secret read authority. |
| `Audit logs > Read workspace audit logs: Read` | `ADMIN` creator (Pro, Scale, or Enterprise) | Reads workspace audit logs over the operator's lookback window (within Render's 90-day retention floor). Omit on Hobby. |
| `Services > Web and private services, static sites, background workers, and cron jobs: Read` | Any role | Reads service inventory, deploy triggers, custom domains, `onrender.com` subdomain policy, static-site HSTS headers, and persistent disks/snapshots. |
| `Postgres > Postgres instances: Read` | Any role | Reads Postgres instances, IP allow lists, PITR recovery status, PostgreSQL major versions, High Availability, and storage autoscaling (and attempts `GET /v1/postgres/{id}/credentials` for credential rotation metadata — no passwords; see note below). |
| `Key Value > Key Value instances: Read` | Any role | Reads Key Value instances, IP allow lists, Valkey/Redis engine versions, and persistence settings. |
| `Projects > Projects and environments: Read` | Any role | Reads projects, environments, protected environment status, network isolation, and environment IP allow lists. |
| `Environment groups > Environment groups: Read` | Any role | Reads non-secret environment group metadata (`environmentId`, `serviceLinks`) without reading variable values or secret files. |

Leave all secret-, credential-, and data-exposing `Read` rows unset:
`Services > Environment variables and secret files`, `Workflows > Workflow secrets`,
`Sandboxes > Sandbox lifecycle and snapshots` (public beta — execution history & credential settings),
`Monitoring > Read resource logs, metrics, events, and export settings` (includes service logs),
`Postgres > Postgres credentials and connection details`, `Postgres > Postgres exports and backups`,
`Key Value > Read Key Value connection details`, `Object storage > Objects and blobs` (early access),
`Build sources > Build-source environment variables and secret files` (limited early access), and
`Environment groups > Environment group variables and secret files` — as well as every `Write`,
`Run`, and `Execute` permission.

> **Note on `/v1/postgres/{id}/credentials`:** Render's API key permissions table separates
> `Postgres > Postgres instances: Read` (*View databases and their configuration*) from
> `Postgres > Postgres credentials and connection details: Read` (*View connection strings and
> credentials*). When Render returns HTTP `403` for `GET /v1/postgres/{id}/credentials` under
> `Postgres > Postgres instances: Read`, only `render-postgres-credential-rotation` reports
> **Insufficient evidence** (`missing_permission`), while connector health, run completeness,
> `Postgres instances: Read` scope status, and all other Postgres checks remain unaffected.
> Do **not** grant `Postgres > Postgres credentials and connection details: Read`, because it
> also exposes plaintext database passwords on `/connection-info`.

> **Note on HR leaver checks:** `render-leavers-removed` and `render-members-linked-to-people`
> read the shared workspace HR roster (`hr_rosters`) recorded by a connected HR connector (such as
> Rippling). Configure `leaverGraceDays` to judge leaver removal timing.

### 2. Optional: Organization Audit log API key (Scale / Enterprise)

For `render-org-audit-logs-active`, an **Org Owner** on a Scale or Enterprise organization can
create a dedicated read-only **Audit log API key** under
**Settings → Audit Logs → Audit Log API Keys → Create API key** after selecting the organization
from the workspace menu. Copy the key while it is visible, place it in an
operator-managed regular file on the server, and configure both `OPEN_COMPLIANCE_RENDER_ORG_ID`
and `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE` below. Render does not expose an organization
discovery endpoint, so `OPEN_COMPLIANCE_RENDER_ORG_ID` must be provided explicitly.

### 3. Deployment environment variables

The Render connector requires private mode (`PUBLIC_DEMO` off), the
server encryption secret (`OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`, which seals tokens at rest
using HKDF-SHA256 + AES-256-GCM under `Purpose::RenderToken`), and server-side token files
validated at startup as readable regular files within 4 KiB (never passed in HTTP request
bodies). With Docker Compose, layer `deploy/compose/render.yaml` alongside `compose.encryption-secret.yaml`
(to mount the optional Scale/Enterprise Organization Audit log API key, also layer
`deploy/compose/render-org-audit.yaml`, point host `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE` at your
key file, and set `OPEN_COMPLIANCE_RENDER_ORG_ID`):

| Variable | Required | Purpose |
|---|---|---|
| `OPEN_COMPLIANCE_RENDER_WORKSPACE` | Yes (enables Render) | Private Open Compliance workspace ID that owns this Render connector. |
| `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` | Yes | File holding at least 32 bytes used to seal stored Render tokens at rest. |
| `OPEN_COMPLIANCE_RENDER_TOKEN_FILE` | Yes | Regular server-side file (<= 4 KiB, no trailing symlink) holding the workspace-scoped Render API key. |
| `OPEN_COMPLIANCE_RENDER_ORG_ID` | Optional (paired) | Render organization ID for `render-org-audit-logs-active` (default when `orgId` is omitted on connect; requires `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE`). |
| `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE` | Optional (paired) | Regular server-side file (<= 4 KiB, no trailing symlink) holding the Scale/Enterprise read-only Organization Audit log API key. |

### 4. Connect, verify, schedule, and disconnect

1. **Connect (`POST /api/connectors/render/connect`)** — Supply optional `ownerId`, optional
   `plan` (`hobby`, `pro`, `scale`, `enterprise`, `unknown`), optional `orgId` (e.g.
   `{ "ownerId": "...", "plan": "...", "orgId": "org-..." }` when `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE`
   is configured), and optional rule `parameters` (raw credentials are never accepted in the request body). Open Compliance reads the workspace
   key from `OPEN_COMPLIANCE_RENDER_TOKEN_FILE` (and optional organization audit key from
   `OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE`), verifies them against Render, seals them at
   rest in `render_connections`, reconnects the connector inventory, and records `render_connected`.
2. **Verify (`POST /api/connectors/render/verify`)** — Re-verifies the sealed key(s) against
   Render and updates connector health to `verified`.
3. **Run now (`POST /api/connectors/render/runs`)** — Claims the run lease, collects all
   non-secret metadata and the latest HR roster without holding a database transaction, records
   all 29 checks with an offline-replayable receipt, and releases the lease.
4. **Schedule (`POST /api/connectors/render/schedule`)** — Enables periodic runs every 1–168
   hours in `render_check_schedules`.
5. **Disconnect (`POST /api/connectors/render/disconnect` or `POST /api/connectors/inventory/render/disconnect`)** — Deletes sealed tokens from
   `render_connections`, disables the schedule, marks the connector disconnected in
   `connector_inventory`, resets health to `not_configured`, and records `render_disconnected`.
   Revoke the API key(s) in the Render Dashboard afterwards (Render has no API revocation
   endpoint).

### 5. Plan gating (Hobby, Pro, Scale, Enterprise)

Because `GET /v1/owners/{ownerId}` does not return the workspace billing plan tier, operators may
declare `plan` when connecting. Every plan-gated capability evaluates to **Insufficient evidence**
with reason `out_of_licence` — **never** `failed` — when the required tier is absent or
unconfirmed:

- **Hobby:** Single-user workspace; workspace audit logs, multi-member roster rules, and
  cross-environment network isolation report `out_of_licence`.
- **Pro:** Unlocks multi-member team rosters, workspace audit logs (≥90 days), 7-day paid
  Postgres PITR, per-resource log-stream drop overrides, and cross-environment network isolation.
  Organization audit logs and web/static inbound IP rules remain `out_of_licence`.
- **Scale / Enterprise:** Unlocks organizations, organization audit logs (≥90 days), and
  workspace/environment/service inbound IP rules for web services and static sites.
- **Compute plans:** Free Postgres (no PITR/HA/autoscaling), sub-1-CPU / PG <13 / unconfirmed
  `custom` Postgres (no HA), legacy fixed-storage Postgres (no storage autoscaling), Free
  Key Value (in-memory only, no disk persistence), and Free services without disks all report
  `out_of_licence`.

## DigitalOcean setup

The DigitalOcean connector runs **32 automated, strictly read-only** security posture checks against the DigitalOcean REST API v2 (`https://api.digitalocean.com`) using a **custom-scoped Personal Access Token (`dop_v1_...`)**.

> **Security Warning — Never Use `api:read`, `secret:read`, or Spaces S3 Full Access**
>
> - **NEVER grant `api:read` ("Read Only" global alias)**: `api:read` automatically expands to every current and future read scope, including `secret:read` (which returns plaintext Secrets Manager secret values via `GET /v2/security/secrets/{secret}`) and `genai:read` (whose schema contains `secret_key`).
> - **NEVER grant**: `api:write`, `api:read`, `secret:read`, `database:view_credentials`, `kubernetes:access_cluster`, `partner_network_connect:view_credentials`, `spaces_key:create_credentials`, `function:admin`, `genai:read`, or Spaces S3 Full Access (`All: Buckets & Objects`).
> - **Prefer a least-privilege Custom Role over built-in `Resource Viewer`**: DigitalOcean's built-in `Resource Viewer` role includes `secret:read` on Secrets Manager. Create a dedicated read-only user with a Custom Role holding `tokens:read`, `tokens:create`, and only the exact `<resource>:read` permissions needed for the checks you run.
> - **No secret values are ever read or stored**: `digitalocean-app-platform-secrets-encrypted` inspects only `envs[].key`, `envs[].scope`, and `envs[].type` (`SECRET` vs `GENERAL`) and discards `envs[].value` during deserialization. `digitalocean-secrets-manager-rotation-hygiene` calls only `GET /v2/security/secrets` (`security:read`, metadata only) and never calls `GET /v2/security/secrets/{secret}`.

---

### Connect DigitalOcean step by step

The **Connect DigitalOcean** form asks for one value: **Read-only token**.

1. In the DigitalOcean Control Panel, switch to the team you want to read.
2. Open **Account** > **API**. On **Tokens**, under **Personal access tokens**, select **Generate New Token**. Enter a name, set an expiry and choose **Custom Scopes**. Your team role limits the available scopes.
3. Start with `account:read` and `firewall:read`, and add only the `…:read` scopes in [2. Custom Read-Only Token Scopes & Mandatory Companion Scopes](#2-custom-read-only-token-scopes--mandatory-companion-scopes). Never choose **Read Only** (`api:read`) or `secret:read`: they can read secret values.
4. Select **Generate Token** and copy the token (`dop_v1_…`) while it is visible. Scopes cannot be changed later.
5. In Open Compliance, open **Connectors** > **DigitalOcean**, choose **Connect DigitalOcean**, paste the token and choose **Save and connect**.
6. On the **DigitalOcean** page, choose **Connect DigitalOcean** once more. Then run the checks.

Connected looks like this: the **DigitalOcean** row on **Connectors** reads **Connected**. A check whose scope you did not grant reads insufficient evidence naming the scope.

### 1. Recommended Starting Scope (Least Permission, $0)

To verify your connection and run your first critical check (`digitalocean-firewall-no-open-admin-ports`), grant just two zero-companion scopes:

- `account:read` — verifies team identity on connect/verify (`GET /v2/account`).
- `firewall:read` — inspects all Cloud Firewalls for open SSH (22), RDP (3389), or all-ports rules (`GET /v2/firewalls`, $0 on all plans).

Runner-up single-scope check: add `security:read` (0 companions, $0 CSPM Free plan) for `digitalocean-cspm-no-critical-high-findings` and `digitalocean-cspm-recent-scan-completed`.

---

### 2. Custom Read-Only Token Scopes & Mandatory Companion Scopes

Create a Personal Access Token in the target DigitalOcean Team context:
**Control Panel -> Switch to target Team -> Account -> API -> Personal access tokens -> Generate New Token -> Custom Scopes** (clicking **Account -> API** opens **Applications & API** on the **Tokens** tab).

Token scopes cannot be edited after creation, and narrowing the creator's team role immediately revokes those permissions from existing tokens. Each team PAT accesses one team.

| Scope | Mandatory Companion Scopes | Purpose / Checks Enabled |
|---|---|---|
| `account:read` | None | Verifies connected team UUID, name, and status (`GET /v2/account`). |
| `firewall:read` | None | Reads Cloud Firewalls and inbound rules (`digitalocean-firewall-no-open-admin-ports`, `digitalocean-firewall-no-open-sensitive-ports`). |
| `security:read` | None | Reads CSPM scans, findings, settings, and Secrets Manager **metadata only** (`digitalocean-cspm-*`, `digitalocean-secrets-manager-rotation-hygiene`). Never grants plaintext secret values. |
| `certificate:read` | None | Reads TLS certificate state, DNS names, and expiry (`digitalocean-certificates-valid-and-not-expiring`, `digitalocean-cdn-custom-domain-tls`). |
| `cdn:read` | None | Reads Spaces CDN custom domains and certificate bindings (`digitalocean-cdn-custom-domain-tls`; 5 req/10s limit). |
| `ssh_key:read` | None | Reads team SSH public keys and fingerprints (`digitalocean-ssh-keys-strong-algorithms`, `digitalocean-ssh-keys-approved-inventory`; 10 GET req/60s limit). |
| `tag:read` | None | Reads resource tags across Droplets, Firewalls, Databases, DOKS, Volumes, and Snapshots. |
| `project:read` | None | Reads project IDs for production database scope matching (`digitalocean-database-high-availability`). |
| `actions:read`, `regions:read`, `sizes:read` | None for `sizes:read` itself | Mandatory companion scopes required by DigitalOcean whenever granting resource `:read` scopes below. |
| `spaces_key:read` | `spaces:read`, `regions:read`, `sizes:read`, `actions:read` | Reads Spaces key metadata and bucket grants (`digitalocean-spaces-keys-least-privilege`, `digitalocean-spaces-keys-rotated`). Never returns secret keys. |
| `droplet:read` | `regions:read`, `sizes:read`, `actions:read`, `image:read`, `snapshot:read` | Reads standard & GPU Droplets, backup policies, backups, and firewall attachments (`digitalocean-droplets-have-firewall`, `digitalocean-droplet-backups-enabled`, `digitalocean-monitoring-alert-policies-active`). |
| `block_storage:read` | `droplet:read`, `regions:read`, `sizes:read`, `actions:read`, `image:read`, `snapshot:read` | Reads Block Storage Volumes (`digitalocean-volume-snapshots-recent`). |
| `snapshot:read` | `image:read`, `droplet:read`, `regions:read`, `sizes:read`, `actions:read` | Reads volume snapshots (`GET /v2/snapshots?resource_type=volume`). |
| `vpc:read` | `regions:read`, `sizes:read`, `actions:read` | Reads VPC networks, VPC members, and DOKS `vpc_uuid` (`digitalocean-vpc-custom-isolation`, `digitalocean-doks-network-isolation-and-control-plane-firewall`). |
| `load_balancer:read` | `regions:read`, `sizes:read`, `actions:read`, `droplet:read`, `image:read`, `snapshot:read`, `tag:read`, `vpc:read` | Reads Load Balancer HTTPS/redirect and TLS cipher policy (`digitalocean-lb-https-and-redirect`, `digitalocean-lb-strong-tls-cipher-policy`). |
| `database:read` | `regions:read`, `sizes:read`, `actions:read` | Reads Managed Databases, options, Trusted Sources, TLS config, backups, and logsinks (`digitalocean-database-*`). Excludes `database:view_credentials`. |
| `kubernetes:read` | `regions:read`, `sizes:read`, `actions:read` | Reads DOKS clusters, options, HA/surge, CPF, and OIDC SSO (`digitalocean-doks-*`). Excludes `kubernetes:access_cluster`. |
| `app:read` | `regions:read`, `sizes:read`, `actions:read` | Reads App Platform domains, TLS, threat control, log destinations, and env var key/type metadata (`digitalocean-app-platform-*`, `digitalocean-log-export-configured`). |
| `monitoring:read` | `droplet:read`, `regions:read`, `sizes:read`, `actions:read`, `image:read`, `snapshot:read` | Reads classic Monitoring alert policies and OpenSearch log sinks (`digitalocean-monitoring-alert-policies-active`, `digitalocean-log-export-configured`). |
| `insights:read` *(optional)* | None | Reads Insights alert rules and OTLP/HTTP log-export destinations/policies where enabled on the team. Handled gracefully if 403/404. |
| `microvm:read` *(optional)* | None | Reads MicroVM access token expiration metadata (`digitalocean-microvm-tokens-expire`). Never returns token values. |

Missing a scope causes only the affected rule(s) to return `insufficient_evidence` (`missing_permission`) naming the exact missing read scope(s).

---

### 3. Environment Variables

The DigitalOcean connector requires private mode (`PUBLIC_DEMO=false`), the server encryption secret used to seal tokens at rest under HKDF purpose `open-compliance/digitalocean-token/v1`, and a server-managed PAT file (validated at startup as a readable regular file within 4 KiB; raw tokens are never accepted in HTTP request bodies).

- **With Docker Compose** (`deploy/compose/digitalocean.yaml` layered alongside `compose.encryption-secret.yaml`): set `OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE` on the **host** to the host-side PAT file path. Compose bind-mounts that file read-only into the container at `/run/secrets/digitalocean_api_token` and sets the container's `OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE` environment variable to `/run/secrets/digitalocean_api_token`.
- **Outside Docker Compose** (running the API binary directly): `OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE` is the filesystem path read directly by the API process.

```bash
OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE=<private-workspace-id>
OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE=/secure/open-compliance/encryption-secret
# Host path when using deploy/compose/digitalocean.yaml (mounted inside the container at
# /run/secrets/digitalocean_api_token), or direct path when running the API binary:
OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE=/secure/open-compliance/digitalocean-pat
```

---

### 4. Connect, Verify, Run, Schedule, and Disconnect Flow

1. **Connect (`POST /api/connectors/digitalocean/connect`)**: Submit `{ "plan": "standard", "parameters": { ... } }` (raw tokens are never accepted in the request body). The server reads the PAT from `OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE`, verifies it via `GET /v2/account`, seals it with AES-256-GCM (`Purpose::DigitaloceanToken`) bound to `(workspace_id, target_id)`, saves `digitalocean_connections`, marks inventory connected, records `HealthState::Configured`, and logs `digitalocean_connected`.
2. **Verify (`POST /api/connectors/digitalocean/verify`)**: Unseals the stored PAT, verifies it against `GET /v2/account` (refusing if the returned account/team `target_id` no longer matches the sealed target), refreshes target display metadata, and records `HealthState::Verified`.
3. **Run Now (`POST /api/connectors/digitalocean/runs`)**: Checks inventory connection state, acquires a fenced lease in `digitalocean_check_schedules`, runs all read-only DigitalOcean API v2 reads with no database transaction open, then opens a guarded transaction to record all 32 `CheckResult` records, connector health, offline-replayable `Receipt`, and `digitalocean_collected`.
4. **Schedule (`POST /api/connectors/digitalocean/schedule`)**: Configures recurring collection (`intervalHours` between `1` and `168`, `enabled: true|false`) and logs `digitalocean_schedule_configured`.
5. **Disconnect (`POST /api/connectors/digitalocean/disconnect` or `POST /api/connectors/inventory/digitalocean/disconnect`)**: Deletes the sealed PAT from `digitalocean_connections`, disables the schedule, marks `connector_inventory` disconnected (preserving all prior checks and receipts), records `HealthState::NotConfigured`, and logs `digitalocean_disconnected`. Also revoke the PAT in DigitalOcean **Account -> API -> Personal access tokens**.

---

### 5. Paid-Plan Gates (Always `insufficient_evidence`, Never `failed`)

Unsubscribed paid add-ons always evaluate to `insufficient_evidence` with `CoverageReason::OutOfLicence`:

- **CSPM Basic ($5/workload/month)**: Workload rules (Droplets, Managed Databases, DOKS) and suppressions. CSPM Free ($0/month) covers Standard rules (IAM configurations, Volumes, Load balancers, Firewalls, VPCs, DOCR repositories, access tokens, and domains); all CSPM scans are manual only.
- **DOKS HA Control Plane ($40/month/cluster)**: Surge upgrades ($0) fail if disabled, while absent paid HA returns `insufficient_evidence`.
- **DOKS Isolated Workers**: Isolated Worker Nodes require a paid VPC NAT Gateway (missing isolation when `requireIsolatedWorkers` is true returns `insufficient_evidence`). DOKS Control Plane Firewall and DOKS OIDC SSO are both free GA features ($0 on all DOKS clusters) and therefore evaluate to `failed` when disabled or unconfigured.
- **Managed Database High Availability**: Paid multi-node HA capacity (2+ nodes with standby connection for PostgreSQL, Standard MySQL, Valkey, and Caching; 3+ consensus/replica nodes for Advanced MySQL, MongoDB, Kafka, and OpenSearch). Under DigitalOcean's Oct/Nov 2026 plan rules, new Standard Edition PostgreSQL/MySQL clusters cannot add standby nodes (Advanced Edition required); Standard Edition PG/MySQL clusters and non-PG/MySQL clusters lacking paid multi-node HA return `insufficient_evidence`, whereas under-provisioned Advanced Edition clusters (`advanced_pg` with fewer than 2 nodes or no standby connection, or `advanced_mysql` with fewer than 3 nodes) evaluate to `failed`.
- **External Log Forwarding**: Insights log forwarding ($0.10/GB, blocked for HIPAA BAA teams) and paid DO-hosted Monitoring OpenSearch sinks (absence of paid log forwarding in `digitalocean-log-export-configured` returns `insufficient_evidence`). Managed Database Logsinks (`digitalocean-database-logsink-and-audit-logging`) are free GA ($0, not counted against outbound bandwidth) and therefore evaluate to `failed` when zero Logsinks are configured.
- **Secrets Manager & MicroVMs**: Optional usage-based Secrets Manager (0 secrets -> `insufficient_evidence`) and MicroVMs unavailable on free-trial accounts.

---

### 6. Manual-Only Team & Access Checks (Excluded from Automated Rules)

While DigitalOcean's REST API v2 exposes organization-level team list/create endpoints (`GET /v2/organizations/teams` and `POST /v2/organizations/team`), it exposes **0 endpoints** for team membership, RBAC roles, per-member 2FA/Secure Sign-In, OIDC SSO configuration, PAT inventory, or Team Security History. Keep these 6 checks as manual Control Panel evidence. The names below are suggested labels for that evidence, not tests in the catalogue:

1. `digitalocean-team-secure-sign-in-and-mfa` — Control Panel -> **Settings -> Team -> Secure sign-in & Team Members** (viewed as Team Owner; pair upstream IdP 2FA evidence for Google/GitHub sign-ins).
2. `digitalocean-team-sso-enforced` — Control Panel -> **Settings -> Team -> Single sign-on (OIDC) -> Edit SSO -> Secure Settings** ("Require sign-in via SSO only") and **Settings -> Team -> Single sign-on (OIDC) -> Show more -> View SSO Activity**.
3. `digitalocean-team-members-and-roles-reviewed` — Control Panel -> **Settings -> Team -> Team Members** and **Settings -> Role Access** (custom roles matrix).
4. `digitalocean-leavers-removed` — Team removal plus Droplet OS-level `~/.ssh/authorized_keys` revocation (removing a member from a team does NOT remove their SSH keys from existing Droplets) and Organization Security/Billing Contact Email cleanup.
5. `digitalocean-personal-access-tokens-reviewed` — Control Panel -> **Account -> API -> Personal access tokens** (PAT scopes, last-used status, expiry) and Authorized OAuth Applications.
6. `digitalocean-security-history-reviewed` — Control Panel -> **Settings -> Security -> Security History** (actor, IP, action, timestamp) and **My Account -> Activity**.

## MongoDB Atlas setup

Configure `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` before enabling the MongoDB Atlas connector. Open Compliance connects strictly through an **OAuth 2.0 Service Account** (MongoDB's recommended programmatic authentication method; legacy HTTP Digest API keys are not used) with the **`Organization Read Only` (`ORG_READ_ONLY`)** role only. It never requests write privileges, never accesses cluster data or Data Explorer, and seals the Service Account client secret at rest with a key derived specifically for `Purpose::MongodbAtlasSecret`.

### Connect MongoDB Atlas step by step

The **Connect MongoDB Atlas** form asks for **Organization ID**, **Service account client ID** and **Service account secret**.

1. Sign in to Atlas as an Organization Owner. **Organization ID:** open **Organization Settings** > **General Settings** and copy the 24-character ID.
2. Go to **Identity & Access** > **Applications** > **Add new** > **Service Account**. Name it `open-compliance-read-only`, enter a description and set **Client Secret Expiration**. Under **Organization Permissions**, select only **Organization Read Only**. Choose **Create**.
3. Copy the **Client ID** and **Client Secret**. Atlas shows the secret once.
4. If your organization requires an IP access list for the Admin API, add your Open Compliance server's outgoing IP address to the service account.
5. In Open Compliance, open **Connectors** > **MongoDB Atlas**, choose **Connect MongoDB Atlas**, fill the values and choose **Save and connect**.
6. On the **MongoDB Atlas** page, choose **Connect MongoDB Atlas** once more and enter the organization ID if it asks.

Connected looks like this: the **MongoDB Atlas** row on **Connectors** reads **Connected** and the checks show results.

### Create a read-only OAuth 2.0 Service Account

1. In MongoDB Atlas, sign in as an Organization Owner and open **Identity & Access -> Applications** for the target organization.
2. Select **Add new -> Service Account**, enter a name (for example `open-compliance-read-only`) and a description, set an appropriate secret expiration (Atlas supports 8 hours to 365 days), assign **only** the **`Organization Read Only` (`ORG_READ_ONLY`)** role, and select **Create**.
3. Copy the generated **Client ID** and **Client Secret** once (Atlas will not show the secret again).
4. If **Require IP Access List for the Atlas Administration API** (`apiAccessListRequired`) is enabled on the organization (recommended), select **Add Access List Entry** on the Service Account to add Open Compliance's outbound egress IP/CIDR. Token creation at `POST /api/oauth/token` succeeds from any IP, but Administration API v2 calls return HTTP 403 unless allowlisted.
5. Note the organization's 24-character **Organization ID** under **Organization Settings > General Settings**.

### Roles and why elevated write roles are excluded

| Atlas role (UI / API enum) | Access | Used by |
| --- | --- | --- |
| `Organization Read Only` (`ORG_READ_ONLY`) | Strictly read-only across org and all projects; zero cluster data access | **Recommended default:** covers all 24 strictly read-only tests plus Flex cluster restore job history (`mongodb-atlas-backup-restore-tested`), including org settings, org/project users, API keys, service accounts, Activity Feed events, Atlas Resource Policies, clusters, Flex clusters, `processArgs`, database users, X.509 certificates, IP access lists, KMS bindings, backups, private connectivity, alerts, and project settings |
| `Organization Member` (`ORG_MEMBER`) + `Project Read Only` (`GROUP_READ_ONLY`) | Narrower read-only alternative scoped to explicitly assigned projects | Single-project deployments that do not grant org-wide project visibility. Cannot read `/orgs/{orgId}/serviceAccounts` (requires `ORG_READ_ONLY`), causing Service Account checks to report `insufficient_evidence` (`missing_permission`) |

Open Compliance **deliberately excludes** controls whose Atlas Administration API v2 read endpoints require write-capable elevated roles (`Organization Owner` / `ORG_OWNER` or `Project Owner` / `GROUP_OWNER`). Evidence offered only through a write-capable path stays manual evidence:

- **Database auditing configuration** (`GET /groups/{groupId}/auditLog`, requires `Project Owner`) — upload manual audit configuration export.
- **Federated SSO / SAML / OIDC configuration** (`GET /orgs/{orgId}/federationSettings/*`, requires `Organization Owner`) — upload manual Federation Management Console evidence.
- **External log and event export integrations** (`GET /groups/{groupId}/logIntegrations`, `GET /orgs/{orgId}/logIntegrations`, requires `Project Owner` / `Organization Owner`) — upload manual log export and SIEM retention evidence.
- **Backup Compliance Policy** (`GET /groups/{groupId}/backupCompliancePolicy`, requires `Project Owner`) — upload manual Backup Compliance Policy evidence.
- **Dedicated `M10+` backup restore job history** (`GET /groups/{groupId}/clusters/{clusterName}/backup/restoreJobs`, requires `Project Backup Manager` / `GROUP_BACKUP_MANAGER`) — `mongodb-atlas-backup-restore-tested` evaluates Flex clusters under `ORG_READ_ONLY` and records `insufficient_evidence` with `missing_permission` naming `Project Backup Manager` on `M10+` clusters so operators upload manual DR restore test records instead of granting restore-capable credentials.

### Deployment environment variables

Add to `.env` (and mount the secret files read-only by UID 10001; with Docker Compose, layer `deploy/compose/mongodb-atlas.yaml` alongside `compose.encryption-secret.yaml`). `OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE` is required and validated at startup as a readable regular file within 4 KiB; raw client secrets are never accepted in HTTP request bodies, and `clientId` cannot contain `:` (RFC 7617 section 2):

```sh
OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE=default
OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE=/secure/open-compliance/encryption-secret
OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE=/secure/open-compliance/mongodb-atlas-client-secret
# Optional public ID defaults (can also be supplied on POST /api/connectors/mongodb-atlas/connect):
OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID=<24-char Atlas Organization ID>
OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID=<Service Account Client ID>
```

The connector refuses to start in public demo mode, without `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`, or without a readable regular `OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE`.

### Connect, verify, schedule, and disconnect

1. **Connect (`POST /api/connectors/mongodb-atlas/connect`):** Provide `orgId` and `clientId` (if not set in environment defaults) plus optional rule `parameters` — never a raw `clientSecret` in the request body. Open Compliance reads the client secret from `OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE`, exchanges the Service Account credentials at `POST https://cloud.mongodb.com/api/oauth/token` for a 1-hour Bearer token, verifies `GET /api/atlas/v2/orgs/{orgId}`, seals the secret bound to `(workspace_id, org_id)`, marks the connector connected in the inventory, and records `mongodb_atlas_connected`.
2. **Verify (`POST /api/connectors/mongodb-atlas/verify`):** Re-exchanges the sealed secret and checks `GET /api/atlas/v2/orgs/{orgId}` without holding a database transaction across network calls.
3. **Run now (`POST /api/connectors/mongodb-atlas/runs`) and Schedule (`POST /api/connectors/mongodb-atlas/schedule`):** Acquires an exclusive lease in `mongodb_atlas_check_schedules`, caches `GET /api/atlas/v2/orgs/{orgId}/settings` once per run (respecting Atlas's 10-cap / 5-per-60s bucket), reads the latest shared workspace HR roster (`hr_rosters`) for `mongodb-atlas-leavers-removed`, enumerates projects and clusters (`/clusters` + `/flexClusters` with per-resource `Accept: application/vnd.atlas.<yyyy-mm-dd>+json` headers), records all 25 check results and an offline-replayable receipt, and releases the lease.
4. **Disconnect (`POST /api/connectors/mongodb-atlas/disconnect` or `POST /api/connectors/inventory/mongodb_atlas/disconnect`):** Deletes the sealed connection row, disables the schedule, marks the inventory disconnected, resets health to `not_configured`, and records `mongodb_atlas_disconnected`. Earlier checks and receipts remain readable.

### Cluster tier gates (`M0` / Flex vs `M10+` Dedicated)

Atlas restricts several security features to `M10+` dedicated clusters. Open Compliance **never fails** a Free (`M0`) or Flex cluster for features unavailable on its tier; instead, it records `insufficient_evidence` with `out_of_licence`:

- **`processArgs` (TLS floor, custom ciphers, server-side JavaScript, `noTableScan`):** `M10+` dedicated only (`mongodb-atlas-tls-min-version-and-ciphers`, `mongodb-atlas-cluster-hardening-process-args`). Default TLS 1.2+ remains always on across all tiers.
- **CMK Encryption at Rest and KMS private networking:** `M10+` dedicated only (`mongodb-atlas-cmk-encryption-at-rest`, `mongodb-atlas-cmk-private-networking`). Default AES-256 volume encryption remains always on across all tiers.
- **Private Endpoints and VPC Peering:** `M10+` dedicated only (`mongodb-atlas-private-connectivity`).
- **Continuous Cloud Backups (PITR) and custom retention schedules:** `M10+` dedicated only (`mongodb-atlas-backup-pitr-and-retention`; on Atlas Infinite, continuous PITR always runs with an included 24-hour window, while cross-region snapshot copy is unsupported during public preview and yields `insufficient_evidence` with `out_of_licence`).
- **Cloud Backups (`mongodb-atlas-cloud-backups-enabled`):** Applies to `M10+` dedicated clusters (including Atlas Infinite's always-on 24-hour continuous backup window even when `backupEnabled` is `false` for Additional Backup Retention) and Flex clusters older than 24 hours; Free (`M0`) clusters without the optional paid backup add-on (private preview) yield `insufficient_evidence` (`out_of_licence`).

**Database user authentication (`mongodb-atlas-database-users-auth-method`):** Evaluated across **Free (`M0`), Flex, and `M10+` projects alike**, because Free and Flex clusters support passwordless `$external` authentication via X.509 Certificates and AWS IAM (only Workforce/Workload OIDC requires `M10+` dedicated clusters running MongoDB `7.0.11+`, while LDAP is password-based directory authentication requiring `M10+` and deprecated starting in MongoDB 8.0).

## Microsoft Intune setup

The Microsoft Intune connector reads one Microsoft Entra tenant's Intune-managed devices and device compliance policies through an app registration and records four checks: **Disk encryption on Intune managed devices**, **Anti-malware compliance policy on Intune Windows devices**, **Microsoft Defender protection state on Intune Windows devices**, and **Microsoft Defender Tamper Protection on Intune Windows devices**. It sends only Microsoft Graph v1.0 `GET` requests and writes nothing to the tenant. Like the Microsoft Entra ID connector it refuses to start in public demo mode. See [Microsoft Intune setup](microsoft-intune-setup.md) for the complete app-registration, test-settings, and troubleshooting guide.

### Connect Microsoft Intune step by step

The **Connect Microsoft Intune** form asks for **Tenant ID**, **Client ID**, and a **Client secret** (or a **Client certificate**). Use a tenant with an active Intune license and an account allowed to register apps (for example, Application Developer). You need a Global Administrator or Privileged Role Administrator to grant consent.

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **App registrations** > **New registration**. Name it `open-compliance-intune`, select **Single tenant only** for your tenant, and choose **Register**.
2. On **Overview**, copy **Application (client) ID** and **Directory (tenant) ID**.
3. Open **API permissions** > **Add a permission** > **Microsoft Graph** > **Application permissions**. Select both [Microsoft Intune permissions](#microsoft-intune-permissions) and choose **Add permissions**.
4. Choose **Grant admin consent for** your tenant.
5. Open **Certificates & secrets** > **Client secrets** > **New client secret** and copy the **Value** (shown once).
6. In Open Compliance, open **Connectors** > **Microsoft Intune**, choose **Connect Microsoft Intune**, fill the values and choose **Save and connect**.

Connected looks like this: the **Microsoft Intune** row on **Connectors** reads **Connected** and the four checks show results. Set each check's options under **Tests** > **Settings**.

### Microsoft Intune settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_INTUNE_WORKSPACE` | The workspace the checks are recorded in |
| `OPEN_COMPLIANCE_INTUNE_TENANT_ID` | The directory (tenant) ID, a GUID |
| `OPEN_COMPLIANCE_INTUNE_CLIENT_ID` | The app registration's application (client) ID, a GUID |
| `OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE` or `OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE` | Exactly one: a server-side file holding the client secret, or a PEM file with the RSA certificate and its private key. With Docker Compose, set it in `.env` to the host path and add `deploy/compose/intune.yaml` (client secret at `/run/secrets/intune_client_secret`) or `deploy/compose/intune-certificate.yaml` (certificate PEM at `/run/secrets/intune_client_certificate`). Read when a token is needed and never stored or logged |

With Docker Compose, add the settings above to `.env` beside `compose.yaml` (keeping the secret or certificate file outside the checkout, readable by UID 10001). `compose.yaml` forwards all five settings; add `-f deploy/compose/intune.yaml` for a client secret or `-f deploy/compose/intune-certificate.yaml` for a certificate PEM file so the file is mounted read-only as a Compose secret. Check the settings, then recreate the app (`check-deployment` reports `intune: configured`; `check-deployment --live` and **Setup check** name any missing setting or unreadable credential file without printing the secret or key):

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/intune.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/intune.yaml up -d
```

Replace `deploy/compose/intune.yaml` with `deploy/compose/intune-certificate.yaml` when authenticating with a client certificate.

### Microsoft Intune permissions

Grant tenant-wide admin consent for these Microsoft Graph **Application permissions** only:

| Permission | Used by |
| --- | --- |
| `DeviceManagementManagedDevices.Read.All` | Managed device inventory, encryption state, sync timestamps, and per-device Windows Defender protection state (`microsoft-intune.disk-encryption`, `microsoft-intune.antimalware-policy`, `microsoft-intune.defender-protection-state`, `microsoft-intune.defender-tamper-protection`) |
| `DeviceManagementConfiguration.Read.All` | Device compliance policies, per-device compliance statuses, and setting state summaries (`microsoft-intune.antimalware-policy`) |

Each test's decision parameters (`max_days_since_last_sync`, `included_owner_types`, `included_platforms`, `excluded_device_ids`, `selected_compliance_policy_ids`) are configured on that test's **Settings** page under **Tests** and start unset; while a required parameter is unset, the test records insufficient evidence naming the missing setting. Operators run checks on demand (`POST /api/connectors/intune/runs`), configure the 1–168 hour schedule (`POST /api/connectors/intune/schedule`), inspect recorded runs (`GET /api/connectors/intune`), and disconnect or reconnect via **Connectors**.

## Jamf Pro setup

The Jamf Pro connector reads one Jamf Pro 11.30.0+ server's managed Mac inventory through a read-only Jamf Pro API Client and records two checks: **FileVault enabled on managed Macs** and **Approved anti-malware or EDR installed on managed Macs**. It uses only the OAuth2 client-credentials token endpoint (`POST /api/v1/oauth/token`, introduced in Jamf Pro 11.12.0; API clients started in 10.49.0) and read-only Jamf Pro API computers-inventory `GET` requests (`GET /api/v4/computers-inventory`, introduced in Jamf Pro 11.30.0), with no fallback to deprecated endpoints, and writes nothing to Jamf Pro. Older servers that return HTTP `404` on either endpoint degrade connector health with a clear Jamf Pro 11.30.0+ version-requirement reason instead of marking credentials revoked. Like the other enterprise connectors it refuses to start in public demo mode. See [Jamf Pro setup](jamf-pro-setup.md) for the complete API Role, API Client, test-settings, and troubleshooting guide.

### Connect Jamf Pro step by step

The **Connect Jamf Pro** form asks for **Server address**, **API client ID** and **API client secret**. Jamf Pro 11.30 or later is needed.

1. **Server address:** the address you open Jamf Pro at, such as `https://example.jamfcloud.com`.
2. In Jamf Pro, go to **Settings** > **System** > **API Roles and Clients**.
3. On **API Roles**, choose **New**, name it `Open Compliance read-only`, add only the privilege **Read Computers**, and save.
4. On **API Clients**, choose **New**, name it `Open Compliance`, select that role, set **Access Token Lifetime** in seconds and choose **Save**. Choose **Edit** > **Enable API Client** > **Save**.
5. Choose **Generate Client Secret** > **Create Secret**. Copy the **Client ID** and the **Client Secret** (shown only once).
6. In Open Compliance, open **Connectors** > **Jamf Pro**, choose **Connect Jamf Pro**, fill the values and choose **Save and connect**.

Connected looks like this: the **Jamf Pro** row on **Connectors** reads **Connected** and the two checks show results.

### Jamf Pro settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE` | The workspace the checks are recorded in |
| `OPEN_COMPLIANCE_JAMF_PRO_URL` | The Jamf Pro server `https://` origin (for example `https://example.jamfcloud.com`) |
| `OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID` | The Jamf Pro API Client ID |
| `OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE` | A server-side file holding the API Client secret. With Docker Compose, set it in `.env` to the host path and add `deploy/compose/jamf-pro.yaml` (client secret at `/run/secrets/jamf_pro_client_secret`). Read when a token is needed and never stored or logged |

With Docker Compose, add the settings above to `.env` beside `compose.yaml` (keeping the secret file outside the checkout, readable by UID 10001). `compose.yaml` forwards all four settings, and `deploy/compose/jamf-pro.yaml` mounts the client secret file read-only as a Compose secret. Check the settings, then recreate the app (`check-deployment` reports `jamfPro: configured`; `check-deployment --live` and **Setup check** name any missing setting or unreadable secret file without printing the secret):

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/jamf-pro.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/jamf-pro.yaml up -d
```

### Jamf Pro privileges

Create a dedicated Jamf Pro **API Role** with only **`Read Computers`** and assign it to the **API Client** (API roles and clients started in Jamf Pro 10.49.0; this connector requires Jamf Pro 11.30.0 or later for `POST /api/v1/oauth/token` and `GET /api/v4/computers-inventory`). No create, update, delete, or MDM command privilege is requested. Adding or removing an API role on an existing API Client does not take effect until you rotate the client secret and update the secret file on disk; adding or removing a privilege within an existing API role takes effect immediately for newly issued tokens without rotating the client secret.

Each test's decision parameters (`max_days_since_inventory_report`, `excluded_computer_group_ids`, `approved_antimalware_applications`) are configured on that test's **Settings** page under **Tests** and start unset; while a required parameter is unset, the test records insufficient evidence naming the missing setting. Operators run checks on demand (`POST /api/connectors/jamf-pro/runs`), configure the 1–168 hour schedule (`POST /api/connectors/jamf-pro/schedule`), inspect recorded runs (`GET /api/connectors/jamf-pro`), and disconnect or reconnect via **Connectors**.

## Kandji (Iru) setup

The Kandji (Iru Endpoint Management) connector reads managed device inventory (`GET /api/v1/prism/device_information`) and macOS FileVault status (`GET /api/v1/prism/filevault`) from one Kandji (Iru) tenant through a read-only Bearer API token, records the shared managed device roster for endpoint EDR checks, and evaluates **FileVault disk encryption enabled on managed Macs** (`kandji.filevault-enabled@1`). It issues strictly HTTP `GET` requests with redirects disabled, writes nothing to Kandji (Iru), and never requests FileVault recovery keys, bypass codes, or recovery passwords. Like the other enterprise connectors it refuses to start in public demo mode. See [Kandji (Iru) setup](kandji-setup.md) for the complete token permission, service-admin, Prism enablement, test-settings, and troubleshooting guide.

### Connect Kandji (Iru) step by step

The **Connect Kandji (Iru)** form asks for **API address** and **API token**.

1. Sign in to Kandji (Iru) as a dedicated service admin: deleting an admin deletes their tokens.
2. Go to **Settings** > **Access**. Under **API Token**, choose **Add API Token** for the first token or **Add Token** for another.
3. Name it `Open Compliance`, enter a description and choose **Create**. Choose **Copy Token** while the token is visible (shown once).
4. Choose **Next**, then **Configure** in **Manage API Permissions**. Grant only the Prism read permissions for **Device information** and **FileVault**. Never grant recovery key, bypass code or write permissions. Choose **Save**. Copy **Your organization's API URL**, such as `https://example.api.kandji.io`. It appears after you create the first token.
5. In Open Compliance, open **Connectors** > **Kandji (Iru)**, choose **Connect Kandji (Iru)**, fill both values and choose **Save and connect**.

Connected looks like this: the **Kandji (Iru)** row on **Connectors** reads **Connected** and its checks show results. If the reads answer `404`, ask Kandji support to turn on API access.

### Kandji (Iru) settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_KANDJI_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_KANDJI_URL` | Official tenant API origin (`https://{subdomain}.api.{,eu.}{kandji.io,iru.com}`), with no path or port |
| `OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE` | Path to the regular file holding the read-only Bearer API token (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all three variables and `deploy/compose/kandji.yaml` mounts the token file read-only at `/run/secrets/kandji_api_token`. Create the token under a dedicated service admin account (deleting the creator deletes their tokens), grant only read-only `Device information` and `FileVault` (Prism read-only `GET`) permissions — **never** `Device FileVault recovery key`, `Device bypass code`, `Device recovery password`, or any write permission — and confirm API / Prism enablement with your Customer Success Manager if Prism endpoints return HTTP `404`. Kandji (Iru) enforces 10,000 requests/hour per tenant shared across all tokens. Configure `max_days_since_last_checkin` and optional `excluded_blueprint_ids` under **Tests** > **Settings**; operators run checks on demand (`POST /api/connectors/kandji/runs`), configure the 1–168 hour schedule (`POST /api/connectors/kandji/schedule`), inspect recorded runs (`GET /api/connectors/kandji`), and disconnect or reconnect via **Connectors**.

## Fleet setup

The Fleet connector reads every host from one Fleet server (`GET /api/v1/fleet/hosts`, self-hosted or Fleet-hosted) through the Bearer API token of a read-only API-only user, records the shared managed device roster for endpoint EDR checks, and evaluates **Disk encryption enabled on computers in Fleet** (`fleet.disk-encryption-enabled@1`): FileVault on Macs, BitLocker on Windows, and LUKS on Linux, as Fleet reports them in `disk_encryption_enabled`. It issues strictly HTTP `GET` requests with redirects disabled, writes nothing to Fleet, and never requests disk encryption keys or recovery lock passwords. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Fleet** > **Connect** in the app, or with the settings below.

### Connect Fleet step by step

The **Connect Fleet** form asks for **Server address**, an optional **Team ID**, and **API token**.

1. **Server address:** the address you open Fleet at, such as `https://fleet.example.com`.
2. As an admin, create an **API-only** user with the **Observer** role. For global access only, use `fleetctl`:

   ```sh
   fleetctl user create --name "Open Compliance" --email open-compliance@example.com \
     --api-only --global-role observer
   ```

   It prints the user's API token. In the Fleet UI you can also add the user under **Settings** > **Users**.
3. **Team ID** (optional): for one fleet (a team in Fleet 4), use Fleet Premium and assign **Observer** only on that fleet instead of using the global command. For Fleet 4, enter the numeric team ID. For Fleet 5, leave this field empty and scope access through the user’s role. The connector sends `team_id` when filled, while Fleet 5 documents `fleet_id`. Without a filter, the connector reads all hosts visible to the user.
4. In Open Compliance, open **Connectors** > **Fleet**, choose **Connect Fleet**, fill the values and choose **Save and connect**.

Connected looks like this: the **Fleet** row on **Connectors** reads **Connected** and the disk encryption check shows results.

### Fleet settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_FLEET_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_FLEET_URL` | The `https://` address of the Fleet server, such as `https://fleet.example.com`, with no path |
| `OPEN_COMPLIANCE_FLEET_TEAM_ID` | Optional. A Fleet team ID; the check then reads only that team's hosts. Unset reads every host |
| `OPEN_COMPLIANCE_FLEET_API_TOKEN_FILE` | Path to the regular file holding the API-only user's token (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/fleet.yaml` mounts the token file read-only at `/run/secrets/fleet_api_token`. Create a dedicated API-only user with the **Observer** role, globally or on the one team the connection reads (in Fleet under **Settings** > **Users**, or `fleetctl user create --api-only --global-role observer`); its token does not expire. Under **Tests** > **Settings**, set **Last seen window** (`max_days_since_last_seen`): until it is set the check records insufficient evidence. **Excluded platforms** (`macos`, `windows`, `linux`) leaves a whole platform out, for example Linux servers whose disks a cloud provider encrypts. Phones, tablets, and Chromebooks are out of scope because Fleet reports no disk encryption for them. When a computer is enrolled twice, only its most recently seen host record counts. Operators run checks on demand (`POST /api/connectors/fleet/runs`), configure the 1–168 hour schedule (`POST /api/connectors/fleet/schedule`), inspect recorded runs (`GET /api/connectors/fleet`), and disconnect or reconnect via **Connectors**.

## SentinelOne setup

The SentinelOne connector reads every agent from one SentinelOne Management Console (`GET /web/api/v2.1/agents`) through the API token of a read-only service user, and evaluates **SentinelOne agents protect and are not disabled** (`sentinelone.agent-protection-enabled@1`): every installed agent must run with its threat policy in Protect mode, must not be disabled, and must have been active within the operator's window. It issues strictly HTTP `GET` requests with redirects disabled, writes nothing to SentinelOne, and never requests passphrases, threat files or remote actions. Decommissioned and uninstalled agents are left out. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **SentinelOne** > **Connect** in the app, or with the settings below.

### Connect SentinelOne step by step

The **Connect SentinelOne** form asks for **Console address** and **API token**.

1. **Console address:** the address you open the Management Console at, such as `https://usea1-example.sentinelone.net`, without a path.
2. In the console, go to **Settings** > **Users** > **Service Users** > **Create Service User**. Give it the **Viewer** role on the account (or on the one site to read) and choose an expiry date.
3. Copy the API token shown.
4. In Open Compliance, open **Connectors** > **SentinelOne**, choose **Connect SentinelOne**, fill both values and choose **Save and connect**.

Replace the token before its expiry date. Connected looks like this: the **SentinelOne** row on **Connectors** reads **Connected** and the agent protection check shows results.

### SentinelOne settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_SENTINELONE_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_SENTINELONE_URL` | The `https://` address of the Management Console, such as `https://usea1-example.sentinelone.net`, with no path |
| `OPEN_COMPLIANCE_SENTINELONE_API_TOKEN_FILE` | Path to the regular file holding the service user's API token (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all three variables and `deploy/compose/sentinelone.yaml` mounts the token file read-only at `/run/secrets/sentinelone_api_token`. Create a dedicated service user with the **Viewer** role on the account or the one site the connection reads (in the console under **Settings** > **Users** > **Service Users**) and copy its API token when it is shown; the token expires on the date chosen there, so replace the file before then. Under **Tests** > **Settings**, set **Last active window** (`max_days_since_last_active`): until it is set the check records insufficient evidence. **Excluded machine types** (for example `kubernetes node`) leaves a whole machine type out. An agent that is disabled or runs in Detect mode fails the check; an agent that was not active within the window, or that reports a state the check does not recognize, keeps the result at insufficient evidence rather than passing.

## Tailscale setup

The Tailscale connector reads every device of one tailnet (`GET /api/v2/tailnet/{tailnet}/devices` on `api.tailscale.com`) with a read-only OAuth client, and evaluates **Tailscale user devices keep key expiry on** (`tailscale.device-key-expiry-enabled@1`): every authorized device a person signed in must keep key expiry on, so its owner signs in again through the identity provider when the node key expires. Each run exchanges the OAuth client ID and secret for a short-lived access token (`POST /api/v2/oauth/token`); every other request is an HTTP `GET`, redirects are disabled, and nothing is written to the tailnet. It never reads keys or the policy file. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Tailscale** > **Connect** in the app, or with the settings below.

### Connect Tailscale step by step

The **Connect Tailscale** form asks for **Tailnet ID**, **OAuth client ID** and **OAuth client secret**.

1. **Tailnet ID:** in the Tailscale admin console, open **Settings** > **General** and copy **Tailnet ID**. Avoid the display name and the older **Legacy ID**.
2. As an **Owner**, **Admin** or **IT admin**, go to **Settings** > **Trust credentials** and choose **Credential** > **OAuth**.
3. Select only **Devices: Core** with **Read**, then choose **Generate credential**.
4. Copy the **Client ID** and **Client secret**. The secret is shown once.
5. In Open Compliance, open **Connectors** > **Tailscale**, choose **Connect Tailscale**, fill the values and choose **Save and connect**.

Connected looks like this: the **Tailscale** row on **Connectors** reads **Connected** and the key expiry check shows results.

### Tailscale settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_TAILSCALE_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_TAILSCALE_TAILNET` | The **Tailnet ID** shown under **Settings** > **General** in the Tailscale admin console |
| `OPEN_COMPLIANCE_TAILSCALE_CLIENT_ID` | The OAuth client ID |
| `OPEN_COMPLIANCE_TAILSCALE_CLIENT_SECRET_FILE` | Path to the regular file holding the OAuth client secret (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/tailscale.yaml` mounts the secret file read-only at `/run/secrets/tailscale_client_secret`. In the Tailscale admin console, create an OAuth credential under **Settings** > **Trust credentials** (**Credential** > **OAuth**) with only the **Devices: Core, Read** scope (`devices:core:read`); the secret is shown once and does not expire. Tagged devices, devices shared in from another tailnet and devices waiting for approval are out of scope: a tagged device's identity is its tag, and Tailscale turns key expiry off for it. Under **Tests** > **Settings**, **Excluded operating systems** (for example `linux`) leaves a whole operating system out. A device with key expiry turned off fails the check; a device that does not report the setting keeps the result at insufficient evidence rather than passing.

## Auth0 setup

The Auth0 connector reads the multi-factor authentication settings of one Auth0 tenant with a read-only machine-to-machine application, and evaluates **Auth0 tenant always requires multi-factor authentication** (`auth0.mfa-required@1`): the tenant policy must be **Always** and at least one second factor other than email and recovery codes must be enabled. Each run exchanges the application's client ID and secret for a short-lived Management API access token (`POST /oauth/token`), then sends `GET /api/v2/guardian/policies` and `GET /api/v2/guardian/factors`. Redirects are disabled and nothing is written to the tenant. It never reads users, enrollments or signing keys. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Auth0** > **Connect** in the app, or with the settings below.

### Connect Auth0 step by step

The **Connect Auth0** form asks for **Tenant domain**, **Client ID** and **Client secret**.

1. In the Auth0 dashboard, go to **Applications** > **Applications** > **Create Application**.
2. Name it `Open Compliance`, choose **Machine to Machine Applications** and choose **Create**.
3. Pick **Auth0 Management API**, tick only `read:mfa_policies` and `read:guardian_factors`, and choose **Authorize**.
4. On the application's [Settings tab](https://auth0.com/docs/get-started/applications/application-settings), copy **Domain** and **Client ID**. Check **Reveal Client Secret** and copy **Client Secret**. Use the tenant's own domain, such as `example.eu.auth0.com`.
5. In Open Compliance, open **Connectors** > **Auth0**, choose **Connect Auth0**, fill the values and choose **Save and connect**.

Connected looks like this: the **Auth0** row on **Connectors** reads **Connected** and the MFA check shows a result.

### Auth0 settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_AUTH0_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_AUTH0_DOMAIN` | The tenant's own Auth0 domain, such as `example.eu.auth0.com`, with no `https://` and no path. Use the tenant domain because the connector also builds the Management API audience from this value |
| `OPEN_COMPLIANCE_AUTH0_CLIENT_ID` | The client ID of the machine-to-machine application |
| `OPEN_COMPLIANCE_AUTH0_CLIENT_SECRET_FILE` | Path to the regular file holding the application's client secret (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/auth0.yaml` mounts the secret file read-only at `/run/secrets/auth0_client_secret`. In the Auth0 dashboard, create a **Machine to Machine** application under **Applications**, authorize it for the **Auth0 Management API**, and grant only `read:mfa_policies` and `read:guardian_factors`. The check fails when the policy is **Never** or **Adaptive** (Adaptive asks for a second factor only on sign-ins Auth0 rates as risky), and when the policy is Always but only email or recovery codes are enabled. It does not read Actions: a tenant that asks for a second factor only from a post-login Action fails this check, and a reviewer can record that as an exception on the check. A policy value the check does not recognize, a missing scope or a failed read keeps the result at insufficient evidence rather than passing.

## Personio setup

The Personio connector reads the people of one Personio account with a read-only API credential, and evaluates **Personio people roster is complete** (`personio.roster-complete@1`): every active person must have an email recorded, no person may have an unspecified status, and the listing must have been read in full. Each run exchanges the credential's client ID and secret for a short-lived access token (`POST https://api.personio.de/v2/auth/token`), then reads every page of `GET /v2/persons`. Redirects are disabled and nothing is written to Personio. It keeps only each person's ID, email, status, employment dates and supervisor ID: never names, salaries, absences, documents or custom attributes. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Personio** > **Connect** in the app, or with the settings below.

### Connect Personio step by step

The **Connect Personio** form asks for **Client ID** and **Client secret**.

1. You need **Core Pro** and edit rights for **Marketplace Integration and API**. Go to [Marketplace > Connected Integrations > Create custom integration](https://support.personio.de/hc/en-us/articles/4404623630993-Generate-and-manage-API-credentials) and name it `Open Compliance`.
2. Under **Access rights**, select **Read** only for **Employees**. In **Readable employee attributes**, look for the English attributes corresponding to these API fields:
   - [Persons](https://developer.personio.de/reference/get_v2-persons) — person ID (`id`), work email (`email`) and person status (`status`). The documented scope is `personio:persons:read`.
   - [Latest employment](https://developer.personio.de/reference/get_v2-persons-person-id-employments) — employment status (`status`), start and end dates (`employment_start_date`, `employment_end_date`), termination date (`termination.termination_date`, used if the end date is missing) and supervisor ID (`supervisor.id`). Personio does not document a scope for this endpoint.
3. Copy the **Client ID** and **API secret**. Enter the API secret in **Client secret**.
4. In Open Compliance, open **Connectors** > **Personio**, choose **Connect Personio**, fill both values and choose **Save and connect**.

Connected looks like this: the **Personio** row on **Connectors** reads **Connected**, and the roster check shows a result. The roster then feeds the leaver checks of other connectors.

### Personio settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_PERSONIO_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_PERSONIO_CLIENT_ID` | The client ID of the API credential |
| `OPEN_COMPLIANCE_PERSONIO_CLIENT_SECRET_FILE` | Path to the regular file holding the credential's client secret (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all three variables and `deploy/compose/personio.yaml` mounts the secret file read-only at `/run/secrets/personio_client_secret`. Use the [custom integration and readable attributes above](#connect-personio-step-by-step). People whose status is inactive are counted and left out of scope. A status the check does not recognize, a missing scope, a listing that stopped before its last page or a failed read keeps the result at insufficient evidence rather than passing.

Each run also reads the latest employment of every person (`GET /v2/persons/{id}/employments`, one request per person) for its status, start date, end date and supervisor, and publishes the people roster that the leaver and account-linking tests of other connectors read, as BambooHR, Deel and Rippling do. A person Personio calls inactive is a leaver; an active person is active, also while on leave; a person with no status of their own takes the status of their latest employment (onboarding counts as not started). Where the two disagree in a way the connector cannot settle, the person is neither active nor a leaver. The employments are read six requests at a time inside the run's three-minute budget, so a very large account may need more than one run's time; the roster is then not published. When any employment cannot be read, no roster is published for that run and those tests record insufficient evidence instead of deciding on part of the people. When more than one HR system is connected, their rosters are combined and people whose records disagree are reported, not guessed.

## CrowdStrike Falcon setup

The CrowdStrike Falcon connector connects to one Falcon tenant through a read-only OAuth2 API client and runs six read-only checks:

- **CrowdStrike Falcon sensor coverage of managed computers** (`crowdstrike-falcon-sensor-coverage@1`) — joins Falcon hosts against the workspace's composed fleet device roster.
- **CrowdStrike Falcon alerts triaged within SLA** (`crowdstrike-falcon-alerts-triaged@1`, `ISM-1228`) — checks that currently open (`status != 'closed'`) Falcon alerts at or above the operator's minimum severity do not remain untriaged (`new`, `in_progress`, or `reopened`) beyond operator per-severity triage SLAs.
- **CrowdStrike Falcon Discover asset discovery active** (`crowdstrike-falcon-discover-asset-discovery@1`, `ISM-1807`) — checks that Falcon Discover is actively discovering managed and unmanaged assets within the discovery cadence (default 14 days) and optionally verifies completed recurring scheduled Falcon Network Scan runs.
- **CrowdStrike Falcon EDR telemetry coverage across workstations and servers** (`crowdstrike-falcon-edr-telemetry-coverage@1`, starter controls only — no direct framework mappings) — checks healthy, non-RFM Falcon sensor telemetry across enrolled workstations, internet-facing servers, and non-internet-facing servers alongside self-attested Falcon Insight XDR entitlement (with optional MDM workstation reconciliation).
- **CrowdStrike Falcon sensor uninstall and maintenance protection enabled** (`crowdstrike-falcon-sensor-uninstall-protection@1`, starter controls only — no direct framework mappings) — verifies that every in-scope active Falcon host (excluding mobile and pod sensors) enforces an applied, non-exempt, enabled sensor update policy with `uninstall_protection = ENABLED`.
- **CrowdStrike Falcon Spotlight vulnerability scanner active** (`crowdstrike-falcon-spotlight-scanner-active@1`, `ISM-1808`, `CC7.1`, `A.8.8`, `CIR-6.10.1`, `RTS-1774-ART-10`, `RTS-1774-ART-34`) — verifies continuous Falcon Spotlight vulnerability assessment across active Falcon hosts within the evaluation-age window.

It calls only read endpoints (`POST /oauth2/token`, `GET /devices/combined/devices/v1`, `GET /alerts/queries/alerts/v2`, `POST /alerts/entities/alerts/v2` [read-only entity hydration], `GET /discover/combined/hosts/v1`, `GET /netscan/queries/scans/v1`, `GET /netscan/entities/scans/v1`, `GET /netscan/queries/scan-runs/v1`, `GET /netscan/entities/scan-runs/v1`, `GET /policy/combined/sensor-update/v2`, and `GET /spotlight/combined/vulnerabilities/v1`) and writes nothing to CrowdStrike. The connector is unavailable in public demo mode.

### Connect CrowdStrike Falcon step by step

The **Connect CrowdStrike Falcon** form asks for **API address**, **Client ID** and **Client secret**.

1. **API address:** the API host of your Falcon cloud: `https://api.crowdstrike.com` (US-1), `https://api.us-2.crowdstrike.com` (US-2), `https://api.eu-1.crowdstrike.com` (EU-1) or `https://api.laggar.gcw.crowdstrike.com` (US-GOV-1).
2. In the Falcon console, go to **Support and resources** > **API clients and keys** > **Create API client**.
3. Name it `open-compliance-read-only` and tick only the **Read** scopes in [Create the API client](#create-the-api-client). Never tick a **Write** scope. Choose **Create**.
4. Copy the **Client ID** and **Secret** (shown once).
5. In Open Compliance, open **Connectors** > **CrowdStrike Falcon**, choose **Connect CrowdStrike Falcon**, fill the values and choose **Save and connect**.

Connected looks like this: the **CrowdStrike Falcon** row on **Connectors** reads **Connected** and the checks show results.

### Create the API client

1. In the CrowdStrike Falcon console, go to **Support and resources** > **API Clients and Keys** and choose **Create API client**.
2. Give the client a name such as `open-compliance-read-only` and grant only the following read scopes:

   | Scope | Required by | What it lets the connector read |
   | --- | --- | --- |
   | `Hosts: READ` | Sensor coverage, EDR telemetry coverage, Sensor uninstall protection, Spotlight scanner active | Lists every host in the Falcon tenant with its `device_id`, `serial_number`, `hostname`, `platform_name`, `os_version`, `agent_version`, `last_seen`, `status`, `reduced_functionality_mode`, `product_type_desc`, `internet_exposure`, `groups`, `tags`, and `device_policies.sensor_update` (`GET /devices/combined/devices/v1`). |
   | `Alerts: READ` | Alerts triaged | Queries non-closed alert IDs (`GET /alerts/queries/alerts/v2?filter=status:!'closed'`, clamping page 2+ `limit` to stay within `offset + limit <= 10,000`) and hydrates allowlisted alert metadata (`composite_id`, `severity`, `severity_name`, `status`, `product`, `tactic`, `technique`, `agent_id`, `device`, `created_timestamp`, `updated_timestamp`) via `POST /alerts/entities/alerts/v2` (never deserializes raw command lines or process arguments). |
   | `Assets: READ` | Discover asset discovery | Lists Falcon Discover hosts (`id`, `entity_type`, `last_seen_timestamp`, `first_discoverer_aid`, `last_discoverer_aid`) via `GET /discover/combined/hosts/v1` with the required FQL `filter` (`entity_type:['managed','unmanaged','unsupported']`). |
   | `Network scanning: READ` *(optional)* | Discover asset discovery (only when `require_network_scans = true`) | Lists Falcon Network Scan `nvaapi.Scan` schedules (`frequency`, `type`, `scheduling`, `next_run_timestamp`) and `nvaapi.ScanRun` runs (`status` including `done`, `trigger_type`, `start_timestamp`, `end_timestamp`) via `GET /netscan/queries/scans/v1`, `GET /netscan/entities/scans/v1`, `GET /netscan/queries/scan-runs/v1`, and `GET /netscan/entities/scan-runs/v1` (never deserializes scan credentials). |
   | `Sensor update policies: READ` | Sensor uninstall protection | Lists sensor update policies (`id`, `name`, `platform_name`, `enabled`, `settings.build`, `settings.uninstall_protection`) via `GET /policy/combined/sensor-update/v2` (never reads or stores maintenance tokens). |
   | `Vulnerabilities: READ` | Spotlight scanner active | Queries Falcon Spotlight active (`open`, `reopen`) vulnerabilities and a bounded single-page newest-first `closed` probe (`limit=100`, `sort=updated_timestamp.desc`) with only the `host_info` facet (`GET /spotlight/combined/vulnerabilities/v1`; never sends `facet=cve` or queries `status:'expired'`), storing a compact per-host summary. |

   Never grant any `WRITE` scope (such as `Hosts: WRITE`, `Alerts: WRITE`, `Sensor update policies: WRITE`, or `Real time response`). Maintenance token endpoints (`/policy/combined/reveal-uninstall-token/v1`) are never called.
3. Choose **Create**. Copy the **Client ID**, the **Secret** (shown once), and the **Base URL** for your Falcon cloud.

Each run exchanges the client ID and client secret for a short-lived OAuth2 bearer token (30-minute token lifetime). Tokens stay in memory for that run only. Neither the client secret nor the bearer token is stored in PostgreSQL, written to logs, returned in HTTP responses, or recorded in receipts or checks.

### Connect the server

Store only the client secret in a file on the server readable by the app container's UID 10001 (mode `0400` or `0600`) and mount it read-only. The file is read fresh at the start of each run, so rotating the secret by replacing the file needs no restart.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE` | The workspace that owns the connector (never `demo`). |
| `OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL` | One of the official CrowdStrike Falcon HTTPS cloud origins, with no path: `https://api.crowdstrike.com` (`us-1`), `https://api.us-2.crowdstrike.com` (`us-2`), `https://api.eu-1.crowdstrike.com` (`eu-1`), or `https://api.laggar.gcw.crowdstrike.com` (`us-gov-1`). |
| `OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID` | The Falcon API client ID. |
| `OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE` | The container path of the file holding the Falcon API client secret. With Docker Compose and `deploy/compose/crowdstrike-falcon.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/crowdstrike_falcon_client_secret`. |

An operator starts a manual run with `POST /api/connectors/crowdstrike-falcon/runs` and saves a recurring schedule of 1 to 168 hours with `POST /api/connectors/crowdstrike-falcon/schedule`. Nothing runs on a schedule until an operator enables it. Disconnecting `crowdstrike_falcon` in the connector inventory (`POST /api/connectors/inventory/crowdstrike_falcon/disconnect`) stops manual and scheduled runs immediately while preserving all historical runs, checks, and receipts; `POST /api/connectors/inventory/crowdstrike_falcon/reconnect` allows runs again.

### Device roster prerequisite and test settings

This connector reads no device management system directly. For `crowdstrike-falcon-sensor-coverage@1` (and optional MDM reconciliation in `crowdstrike-falcon-edr-telemetry-coverage@1`), each run reads the composed fleet device roster across every active (non-disconnected) device connector that has recorded a roster for the workspace (Rippling, Microsoft Intune, Jamf Pro, Kandji (Iru), and JumpCloud MDM; see [Rippling setup](#rippling-setup), [Microsoft Intune setup](microsoft-intune-setup.md), [Jamf Pro setup](jamf-pro-setup.md), [Kandji (Iru) setup](kandji-setup.md), and [JumpCloud setup](#jumpcloud-setup)), deduplicating dual-enrolled computers across providers by normalized serial number or Entra device ID while never merging keys repeated within one provider across providers. Without any active recorded roster, or when any active contributing connector's latest roster is incomplete (for example, an incomplete Kandji (Iru) run marks its row incomplete while retaining its prior stored `devices` array in PostgreSQL, and the composed fleet roster fails closed), `crowdstrike-falcon-sensor-coverage@1` records `insufficient_evidence` naming the incomplete connector(s) and active connectors. Disconnecting a device connector removes its `device_rosters` row so it contributes again only after completing a new run after reconnect.

Managed computers (`macos`, `windows`, `linux`) are matched against deduplicated Falcon hosts by normalized serial number first, falling back to exact normalized hostname when no serial match exists. Non-computer mobile and ChromeOS devices are out of scope; computers with an unknown platform or ambiguous matches stay undecided (`insufficient_evidence`).

Configure each check's parameters on its **Settings** page under **Tests**:

- **`crowdstrike-falcon-sensor-coverage@1`** (all three start unset because CrowdStrike states no default thresholds):

| Setting | Parameter name | Meaning | Default |
| --- | --- | --- | --- |
| Last-seen window | `maxDaysSinceLastSeen` (`max_days_since_last_seen`) | Longest whole days since a Falcon host's `last_seen` timestamp for its sensor to count as reporting. | None (unset until an operator sets it) |
| Computers without a serial number allowed | `maxComputersWithoutSerial` (`max_computers_without_serial`) | Maximum number of managed computers lacking a serial number before the join stays undecided (`0` allows none; non-negative integer count). | None (unset until an operator sets it) |
| Excluded serial numbers | `excludedSerialNumbers` (`excluded_serial_numbers`) | Serial numbers of managed computers approved as out of scope or exempt. | None (unset until an operator sets it or confirms none) |

- **`crowdstrike-falcon-alerts-triaged@1`** (`minimum_severity`, `critical_triage_sla_hours`, `high_triage_sla_hours`, `medium_triage_sla_hours`, `low_triage_sla_hours`, and `informational_triage_sla_hours` all start unset; only SLAs at or above `minimum_severity` are required).
- **`crowdstrike-falcon-discover-asset-discovery@1`** (`max_discovery_age_days` defaults to `14` days per ASD Essential Eight `ISM-1807`; `require_network_scans` starts unset until the operator chooses `true` or `false`).
- **`crowdstrike-falcon-edr-telemetry-coverage@1`** (`max_last_seen_staleness_hours`, `falcon_insight_xdr_confirmed`, `internet_facing_host_groups`, and `internet_facing_host_tags` all start unset; operator confirms Falcon Insight XDR entitlement and exposure grouping, or confirms none when no servers are internet-facing).
- **`crowdstrike-falcon-sensor-uninstall-protection@1`** has no operator parameters; every in-scope active Falcon host (excluding non-computer mobile and pod sensors) must enforce an applied (`applied = true`), non-exempt, enabled sensor update policy with `uninstall_protection = ENABLED`.
- **`crowdstrike-falcon-spotlight-scanner-active@1`** (`max_evaluation_age_days` starts unset; `internet_facing_max_seen_hours` defaults to `24` hours per `ISM-1701`; `internal_max_seen_days` defaults to `14` days per `ISM-1702`; `internet_facing_host_groups` and `internet_facing_host_tags` start unset).

### Partial-coverage boundaries

- `crowdstrike-falcon-alerts-triaged@1` (`ISM-1228`) evaluates currently open (`status != 'closed'`) Falcon alerts against operator SLAs only; it does not verify detection-rule enablement, historical triage timeliness on closed alerts, or remediation action.
- `crowdstrike-falcon-discover-asset-discovery@1` (`ISM-1807`) covers assets on internal network segments visible to Falcon sensors and configured Network Scan zones only; it does not verify asset ownership, full inventory completeness reconciliation, or change recording, and external internet-facing asset discovery requires external attack surface management (ASM) or a dedicated external scanner.
- `crowdstrike-falcon-sensor-uninstall-protection@1` (starter controls only; no direct framework mappings) evidences Falcon endpoint sensor uninstall protection on in-scope enrolled hosts only; it does not inspect OS local event-log ACLs or centralised SIEM archive immutability, nor does it reconcile managed device-roster completeness or anti-malware prevention policies.
- `crowdstrike-falcon-spotlight-scanner-active@1` (`ISM-1808`) evidences continuous sensor-based vulnerability assessment on Falcon-monitored hosts only; it does not verify external perimeter/unauthenticated network scanning or CVE remediation SLAs.
- `crowdstrike-falcon-edr-telemetry-coverage@1` (starter controls only; no direct framework mappings) verifies Falcon sensor health and self-attested XDR entitlement on enrolled hosts (segmenting servers via `product_type_desc` and operator-configured Falcon host groups/tags, with optional MDM workstation reconciliation); it does not verify timely event-log analysis or reconcile an external cloud-provider server inventory.

### Errors, health and replay

- A missing required scope (HTTP `403` on `Hosts: READ`, `Alerts: READ`, `Assets: READ`, `Sensor update policies: READ`, `Vulnerabilities: READ`, or `Network scanning: READ` when `require_network_scans = true`) records `insufficient_evidence` for the affected check(s) naming the missing scope, leaves unaffected checks to evaluate independently, and marks connection health degraded (`missing_permission`). When `require_network_scans = false`, non-`401` Network Scan failures (including HTTP `403`, `404`, `429`, `5xx`, or pagination errors on `/netscan/*`) do not degrade connection health or fail `crowdstrike-falcon-discover-asset-discovery@1`; HTTP `401` still marks connection health revoked.
- Invalid, expired, or revoked client credentials (HTTP `401` or OAuth client refusal) mark connection health revoked and never report a missing permission.
- HTTP `429` responses retry using `Retry-After` when present or exponential backoff within the run's retry budget; throttling beyond the budget, mid-pagination failures, missing or null `meta.pagination`, repeated cursors, full pages omitting both a cursor and `total`, or truncated totals (`items < total`) record `insufficient_evidence` for the affected check(s), never a pass.
- Each run keeps a full unified receipt (including the device roster snapshot, allowlisted read-endpoint inputs, and a compact per-host Spotlight summary) and records portable connector checks mapped to their starter controls (`malware-protection`, `logging-and-monitoring`, `incident-response`, `asset-inventory`, `vulnerability-management`, `endpoint-management`, and `configuration-management`). Every check replays offline to the same outcome (see [Replay a connector check](#replay-a-connector-check)).

## Microsoft Defender for Endpoint setup

The Microsoft Defender for Endpoint connector authenticates with its own Microsoft Entra app registration (independent of the Microsoft Entra ID connector), calls strictly read-only WindowsDefenderATP (`https://api.security.microsoft.com`) and Microsoft Graph Security (`https://graph.microsoft.com/v1.0/security/*`) endpoints, and evaluates six checks per run:

- **Every managed computer is onboarded to Defender for Endpoint and reporting** (`microsoft-defender-endpoint-sensor-coverage@1`) — joins `GET /api/machines` with the workspace's composed fleet device roster;
- **Microsoft Defender for Endpoint security alerts are triaged within SLA** (`microsoft-defender-endpoint-alerts-triaged@1`) — reads unresolved MDE alerts from `GET /v1.0/security/alerts_v2` (partial automated evidence for `ISM-1228`);
- **Automated asset discovery and authenticated network scanning run at least fortnightly** (`microsoft-defender-endpoint-asset-discovery-and-network-scanning@1`) — inspects `GET /api/machines` across `onboardingStatus` values plus Authenticated Network Device Scans (`GET /api/DeviceAuthenticatedScanDefinitions` and `POST /api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId`, partial automated evidence for `ISM-1807`);
- **Defender XDR security incidents are worked and resolved within SLA** (`microsoft-defender-endpoint-incidents-handled@1`) — reads non-redirected incidents from `GET /v1.0/security/incidents` with `Prefer: include-unknown-enum-members` (narrow supporting evidence for `ISM-1819` inside Defender XDR only);
- **Managed workstations and servers report active EDR telemetry to Defender for Endpoint** (`microsoft-defender-endpoint-telemetry-and-edr-coverage@1`) — verifies `onboardingStatus = Onboarded`, `healthStatus = Active`, and fresh `lastSeen` across workstations (`ISM-0109`) and tagged servers (`ISM-1906`, `ISM-1907`);
- **Defender Vulnerability Management scanning is active and its CVE database is current** (`microsoft-defender-endpoint-vulnerability-scanner-and-db-freshness@1`) — checks active onboarded machine cadence, `GET /api/machines/SoftwareVulnerabilitiesByMachine`, and `GET /api/vulnerabilities` database freshness (`ISM-1808`).

It calls only read endpoints and writes nothing to Microsoft Entra, Microsoft Graph, or Microsoft Defender for Endpoint. The connector is unavailable in public demo mode.

### Connect Microsoft Defender for Endpoint step by step

The **Connect Microsoft Defender for Endpoint** form asks for **Tenant ID**, **Client ID**, and a **Client secret** (or a **Client certificate**).

Use an account allowed to register applications (for example, Application Developer). Check your Defender entitlements below. For optional advanced hunting, include the Microsoft Graph application permission `ThreatHunting.Read.All`.

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **App registrations** > **New registration**. Name it `open-compliance-defender`, select **Single tenant only** for your tenant, and choose **Register**. Use a separate app from the Entra ID connector.
2. On **Overview**, copy **Application (client) ID** and **Directory (tenant) ID**.
3. Open **API permissions** > **Add a permission** > **APIs my organization uses**, search **WindowsDefenderATP**, choose **Application permissions**, and add the read permissions listed in [Create the app registration](#create-the-app-registration-1). Choose **Add permissions**, then use **Add a permission** > **Microsoft Graph** > **Application permissions** for the Graph reads.
4. Choose **Grant admin consent for** your tenant.
5. Open **Certificates & secrets** > **Client secrets** > **New client secret** and copy the **Value** (shown once).
6. In Open Compliance, open **Connectors** > **Microsoft Defender for Endpoint**, choose **Connect Microsoft Defender for Endpoint**, fill the values and choose **Save and connect**.

Connected looks like this: the row on **Connectors** reads **Connected** and the checks show results. A permission or licence that is missing reads insufficient evidence naming it.

### Create the app registration

1. In the Microsoft Entra admin center, open **App registrations** and choose **New registration** for a dedicated Defender for Endpoint app (separate from any app registration used by the Microsoft Entra ID connector). Select **Single tenant only** for your tenant and copy the **Application (client) ID** and **Directory (tenant) ID**.
2. Open **API permissions** > **Add a permission** and grant only the following read-only **Application permissions** across **WindowsDefenderATP** (**APIs my organization uses**) and **Microsoft Graph**:

   | API / Permission | Token scope | Required / Optional | What it lets the connector read |
   | --- | --- | --- | --- |
   | `WindowsDefenderATP` · `Machine.Read.All` | `https://api.securitycenter.microsoft.com/.default` | Required | Lists every machine in the tenant (`GET https://api.security.microsoft.com/api/machines`) with its `id`, `computerDnsName`, `aadDeviceId`, `osPlatform`, `version`, `onboardingStatus`, `healthStatus`, `lastSeen`, `exposureLevel`, `deviceValue`, and `machineTags`; also reads Authenticated Network Device Scan definitions (`GET /api/DeviceAuthenticatedScanDefinitions`, preview) and scan history (`POST /api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId`). |
   | `WindowsDefenderATP` · `Vulnerability.Read.All` | `https://api.securitycenter.microsoft.com/.default` | Required for vulnerability freshness check | Reads per-machine software vulnerability assessment exports (`GET /api/machines/SoftwareVulnerabilitiesByMachine`) and recent MDVM CVE catalog updates (`GET /api/vulnerabilities`). |
   | `Microsoft Graph` · `SecurityAlert.Read.All` | `https://graph.microsoft.com/.default` | Required for alert triage check | Lists unresolved MDE security alerts (`GET https://graph.microsoft.com/v1.0/security/alerts_v2`) strictly as structured metadata (never legacy `/api/alerts` and never free-text alert descriptions or comments). |
   | `Microsoft Graph` · `SecurityIncident.Read.All` | `https://graph.microsoft.com/.default` | Required for incident handling check (optional correlation for alert triage) | Lists correlated Defender XDR incidents (`GET https://graph.microsoft.com/v1.0/security/incidents`, with `Prefer: include-unknown-enum-members` and optional `$expand=alerts` reading only `serviceSource` enum strings). |
   | `Microsoft Graph` · `ThreatHunting.Read.All` | `https://graph.microsoft.com/.default` | Optional | Runs optional read-only advanced hunting summaries (`POST /v1.0/security/runHuntingQuery`) on `DeviceInfo` and `DeviceTvmSoftwareVulnerabilitiesKB`. A missing grant never degrades connection health or blocks any check. |

   All permissions above are **strictly read-only**. Write permissions (`Alert.ReadWrite.All`, `Machine.ReadWrite.All`, `SecurityIncident.ReadWrite.All`, or any other `*.ReadWrite.*` scope) and the legacy Defender `/api/alerts` endpoint (which required `Alert.ReadWrite.All`) are **never requested**. SNMP authentication payloads (`scanAuthenticationParams`, SNMP community strings, SNMPv3 secrets) on `DeviceAuthenticatedScanDefinitions` are discarded at the wire boundary and never stored, logged, or returned.
3. Choose **Grant admin consent for** your tenant. Tenant-wide admin consent is required for application permissions; without consent, Entra either refuses token issuance (`AADSTS65001`) or issues a token with an empty `roles` claim that Microsoft APIs refuse with HTTP `403`. In either case the run records insufficient evidence naming the missing permission(s) and admin consent.
4. Open **Certificates & secrets** and create either a **client secret** or upload an **RSA X.509 certificate** (signed with `PS256` and `x5t#S256` thumbprint). Non-RSA private keys cannot sign Entra certificate assertions and fail closed.

Each run requests short-lived bearer tokens from `https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token` with `grant_type=client_credentials` using `scope=https://api.securitycenter.microsoft.com/.default` for Defender REST endpoints and `scope=https://graph.microsoft.com/.default` for Microsoft Graph Security endpoints. Client secrets, RSA private keys, JWT client assertions, and bearer access tokens stay in memory only and are never stored in PostgreSQL, logged, returned in HTTP responses, or written to receipts or checks.

### Licence prerequisites and coverage caveats

- **MDE Plan 2 / Defender for Servers / MDVM:** Automated Device Discovery (`asset-discovery-and-network-scanning`), full EDR telemetry (`telemetry-and-edr-coverage`), and Microsoft Defender Vulnerability Management (`vulnerability-scanner-and-db-freshness`) require MDE Plan 2 (workstations), Defender for Servers Plan 1/2 (servers), and/or Defender Vulnerability Management (Enterprise IoT Security add-on or M365 E5 for IoT vulnerability assessment). Because `GET /api/machines` does not expose licence tier, `telemetry-and-edr-coverage` requires explicit operator confirmation of EDR licensing.
- **Discovery & scanning scope:** Microsoft documents that Standard discovery active probing typically runs no more than once every three weeks when network characteristics do not change (while passive observation is continuous). MDE covers internal subnets observed by onboarded sensors and configured SNMP scan targets only; external internet-facing attack surface discovery and perimeter vulnerability scanning require a dedicated scanner (such as Tenable, Qualys, Rapid7, RunZero, or Greenbone/OpenVAS). `DeviceAuthenticatedScanDefinitions` is a Microsoft preview API.
- **EDR telemetry vs audit logs:** Microsoft notes that MDE is not intended to be a complete auditing or logging solution recording every operation (repeat events are throttled) and performs a full device report approximately every 24 hours.
- **Incident handling scope (`ISM-1819`):** `incidents-handled` evidences operational incident handling inside Microsoft Defender XDR only; it does not prove a full written incident response plan across non-Microsoft systems, offline containment, ASD reporting (`ISM-0140`), or response exercises.

### Connect the server

Store either the client secret or a PEM file holding both the X.509 certificate and its RSA private key on the server, readable only by the app container's UID 10001 (mode `0400` or `0600`), and mount it read-only. The file is read fresh at the start of each run so credential rotation needs no restart.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE` | The workspace that owns the connector (never `demo`). |
| `OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID` | The Microsoft Entra directory (tenant) ID, a GUID. |
| `OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID` | The Defender app registration's application (client) ID, a GUID. |
| `OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE` or `OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE` | Exactly one (setting both is refused at startup): the container path of the client secret file, or a PEM file containing the X.509 certificate and its RSA private key. With Docker Compose, set it in `.env` to the host file path and add `deploy/compose/microsoft-defender-endpoint.yaml` (mounts it read-only inside the container at `/run/secrets/microsoft_defender_endpoint_client_secret`) or `deploy/compose/microsoft-defender-endpoint-certificate.yaml` (mounts it read-only inside the container at `/run/secrets/microsoft_defender_endpoint_client_certificate`). |

An operator starts a manual run with `POST /api/connectors/microsoft-defender-endpoint/runs` and saves a recurring schedule of 1 to 168 hours with `POST /api/connectors/microsoft-defender-endpoint/schedule`. Nothing runs on a schedule until an operator enables it. Disconnecting `microsoft_defender_endpoint` in the connector inventory (`POST /api/connectors/inventory/microsoft_defender_endpoint/disconnect`) stops manual and scheduled runs immediately while preserving all historical runs, checks, and receipts; `POST /api/connectors/inventory/microsoft_defender_endpoint/reconnect` allows runs again.

### Device roster prerequisite and test settings

This connector reads no device management system directly. Each run reads the composed fleet device roster across every active (non-disconnected) device connector that has recorded a roster for the workspace (Microsoft Intune, Jamf Pro, Kandji (Iru), JumpCloud MDM, and Rippling; Microsoft Intune supplies Microsoft Entra device IDs from `azureADDeviceId` alongside hostnames and serial numbers), deduplicating dual-enrolled computers across providers by normalized serial number or Entra device ID while never merging keys repeated within one provider across providers. Without any active recorded roster, or when any active contributing connector's latest roster is incomplete (for example, an incomplete Kandji (Iru) run marks its row incomplete while retaining its prior stored `devices` array in PostgreSQL, and the composed fleet roster fails closed), `sensor-coverage@1` records `insufficient_evidence` naming the incomplete connector(s) and active connectors. `telemetry-and-edr-coverage@1` also joins the composed roster when present (failing closed on an incomplete roster) and evaluates MDE workstations and servers directly with an explicit no-roster observation when no MDM is connected. Disconnecting a device connector removes its `device_rosters` row so it contributes again only after completing a new run after reconnect.

Managed computers (`macos`, `windows`, `linux`) are matched against deduplicated Defender machines by Microsoft Entra device ID (`aadDeviceId`) first, falling back to exact normalized hostname (`computerDnsName`). Because Microsoft Defender for Endpoint's `/api/machines` API does not return hardware serial numbers, a roster that provides only serial numbers (with neither `entra_device_id` nor `hostname`) leaves managed computers undecided (`insufficient_evidence`) until a device roster source supplies Entra device IDs or hostnames.

Configure parameters for each Defender check on its **Settings** page under **Tests**:

- **`microsoft-defender-endpoint-sensor-coverage@1`:**

  | Setting | Parameter name | Meaning | Default |
  | --- | --- | --- | --- |
  | Last-seen window | `maxDaysSinceLastSeen` (`max_days_since_last_seen`) | Longest whole days since a Defender machine's `lastSeen` report for it to count as reporting. | **7 days**, from Microsoft's [Check the device health at Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/check-sensor-status) documentation (devices that stop reporting for more than 7 days are marked inactive) |
  | Excluded device names | `excludedDeviceNames` (`excluded_device_names`) | Device hostnames or serial numbers approved as out of scope or exempt. | None (unset until an operator sets it or confirms none) |

- **`microsoft-defender-endpoint-alerts-triaged@1`:** `min_severity` (`high`, `medium`, or `low`), `high_triage_sla_hours`, `medium_triage_sla_hours`, `low_triage_sla_hours`, and optional `max_in_progress_hours` (all unset by default -> `insufficient_evidence`, because `ISM-1228` sets no universal numeric SLA).
- **`microsoft-defender-endpoint-asset-discovery-and-network-scanning@1`:** `max_discovery_age_days` (default **14 days**, matching `ISM-1807` fortnightly discovery -> 336 hours max scan interval) and `require_authenticated_network_scans` (`true`/`false`, unset by default).
- **`microsoft-defender-endpoint-incidents-handled@1`:** `min_incident_severity` (`informational`, `low`, `medium`, or `high`), `max_initial_response_hours`, `max_resolution_hours` (all unset by default -> `insufficient_evidence`), and optional `mde_only_incidents` (`true`/`false`, unset defaults to all Defender XDR incidents; `true` enables `$expand=alerts` filtering to `microsoftDefenderForEndpoint`).
- **`microsoft-defender-endpoint-telemetry-and-edr-coverage@1`:** `max_last_seen_staleness_hours` (unset by default -> `insufficient_evidence`; consider Microsoft's ~24-hour full device report interval), `confirm_edr_licensing` (`true`/`false`, unset or `false` -> `insufficient_evidence`), and optional `internet_facing_server_tags` (`ISM-1906`) / `non_internet_facing_server_tags` (`ISM-1907`).
- **`microsoft-defender-endpoint-vulnerability-scanner-and-db-freshness@1`:** `max_db_age_days` (unset by default -> `insufficient_evidence`, because `ISM-1808` states no single day threshold), `internet_facing_max_scan_hours` (default **24 hours**, citing `ISM-1698`/`ISM-1701`), and `internal_max_scan_days` (default **14 days**, citing `ISM-1700`/`ISM-1702`).

### Pagination, rate limits, health and replay

- `/api/machines`: pages `GET /api/machines?$top=10000` with `$skip` in steps of 10,000 (Microsoft's documented maximum) until a page returns fewer than 10,000 machines, and follows same-origin `@odata.nextLink`. Rate limits: **100 calls per minute** and **1,500 calls per hour**. Page-1 HTTP `404` (no machines in retention) records `insufficient_evidence` (`source_unavailable`), never a pass.
- `/api/DeviceAuthenticatedScanDefinitions` and `POST /api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId`: sends `{"ScanDefinitionIds": ["<id>"]}`, pages scan history with `$top=10000` (Microsoft's published maximum) and `$skip`, and follows same-origin `@odata.nextLink`. Rate limits: **100 calls per minute** and **1,500 calls per hour**.
- `/api/machines/SoftwareVulnerabilitiesByMachine`: pages with `pageSize=50000` (Microsoft's documented default; maximum 200,000; `$top` is never sent while paging) and follows same-origin `@odata.nextLink`. Rate limits: **30 calls per minute** and **1,000 calls per hour**.
- `/api/vulnerabilities`: requests `$filter=updatedOn ge <cutoff>&$top=10` (documented max `$top` is 8,000; `$orderby` is not documented). Rate limit is unpublished on the endpoint reference; HTTP `429` honours `Retry-After`.
- Microsoft Graph `/v1.0/security/alerts_v2` and `/v1.0/security/incidents`: sends `Prefer: include-unknown-enum-members` on every page and follows same-origin `@odata.nextLink` until absent (`$top` omitted on incidents because Graph publishes no max `$top`). Graph throttling limits: **130,000 requests per 10 seconds** globally; **150 requests per minute** per app per tenant for `/security` `alert` (no separate `incidents` row is published).
- On HTTP `429` across any endpoint, the connector honours `Retry-After` when present or bounded exponential backoff within its retry budget, and records insufficient evidence (`rate_limit`) if throttling persists. Cross-origin, malformed, or repeated `@odata.nextLink` URLs and mid-pagination errors always record `insufficient_evidence` (`pagination_gap`), never a pass.
- Missing required permissions, missing admin consent, or a wrong token audience marks connection health degraded (`missing_permission`) and names the missing permission and token scope. Expired or invalid credentials (or HTTP `401` on either MDE or Graph) mark connection health revoked without reporting a missing permission; transient `5xx` or `temporarily_unavailable` token errors mark health degraded rather than revoked; a missing optional `ThreatHunting.Read.All` grant never degrades health.
- Each run keeps a full receipt (including the device roster snapshot and per-check inputs read when the run started) and records portable connector checks mapped to the **Malware protection** (`malware-protection`), **Logging and monitoring** (`logging-and-monitoring`), **Incident response plan** (`incident-response`), **Asset inventory** (`asset-inventory`), and **Vulnerability management** (`vulnerability-management`) starter controls. Every check and receipt replays offline to the same outcome (see [Replay a connector check](#replay-a-connector-check)).

## Azure DevOps Services setup

The Azure DevOps Services connector reads one cloud organisation (`https://dev.azure.com/{organisation}`) over HTTPS and records twelve checks covering pull-request change approval, branch policies, organisation auditing and audit stream export protection, Project Collection Administrators, active user entitlements, project visibility, in-scope repository coverage, and GitHub Advanced Security for Azure DevOps. It sends only read-only API calls and writes nothing to Azure DevOps. It is unavailable in public demo or approval example modes.

### Connect Azure DevOps step by step

The **Connect Azure DevOps** form takes a **Personal access token**, or an app's **Client ID** with a **Client secret** or **Client certificate**. A personal access token is the quickest.

1. Use a dedicated organisation member with permission to create personal access tokens and read the selected projects and repositories. Check your organisation’s token scope and lifetime policies. In **Organization settings** > **Permissions**, give it **View audit log**. If you use Advanced Security, also give it **Advanced Security: Read alerts** in **Project settings** > **Repositories** > the repository > **Security**. Check GitHub Secret Protection for secret scanning and GitHub Code Security for code and dependency scanning. Turn on auditing in **Organization settings** > **Policies** > **Log Audit Events** (the organisation must be connected to Microsoft Entra ID). Open `https://dev.azure.com/<your organisation>` as that user; the organisation name is the part after `dev.azure.com/`.
2. Open **User settings** (top right) > **Personal access tokens** > **+ New Token**. Name the token.
3. Under **Organization**, choose only your organisation (never **All accessible organizations**). Set an expiry. Under **Scopes**, choose **Custom defined** and tick only the read scopes in [Azure DevOps permissions and scopes](#azure-devops-permissions-and-scopes): **Code: Read**, **Project and Team: Read**, **Graph: Read**, **Member Entitlement Management: Read**, **Auditing: Read Audit Log** and **Advanced Security: Read**.
4. Choose **Create** and copy the token (shown once).
5. In Open Compliance, open **Connectors** > **Azure DevOps**, choose **Connect Azure DevOps**, paste the token and choose **Save and connect**.
6. On the **Azure DevOps** page, choose **Connect Azure DevOps** once more and enter the organisation name. Then decide which repositories are in scope and set their production branch.

Connected looks like this: the **Azure DevOps** row on **Connectors** reads **Connected** and the checks show results.

### Deployment settings and authentication (no Azure DevOps OAuth)

Azure DevOps OAuth is deprecated (Microsoft stopped new OAuth app registrations in April 2025 and scheduled full deprecation in 2026) and is **not supported**. Provider credentials are never sent in browser or JSON `connect` request bodies; instead, configure the owning workspace and **exactly one** credential source in the server environment (checked at startup and via `open-compliance-api check-deployment`):

| Setting | Purpose |
| --- | --- |
| `OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE` | Private workspace ID that owns the Azure DevOps Services connector (required whenever any `OPEN_COMPLIANCE_AZURE_DEVOPS_*` setting is set) |
| `OPEN_COMPLIANCE_AZURE_DEVOPS_MANAGED_IDENTITY` | Set to `true` (or `1`) on Azure hosts to authenticate via Azure IMDS (`499b84ac-1321-427f-aa17-267ca6975798`) with no stored secret. **`OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` is not required** in this mode. Optionally set `OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_ID` (GUID) for a user-assigned managed identity; omit it for the system-assigned identity. A workspace cannot request managed identity in a `connect` payload |
| `OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_CERTIFICATE_FILE` | Path to an operator-managed regular file (at most 64 KiB) holding a PEM-encoded RSA private key and X.509 certificate for Microsoft Entra service principal `PS256` client assertions (`https://app.vssps.visualstudio.com/.default`). Requires `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`. With Docker Compose, add `deploy/compose/azure-devops-certificate.yaml` alongside `compose.encryption-secret.yaml` and set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/azure_devops_client_certificate` |
| `OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_SECRET_FILE` | Path to an operator-managed regular file (at most 64 KiB) holding a Microsoft Entra service principal client secret (`https://app.vssps.visualstudio.com/.default`). Requires `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`. With Docker Compose, add `deploy/compose/azure-devops.yaml` alongside `compose.encryption-secret.yaml` and set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/azure_devops_client_secret` |
| `OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE` | Path to an operator-managed regular file (at most 64 KiB) holding a single-organization custom-defined read-only PAT (never a global / "All accessible organizations" PAT — Microsoft retires all global PATs on January 27, 2027). Requires `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`. With Docker Compose, add `deploy/compose/azure-devops-pat.yaml` alongside `compose.encryption-secret.yaml` and set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/azure_devops_pat` |
| `OPEN_COMPLIANCE_AZURE_DEVOPS_DELEGATED_TOKEN_FILE` | Path to an operator-managed regular file (at most 64 KiB) holding a read-only delegated Microsoft Entra bearer token. Requires `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`. With Docker Compose, add `deploy/compose/azure-devops-delegated-token.yaml` alongside `compose.encryption-secret.yaml` and set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/azure_devops_delegated_token` |
| `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` | Required for all file-based modes above (readable file with at least 32 bytes) so the credential read at connect time is sealed at rest in PostgreSQL; wiped on disconnect |

Add a service principal or managed identity to the Azure DevOps organisation with at least the **Basic** access level (**Stakeholder** does not include Azure Repos). Then connect the workspace via `POST /api/connectors/azure-devops/connect` supplying the organisation name (plus `tenantId` and `clientId` for Entra service-principal modes); the server reads the configured secret file or uses the configured managed identity. To switch organisations, disconnect first (either on **Connectors** or via `POST /api/connectors/azure-devops/disconnect`), then connect the new organisation.

Never grant `vso.tokenadministration`, write scopes, `Project Collection Administrators` membership, `Manage audit streams`, or `Advanced Security: Manage settings`.

### Azure DevOps permissions and scopes

| Permission or scope | Access | Used by |
| --- | --- | --- |
| `vso.code` | Read-only | Repositories, completed pull requests and labels, and branch policy configurations (`ado-merged-pr-approved`, `ado-min-reviewers-policy`, `ado-creator-vote-not-counted`, `ado-in-scope-repositories-covered`) |
| `vso.project` | Read-only | Well-formed organisation projects and project visibility (`ado-public-projects-approved`, `ado-in-scope-repositories-covered`) |
| `vso.graph` | Read-only | Groups, nested Project Collection Administrators membership expansion (including `aadsp.` service principals via `/_apis/graph/serviceprincipals/{descriptor}`), and user descriptors (`ado-collection-admins-approved`, `ado-users-linked-to-current-people`) |
| `vso.memberentitlementmanagement` | Read-only | User entitlements from `/_apis/userentitlements`, access levels, and account identifiers for HR roster linking (`ado-users-linked-to-current-people`; excludes Microsoft Entra service principal entitlements under `/_apis/serviceprincipalentitlements`, while PCA service principals are checked by `ado-collection-admins-approved`) |
| `vso.auditlog` and Azure DevOps permission **View audit log** | Read-only | Organisation audit log probe (`GET /_apis/audit/auditlog?batchSize=1&api-version=7.1-preview.1`) and configured audit streams (`GET /_apis/audit/streams?api-version=7.1-preview.1`) for `ado-auditing-on` and `azure-devops-auditing-and-stream-protection`. Does not request `Manage audit streams`, `Delete audit streams`, or `Project Collection Administrators` |
| `vso.advsec` (marked high privilege by Microsoft) and Azure DevOps permission **Advanced Security: Read alerts** | Read-only | GitHub Advanced Security enablement settings and active dependency, code, and secret alerts (`ado-advsec-scanning-enabled`, `ado-advsec-critical-high-within-sla`, `ado-advsec-secret-alerts-resolved`). Does not request `Advanced Security: Manage settings` |

### Documented caveats and rate limits

- **Service-principal access to auditing and collection admins:** Microsoft's documentation does not state whether a service principal can hold **View audit log** or list Project Collection Administrators. When Azure DevOps refuses those endpoints, `ado-auditing-on`, `azure-devops-auditing-and-stream-protection`, and `ado-collection-admins-approved` record `insufficient_evidence` naming the missing permission rather than failing.
- **Organisation auditing and audit streams limits:** Auditing requires a Microsoft Entra ID-backed organisation, is off by default, is in public preview (`api-version=7.1-preview.1`), and retains native events for 90 days. An empty audit log cannot be distinguished from disabled auditing by the API alone, so an empty query records `insufficient_evidence` unless an operator confirms auditing is off (`auditingPolicyConfirmed: "off"`); an error answer from the Auditing API is never read as auditing being off. `azure-devops-auditing-and-stream-protection` records the time of the newest audit entry the probe returned and checks that at least one Audit Stream (`AzureMonitorLogs`, `Splunk`, or `EventGrid`) has status `enabled` (failing when zero streams exist or all streams are disabled/deleted, including streams automatically disabled by Azure DevOps on repeated delivery failures with `disabledBySystem`, whatever the audit log probe returned, because without an enabled stream the logs are not protected). Destination credentials (`consumerInputs`), the stream display name (it can hold a destination URL) and raw audit event bodies are never read or stored; the check keeps each stream's id, consumer type and status. When `required_consumer_types` names a type and an enabled stream reports a consumer type the check does not recognise, the check records `insufficient_evidence` instead of failing. This check provides partial coverage for Essential Eight `ISM-1815` (active export before 90-day expiry); downstream destination immutability must be verified at the destination.
- **Nested Microsoft Entra groups:** Azure DevOps Graph does not expand nested Microsoft Entra (`aad`) groups inside Project Collection Administrators; encountering an unexpanded `aad` group records `insufficient_evidence` naming the group.
- **GitHub Advanced Security licensing, enablement, and null flags:** GitHub Advanced Security for Azure DevOps is a paid add-on billed per active committer (90-day push window) to the linked Azure subscription. Unlicensed/disabled repositories and `null` enablement flags ("Null is never explicitly set") record `insufficient_evidence`, never `failed`. For `ado-advsec-critical-high-within-sla`, `codeSecurityEnabled` verifies feature enablement (not that CodeQL or dependency-scanning pipelines ran on the default branch), and Azure DevOps's `criteria.onlyDefaultBranch=true` filter falls back to the last run on any branch when no default-branch run exists.
- **Completed pull-request votes and retrospective approvals:** Azure DevOps completed PR reviewer objects omit vote timestamps, and while Minimum approval count branch policies (`fa4e907d-c16b-4a4c-9dfa-4906e5d171dd`) expose `settings.resetOnSourcePush`, Open Compliance does not currently evaluate `settings.resetOnSourcePush`; `ado-merged-pr-approved` judges reviewer votes as of collection time and ignores group container votes (`isContainer: true`). Retrospective approvals for emergency pull requests require a well-formed Azure DevOps identity GUID or email/UPN read by the connector for the connected organisation (never the PR author), can be replaced by a later valid approval, and fail `ado-merged-pr-approved` (`failed`) if still missing when `retrospective_approval_days` passes.
- **Rate limits and pagination:** Azure DevOps enforces 200 TSTUs per sliding 5-minute window. Open Compliance follows both `x-ms-continuationtoken` and `$top`/`$skip` pagination and retries HTTP 429 up to 3 attempts honouring `Retry-After` (seconds or HTTP-date, up to 30 seconds with a 1-second floor; interactive `/connect` uses at most 1 retry up to 10 seconds). When rate-limit retries are exhausted, the run aborts cleanly with `rate_limited` and degraded health rather than recording partial passing checks.
- **Operator parameters:** All organisation-specific parameters (`emergency_label`, `retrospective_approval_days`, `minimum_approver_count`, `approved_collection_admins`, `approved_service_identities`, `approved_public_projects`, `required_products`, `critical_days`, `high_days`, `secret_resolution_days`, and optional `required_consumer_types` on `azure-devops-auditing-and-stream-protection`) start unset with no defaults. Leaving `required_products` or `minimum_approver_count` unset records `insufficient_evidence` naming the parameter, while leaving `required_consumer_types` unset accepts any enabled Azure DevOps Audit Stream (`AzureMonitorLogs`, `Splunk`, or `EventGrid`). On save, `minimum_approver_count` requires `min >= 1` (`min <= max`, per Microsoft's minimum-reviewers policy rule; no upper cap is invented).

## Bitbucket Cloud setup

The Bitbucket Cloud connector reads one workspace (`https://api.bitbucket.org/2.0`) over HTTPS and records nine checks: six automated checks (merged PR approvals, workspace member 2SV, workspace administrators, accounts linked to current people, repository visibility, and in-scope repository coverage) plus three manual-evidence checks for admin-only settings (production branch restrictions, merge approval checks, and workspace 2SV enforcement). It is unavailable in public demo or approval example modes.

### Connect Bitbucket Cloud step by step

The **Connect Bitbucket Cloud** form asks for one value: **Scoped API token**. Bitbucket no longer offers app passwords.

1. Use a dedicated Atlassian account that is a **workspace administrator** of your Bitbucket workspace. Without that role the two-step verification and administrator checks read insufficient evidence.
2. Signed in as that account, open [id.atlassian.com](https://id.atlassian.com) > **Account settings** > **Security** > **Create and manage API tokens** > **Create API token with scopes**.
3. Name it, set an expiry and select **Next**. Choose **Bitbucket** as the app and select **Next**. Restrict the token to the intended workspace where available. Select only `read:pullrequest:bitbucket`, `read:repository:bitbucket` and `read:workspace:bitbucket`.
4. Select **Next**, review the scopes and choose **Create token**. Copy the token (shown once).
5. In Open Compliance, open **Connectors** > **Bitbucket Cloud**, choose **Connect Bitbucket Cloud**, paste the token and choose **Save and connect**.
6. On the **Bitbucket Cloud** page, choose **Connect workspace**. Enter the workspace slug (the part after `bitbucket.org/`) and the Atlassian account email of the token's owner.

Connected looks like this: the **Bitbucket Cloud** row on **Connectors** reads **Connected** and the checks show results.

### Deployment settings and authentication (scoped API token only)

Atlassian ended app password creation on 9 September 2025 and app passwords were permanently removed on 28 July 2026. Open Compliance **does not support app passwords** and never accepts a raw `apiToken` in browser or JSON `connect` request bodies. Because Bitbucket Cloud has no native service-account object for user-based API tokens, create a dedicated Atlassian user account, open **Account settings** > **Security** > **Create and manage API tokens** > **Create API token with scopes**, give the token a name and mandatory **expiry date**, choose **Bitbucket** as the app, select only the three scopes below, place the token in an operator-managed regular file on the server, and configure:

| Setting | Purpose |
| --- | --- |
| `OPEN_COMPLIANCE_BITBUCKET_WORKSPACE` | Private workspace ID that owns the Bitbucket Cloud connector |
| `OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE` | Path to an operator-managed regular file (at most 64 KiB) holding the scoped API token (validated at startup and read when connecting). With Docker Compose, add `deploy/compose/bitbucket.yaml` alongside `compose.encryption-secret.yaml` and set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/bitbucket_token` |
| `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` | Readable file with at least 32 bytes used to seal the API token at rest in PostgreSQL; wiped on disconnect |

Connect the workspace via `POST /api/connectors/bitbucket/connect` with the Bitbucket Cloud workspace slug (`bbWorkspace`) and optional Atlassian account email (`accountEmail`) for HTTP Basic authentication. To switch Bitbucket workspaces, disconnect first (on **Connectors** or via `POST /api/connectors/bitbucket/disconnect`), then connect the new workspace.

### Bitbucket Cloud permissions and scopes

Never grant `admin:repository:bitbucket` or any repository or workspace write scope; Open Compliance issues `GET` requests only.

| Scope (legacy name) | Access | Used by |
| --- | --- | --- |
| `read:pullrequest:bitbucket` (`pullrequest`) | Read + PR comments (GET only) | Merged pull requests, participants, and activity logs (`bitbucket-merged-pr-approved`, using `pagelen=50` on pull request and activity endpoints). Atlassian's `read:pullrequest:bitbucket` scope also permits commenting on pull requests; Open Compliance issues `GET` requests only |
| `read:repository:bitbucket` (`repository`) | Read-only | Workspace repositories, visibility (`is_private`), and effective repository permissions (`/permissions/repositories`, legacy OAuth `account`) (`bitbucket-repository-visibility-approved`, `bitbucket-in-scope-repositories-covered`, `bitbucket-members-2fa`) |
| `read:workspace:bitbucket` (`account`) | Read-only | Workspace verification, workspace members (batched `q=user.email IN (...)` with `fields=+values.user.email`), and workspace permissions (`/permissions`) (`bitbucket-workspace-admins-approved`, `bitbucket-accounts-linked-to-current-people`, `bitbucket-members-2fa`) |

### Workspace administrator role, manual evidence, and limits

- **Workspace administrator role for 2SV and permissions checks:** Bitbucket Cloud returns HTTP 403 on `GET /2.0/workspaces/{workspace}/permissions/repositories` (and gates `fields=+values.user.email` and `/permissions`) unless the connector's dedicated Atlassian account is a **workspace administrator**. Without that role, `bitbucket-members-2fa` and `bitbucket-workspace-admins-approved` record `insufficient_evidence` explaining that workspace administrator access is required; PR approval, repository visibility, and coverage checks continue normally without degrading connector health.
- **Manual evidence for three admin-only settings:** Branch restrictions require `admin:repository:bitbucket` (excluded), and workspace 2SV enforcement has no public Bitbucket Cloud API endpoint (enforced merge checks and required 2SV also require Bitbucket Premium). Upload a PNG or JPEG settings screenshot (or PDF, plain text, or CSV export) to Open Compliance Evidence documents and record it for `bitbucket-production-branch-restricted`, `bitbucket-approvals-required-to-merge`, or `bitbucket-workspace-2fa-required` via `POST /api/connectors/bitbucket/manual-evidence` (digests must be `sha256:<64 lowercase hex>`, and linked Evidence documents pin their exact version and verify/derive `content_digest`).
- **Emergency PR markers and retrospective approvals:** Bitbucket Cloud pull requests do not support labels (`BCLOUD-11976`). Configure `emergency_title_marker` on `bitbucket-merged-pr-approved` so emergency PRs are identified by title (recorded verbatim in the run receipt). Retrospective approvals require a well-formed Bitbucket user UUID (`{...}`) read for the connected workspace that is not the PR author, can be replaced by a later valid approval, and fail `bitbucket-merged-pr-approved` (`failed`) if still missing when `retrospective_approval_window_days` passes.
- **Rate limits:** Authenticated requests share a one-hour rolling window per user (`X-RateLimit-Limit`, `X-RateLimit-Resource`, `X-RateLimit-NearLimit`, `Retry-After`). On HTTP 429 or mid-run HTTP 401, Open Compliance stops the read immediately and records `insufficient_evidence` with rate-limit coverage details (never passing partial listings).
- **Operator parameters:** All organisation-specific parameters (`emergency_title_marker`, `retrospective_approval_window_days`, `manual_evidence_period_days`, `approved_workspace_admins`, `approved_service_accounts`, `approved_public_repositories`) start unset with no defaults. `approved_workspace_admins` and `approved_service_accounts` match strictly on immutable identifiers (`uuid`, `account_id`, or verified work email), never mutable display names; email entries configured in either list are resolved via batched `q=user.email IN (...)` lookups even when no HR roster is present.

## GitLab setup

The GitLab connector reads GitLab.com, GitLab Self-Managed, and GitLab Dedicated instances over HTTPS and records four change-approval checks: **Merged merge requests approved**, **Approval rule on production branch**, **Authors and committers cannot approve**, and **Approvals reset on new commits**. It sends only read-only API calls, and is unavailable in public demo or approval example modes.

### Connect GitLab step by step

The **Connect GitLab** form asks for one value: **Access token**, with the `read_api` scope only. Open Compliance refuses a token with any other scope.

1. For a group (**Owner**) or project (**Maintainer** or **Owner**), choose **Settings** > **Access tokens** > **Add new token**. GitLab.com requires Premium or Ultimate. A trial allows one project token and no group tokens. Self-Managed and Dedicated support both on any license. On GitLab.com Free, sign in as a dedicated user and choose your avatar > **Edit profile** > **Access** > **Personal access tokens** > **Generate token** > **Legacy token**. Project approval rules and settings require Premium or Ultimate.
2. Name it `Open Compliance`, set an expiry, choose the **Maintainer** role for a group or project token, and tick only `read_api`. Reading protected branches needs **Maintainer**: with **Reporter** or **Developer**, the production branch approval rule check reads insufficient evidence.
3. Choose **Create group access token**, **Create project access token** or **Generate token** for a personal token. Copy the token now. It is shown only once.
4. In Open Compliance, open **Connectors** > **GitLab**, choose **Connect GitLab**, paste the token and choose **Save and connect**.
5. On the **GitLab** page, choose **Connect GitLab** once more and enter your GitLab address if it is not `https://gitlab.com`. Then decide which projects are in scope.

Connected looks like this: the **GitLab** row on **Connectors** reads **Connected** and the checks show results. A token close to its expiry shows a warning on the page.

### Deployment settings, authentication, and scopes

For server-side setup, use a **project access token**, **group access token** or [dedicated user’s legacy personal access token](https://docs.gitlab.com/user/profile/personal_access_tokens/) with access to the selected projects and **only** the `read_api` scope ([GitLab access token scopes](https://docs.gitlab.com/security/tokens/access_token_scopes/)) and store it in an operator-managed regular file on the server (the JSON `connect` request uses the configured credential):

| Setting | Purpose |
| --- | --- |
| `OPEN_COMPLIANCE_GITLAB_WORKSPACE` | Private workspace ID that owns the GitLab connector |
| `OPEN_COMPLIANCE_GITLAB_TOKEN_FILE` | Path to an operator-managed regular file (at most 64 KiB) holding the `read_api`-only access token (validated at startup and read when connecting). With Docker Compose, add `deploy/compose/gitlab.yaml` alongside `compose.encryption-secret.yaml` and set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/gitlab_token` |
| `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` | Readable file with at least 32 bytes used to seal the token at rest in PostgreSQL; wiped on disconnect |

Open Compliance inspects token scopes via `GET /api/v4/personal_access_tokens/self` and refuses any token whose scope list is not strictly `["read_api"]` (rejecting both write scopes such as `api` / `write_repository` and extra read scopes such as `read_user` or `read_repository`). To switch GitLab instances (`baseUrl`), disconnect first (on **Connectors** or via `POST /api/connectors/gitlab/disconnect`), then connect the new instance.

| Scope / Role | Access | Used by |
| --- | --- | --- |
| `read_api` | Read-only | Token scope/expiry self-check, projects and default branches, project members (`GET /api/v4/projects/:id/members/all`), merged merge requests, approvals, diff versions, system notes, project approval rules, and project approval settings |
| Project **Maintainer** role (or Owner / custom `admin_protected_branch`) | Read-only via `read_api` | Reading protected branch names via `GET /api/v4/projects/:id/protected_branches` ([GitLab Protected Branches API](https://docs.gitlab.com/api/protected_branches/)). A Reporter or Developer token with `read_api` can still collect `gitlab-merged-mr-approved`, while `gitlab-approval-rule-on-production-branch` records `insufficient_evidence` (`missing_permission`) when protected branches cannot be read |

### GitLab.com plan tiers, self-managed TLS, and limits

- **GitLab.com paid-tier note:** Project access tokens and group access tokens on GitLab.com require **Premium or Ultimate** ([project access tokens](https://docs.gitlab.com/user/project/settings/project_access_tokens/), [group access tokens](https://docs.gitlab.com/user/group/settings/group_access_tokens/)). On GitLab.com Free, create a dedicated read-only personal access token with `read_api` only. Project approval rules (`GET /projects/:id/approval_rules`) and project approval settings (`GET /projects/:id/approvals`) are also **Premium or Ultimate** features ([merge request approvals API](https://docs.gitlab.com/api/merge_request_approvals/)). On GitLab.com Free, `gitlab-merged-mr-approved` still collects merged MRs, approvals, and diff versions, while the three approval-rule and settings checks record `insufficient_evidence` (`out_of_licence`: `"approval rules not available on this plan"`).
- **Self-Managed base URL and private CA TLS:** Supply `baseUrl` as an `https://` origin when connecting via `POST /api/connectors/gitlab/connect` (plain HTTP is rejected and TLS certificate verification is always enabled). In production HTTPS deployments, `baseUrl` refuses loopback, unspecified, and link-local/metadata hosts or resolved IP addresses while allowing private network addresses (RFC 1918 / ULA) commonly used by self-managed GitLab. If your self-managed instance uses an internal or private certificate authority, supply the PEM-encoded CA certificate bundle in `caCertPem`; Open Compliance validates the PEM (skipping standard `#` comment lines) and adds it to the TLS root store without disabling certificate verification.
- **Token expiry warning:** Each run checks `expires_at` from `GET /api/v4/personal_access_tokens/self` ([personal access tokens API](https://docs.gitlab.com/api/personal_access_tokens/#self-inform)) and records a connector health warning whenever the token expires within the connection's `tokenExpiryWarningDays` setting (`0..=400`, bounded by GitLab's documented maximum access-token lifetime) or before the next scheduled run, without changing check outcomes.
- **Published API limits:** Open Compliance uses offset pagination up to `per_page=100` following consecutive `x-next-page` / `Link` `rel="next"` headers ([GitLab REST API pagination](https://docs.gitlab.com/api/rest/)). GitLab.com Free enforces 5,000 requests per hour and 100 requests per minute per authenticated user ([GitLab.com rate limits](https://docs.gitlab.com/user/gitlab_com/rate_limits/)); Self-Managed limits are set by the instance administrator. On HTTP 429 or HTTP 401, Open Compliance stops the read immediately and records `insufficient_evidence` (`rate_limit` / `authentication`, never passing partial listings).
- **Operator parameters and retrospective approvals:** `emergency_label`, `retrospective_approval_days`, and `required_approvals` start unset with no defaults; leaving `required_approvals` unset causes `gitlab-approval-rule-on-production-branch` to record `insufficient_evidence` naming `required_approvals`. On save, `required_approvals` enforces GitLab's documented range of `1..=100` required approvals (`min >= 1`, `max <= 100`, `min <= max`). Retrospective approvals for emergency merge requests require a well-formed GitLab username read for that project that is not the MR author, can be replaced by a later valid approval, and fail `gitlab-merged-mr-approved` (`failed`) if still missing when `retrospective_approval_days` passes. (`tokenExpiryWarningDays` is a connection/schedule setting rather than a test parameter.)

## BambooHR setup

The BambooHR connector reads one BambooHR company's unfiltered employee directory (`GET /api/v1/employees?fields=workEmail,hireDate,terminationDate,departmentName,reportsToId&page[limit]=2500`), publishes the people roster to the workspace's shared HR roster (`hr_rosters`) for all downstream offboarding and account-linking checks, lists joiners and leavers for any period an operator chooses, and runs **BambooHR people roster is complete and current** (`bamboohr.roster-complete@1`). It issues read-only `GET` requests only, keeps zero personal PII (`homeEmail`, `birthDate`, `addressLine1`, `payRate`, `ssn`), and is unavailable in public demo mode.

### Connect BambooHR step by step

The **Connect BambooHR** form asks for **Company subdomain** and an **API key** (or an OAuth access token).

1. **Company subdomain:** the part before `.bamboohr.com` in your BambooHR address.
2. Create a dedicated BambooHR user with a custom **View-only** access level that can see every field in [Credentials, scopes, and read-only verification](#credentials-scopes-and-read-only-verification).
3. For an API key, sign in as that user, [click your name in the lower left](https://documentation.bamboohr.com/docs/getting-started) and choose **API Keys** > **Add New Key**. Name it `Open Compliance` and copy the key (shown once). Skip key creation if you already have an OAuth access token for that user with the [`employee` scope](https://documentation.bamboohr.com/reference/list-employees).
4. In Open Compliance, open **Connectors** > **BambooHR**, choose **Connect BambooHR** and enter the company subdomain. Fill in only one of **API key** and **OAuth access token**, then choose **Save and connect**.

Connected looks like this: the **BambooHR** row on **Connectors** reads **Connected**, and the roster check shows a result. The roster then feeds the leaver checks of other connectors.

### Combining multiple HR sources

A workspace may connect **one or more HR connectors** (`Rippling`, `BambooHR`, and `Deel`) at the same time — for example employees in BambooHR and contractors in Deel. Open Compliance composes all connected, non-disconnected HR rosters into one shared people roster (`hr_rosters`) for every downstream offboarding, account-linking, policy-distribution, and people-joins check:

- People with disjoint work emails are included with their HR source provenance; every check's evidence names which HR system(s) a person came from.
- When the same work email appears in two connected HR systems, a person is treated as a leaver only when **no** connected HR system shows them active (active overrides leaver across systems).
- Conflicting statuses (such as active vs not started), conflicting start dates, conflicting leaver end dates, unmapped statuses, or duplicate work emails are never guessed — they are recorded as conflicts so checks fail closed (`insufficient_evidence`) until resolved.
- If any connected HR connector has not yet collected a complete roster, downstream checks fail closed naming the incomplete HR source until it collects cleanly or is disconnected on **Connectors**.

To retire an old HR connector, disconnect it on **Connectors** (`POST /api/connectors/inventory/{provider}/disconnect`). Once disconnected, downstream checks immediately stop reading its roster rows while preserving historical checks and receipts.

### Credentials, scopes, and read-only verification

BambooHR supports two mutually exclusive authentication modes — configure strictly one:

- **API key (`OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE`):** Sent as HTTP Basic Auth (`Authorization: Basic base64("{api_key}:x")`). API keys must not contain `:`, whitespace, newlines, or control characters.
- **OAuth 2.0 access token (`OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE`):** Sent as `Authorization: Bearer {access_token}`.

Setting both credential file variables at the same time is refused at startup and reported by `check-deployment --live` and **Setup check**.

| Scope | Status | What it lets the connector read |
| --- | --- | --- |
| `employee` | OAuth only | Each employee's ID, status, hire date, termination date, work email, department, job title, and manager ([GET /api/v1/employees](https://documentation.bamboohr.com/reference/list-employees)). |

The API key inherits the user's access. The connector reads no training, onboarding or user account endpoints and does not refresh OAuth tokens. It needs no additional scopes for those operations.

- **Read-only access-level caveat:** BambooHR's API documentation still lists plain `employee` on write endpoints (`POST /api/v1/employees/{id}`), and an API key inherits its BambooHR user's access level. Create a **dedicated BambooHR service user** with a **custom View-only access level** granting view access to every required roster field (`status`, `hireDate`, `terminationDate`, `workEmail`, `departmentName`, `jobTitleName`, `reportsToId`) and **no Edit permissions** on any employee field. Before production use, verify in your BambooHR tenant that employee update requests using this credential return HTTP `403` while `GET /api/v1/employees` succeeds.
- **Plan note:** BambooHR offers `Core`, `Pro`, and `Elite` plans; BambooHR does not publish a minimum plan tier for Open API access. Confirm Open API entitlement with BambooHR if your tenant returns HTTP `403` or `404`.

### Connect the server

Put only the API key or OAuth access token in a server file readable by the app container's UID 10001 and mount it read-only. The file is read fresh at the start of every run so credential rotation needs no restart.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE` | Private workspace ID that owns the BambooHR connector (never `demo`). |
| `OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN` | BambooHR company subdomain (letters, digits, and hyphens only; used to build `https://{subdomain}.bamboohr.com`). |
| `OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE` | Path to a readable server file holding the BambooHR API key (mutually exclusive with `OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE`). With Docker Compose and `deploy/compose/bamboohr.yaml`, set this in `.env` to the host path. |
| `OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE` | Path to a readable server file holding the BambooHR OAuth 2.0 Bearer access token (mutually exclusive with `OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE`). |

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/bamboohr.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/bamboohr.yaml up -d
```

### People roster, restricted fields, and offline replay

Each run reads the full cursor-paged listing (`page[limit]=2500`, following `meta.page.nextCursor` via `page[after]`, capped at 1,000 pages and the run lease deadline). If any employee row reports one of the 8 watched fields (`employeeId`, `status`, `hireDate`, `terminationDate`, `workEmail`, `departmentName`, `jobTitleName`, `reportsToId`) in `_restrictedFields`, the run stops with `insufficient_evidence` (`missing_permission`) and marks the roster incomplete; unwatched fields such as `photoUrl` are ignored. Empty listings (`0` employees), pagination gaps, cursor loops, and listings returning fewer distinct employees than `max(meta.total)` also record `insufficient_evidence` and mark the roster incomplete so downstream offboarding checks never decide on partial or empty data.

Every run stores a full receipt (`bamboohr_runs.receipt`, with no credentials or personal PII) that replays offline, and exports a portable `open-compliance.connector-check.v1` check record verified by `open-compliance-api verify-connector-check`.

## Deel setup

The Deel connector reads one Deel organization's unfiltered people directory (`GET /rest/people?offset={offset}` against `https://api.letsdeel.com`), publishes the people roster to the workspace's shared HR roster (`hr_rosters`) for all downstream offboarding and account-linking checks, lists joiners and leavers for any period an operator chooses, and runs **Deel people roster is complete and current** (`deel.roster-complete@1`). It issues read-only `GET` requests only, discards all personal PII (`personal` email addresses, `birth_date`, `addresses`, `payment`, `nationalities`, `additional_details`) immediately at decode time, and is unavailable in public demo mode.

### Connect Deel step by step

The **Connect Deel** form asks for one value: **Organization API token**.

1. Sign in as an [Org Admin or IT Developer Admin](https://help.letsdeel.com/hc/en-gb/articles/8801712601233-How-To-Use-Deel-API) with `developer_center.manage` after the organization completes Customer Due Diligence. Open [All Settings (gear icon) > Services > Developer > Tokens](https://developer.deel.com/api/authentication). Choose **Create token** (**Generate new token** in the earlier interface). Enter a **Token name** and select **Organization token**.
2. Under **Access**, choose **Read-only**. In **Limits and privacy**, turn on **Hide compensation data** and leave **Hide personally identifiable information** off so the roster includes work emails. Check **Expires**. The redesigned drawer defaults to 90 days.
3. Review the settings and choose **Create token**. Copy the token from **Token created** before choosing **Done**. Deel shows it only once.
4. In Open Compliance, open **Connectors** > **Deel**, choose **Connect Deel**, paste the token and choose **Save and connect**.

Creating a token needs Deel's Customer Due Diligence check to be complete and the `developer_center.manage` permission. Connected looks like this: the **Deel** row on **Connectors** reads **Connected** and the roster check shows a result.

### Combining multiple HR sources

A workspace may connect **one or more HR connectors** (`Rippling`, `BambooHR`, and `Deel`) at the same time — for example employees in BambooHR and contractors in Deel. Open Compliance composes all connected, non-disconnected HR rosters into one shared people roster (`hr_rosters`) for every downstream offboarding, account-linking, policy-distribution, and people-joins check:

- People with disjoint work emails are included with their HR source provenance; every check's evidence names which HR system(s) a person came from.
- When the same work email appears in two connected HR systems, a person is treated as a leaver only when **no** connected HR system shows them active (active overrides leaver across systems).
- Conflicting statuses (such as active vs not started), conflicting start dates, conflicting leaver end dates, unmapped statuses, or duplicate work emails are never guessed — they are recorded as conflicts so checks fail closed (`insufficient_evidence`) until resolved.
- If any connected HR connector has not yet collected a complete roster, downstream checks fail closed naming the incomplete HR source until it collects cleanly or is disconnected on **Connectors**.

To retire an old HR connector, disconnect it on **Connectors** (`POST /api/connectors/inventory/{provider}/disconnect`). Once disconnected, downstream checks immediately stop reading its roster rows while preserving historical checks and receipts.

### Organization API token, Read-only preset scopes, and CDD requirements

Create an **Organization API token** in Deel Developer Center using the **`Read-only`** preset (Organization tokens survive staff turnover and keep immutable scopes):

| Scope | Status | What it lets the connector read |
| --- | --- | --- |
| `people:read` | Required today | Lists every person in the organization with status, start and completion dates, work email, manager, department, and job title (`GET /rest/people`). |
| `worker:read` | Included in `Read-only` preset | [List of People](https://developer.deel.com/api/stable/hris-endpoints/people/get-people) lists this alongside `people:read` for the same roster request. |
| `contracts:read` | Included in `Read-only` preset (future) | Signed worker and client contracts; not read by the people roster check today. |
| `screenings:read` | Included in `Read-only` preset (future) | Identity verification (KYC) and AML screening records; not read by the people roster check today. |

- **Customer Due Diligence (CDD) requirement:** Creating Deel API tokens requires a completed **Customer Due Diligence (CDD)** check for the organization and the `developer_center.manage` permission. If Deel returns HTTP `403` when creating a token, contact your Deel representative to confirm CDD completion.
- **Privacy toggles:** Enable **Hide compensation data** when generating the token. Do **not** enable **Hide personally identifiable information** — hiding work emails causes the connector to detect redacted or omitted work emails and mark the roster incomplete (`insufficient_evidence`).
- **Token expiry:** Check the expiry shown in Deel and rotate the token before that date. The server reads the token file on each run.

The optional [`organizations:read` lookup](https://developer.deel.com/api/stable/endpoints/organizations/get-organizations) verifies the organization so you can replace the credential later without removing the connection, and is not required for collection or any check.

### Connect the server

Put only the Organization API token in a server file readable by the app container's UID 10001 and mount it read-only.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_DEEL_WORKSPACE` | Private workspace ID that owns the Deel connector (never `demo`). |
| `OPEN_COMPLIANCE_DEEL_TOKEN_FILE` | Path to a readable server file holding the Deel Organization API token. With Docker Compose and `deploy/compose/deel.yaml`, set this in `.env` to the host path. |

```sh
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/deel.yaml run --rm --no-deps app check-deployment
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/deel.yaml up -d
```

### Rate limits, offset pagination, and offline replay

Deel enforces **5 requests per second per organization** (rolling 1-second window) and does not return rate-limit headers on HTTP `429`. Open Compliance spaces consecutive page requests by at least 200 ms and retries HTTP `429` with `Retry-After` if present or exponential backoff within the run lease deadline.

Each run reads the full offset-paged listing (`GET /rest/people?offset={offset}`, sending `X-Version: 2026-01-01` and omitting `limit` so Deel applies its server page size, capped at 1,000 pages and the run lease deadline) and verifies `max(page.total_rows)` across all pages. Redaction sentinels (`***`, `[REDACTED]`, `REDACTED`), population-wide omission of required roster keys across every person, empty listings (`0` people), pagination gaps, and listings returning fewer distinct people than `max(page.total_rows)` record `insufficient_evidence` and mark the roster incomplete so downstream offboarding checks never decide on partial or empty data.

Every run stores a full receipt (`deel_runs.receipt`, with no API token or personal PII) that replays offline, and exports a portable `open-compliance.connector-check.v1` check record verified by `open-compliance-api verify-connector-check`.

## Datadog setup

The Datadog connector reads one Datadog organization over HTTPS using an Organization API Key (`DD-API-KEY`) and a service-account Application Key (`DD-APPLICATION-KEY`) supplied through the connection form or private server files, and runs **Datadog log retention, archives and detection rules** (`datadog-log-retention-archives-and-detection-rules@1`). It issues strictly HTTP `GET` requests, disables redirects so credentials can never cross origins, refuses untrusted hosts outside Datadog's nine official sites, and writes nothing to Datadog. The connector is unavailable in public demo mode.

### Connect Datadog step by step

The **Connect Datadog** form requires **Site**, **API key** and **Application key**. A service access token cannot replace the two keys. Log checks require Log Management. Cloud SIEM is optional.

1. Find your [Datadog site parameter](https://docs.datadoghq.com/getting_started/site/) in the table below. For example, use `datadoghq.eu` for `app.datadoghq.eu` and keep the region in `us5.datadoghq.com`.
2. Follow [Create a read-only service account and keys](#create-a-read-only-service-account-and-keys) below.
3. In Open Compliance, open **Connectors** > **Datadog**, choose **Connect Datadog**, enter the site and both keys, then choose **Save and connect**.

The **Datadog** row on **Connectors** shows **Connected** once connected. Check the result after the first run.

### Create a read-only service account and keys

The person setting up Datadog needs **Service Account Write** to create the account and scope its key, **User Access Manage** to create a role and **API Keys Write** to create an API key. The Datadog Admin Role includes these permissions. Keep them off the connector's role.

1. In **Organization Settings > Roles**, enable custom roles from the gear menu if needed. Choose **New Role**, name it and select only the four [Datadog permissions](#datadog-permissions), removing unrelated defaults. For restricted archives in scope, include this role in each archive's access list.
2. In **Organization Settings > Service Accounts**, choose **New Service Account**. Enter a name such as `open-compliance-read-only` and an email address. Select the role under **Assign Roles** and choose **Create Service Account**.
3. Select the service account to open its side panel. Under **Application Keys**, choose **New Key**, name it and scope it to the same four read permissions. Choose **Create Key** and copy the key securely before closing the dialog. Datadog shows the value only once. If using the built-in **Datadog Read Only Role**, always scope the key to exclude raw log access.
4. In **Organization Settings > API Keys**, select an existing organization API key or choose **New Key**, enter a unique name and choose **Create API key**. Copy the API key.

For server configuration instead of the form, save each key alone in its own private regular file readable only by the app container's UID 10001 (mode `0400` or `0600`), for example `/secure/open-compliance/datadog-api-key` and `/secure/open-compliance/datadog-app-key`. Each run reads both files again, so rotating either key requires no server restart.

### Datadog settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_DATADOG_WORKSPACE` | The private workspace that owns the Datadog connector (`demo` is refused). |
| `OPEN_COMPLIANCE_DATADOG_SITE` | One of Datadog's nine official site parameters (see table below); Open Compliance maps it deterministically to `https://api.<site>`. |
| `OPEN_COMPLIANCE_DATADOG_API_KEY_FILE` | Server-side path to a regular file holding only the Datadog Organization API Key (`DD-API-KEY`). With Docker Compose and `deploy/compose/datadog.yaml`, set both key variables in `.env` to their host file paths; the overlay mounts them read-only inside the container at `/run/secrets/datadog_api_key` and `/run/secrets/datadog_app_key`. |
| `OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE` | Server-side path to a regular file holding only the Datadog service-account Application Key (`DD-APPLICATION-KEY`). |

### Supported Datadog sites

| Site label | `OPEN_COMPLIANCE_DATADOG_SITE` | API origin |
| --- | --- | --- |
| `US1` | `datadoghq.com` | `https://api.datadoghq.com` |
| `US3` | `us3.datadoghq.com` | `https://api.us3.datadoghq.com` |
| `US5` | `us5.datadoghq.com` | `https://api.us5.datadoghq.com` |
| `EU1` | `datadoghq.eu` | `https://api.datadoghq.eu` |
| `AP1` | `ap1.datadoghq.com` | `https://api.ap1.datadoghq.com` |
| `AP2` | `ap2.datadoghq.com` | `https://api.ap2.datadoghq.com` |
| `UK1` | `uk1.datadoghq.com` | `https://api.uk1.datadoghq.com` |
| `US1-FED` | `ddog-gov.com` | `https://api.ddog-gov.com` |
| `US2-FED` | `us2.ddog-gov.com` | `https://api.us2.ddog-gov.com` |

### Datadog permissions

| Permission | Endpoint | What it lets the connector read | When missing |
| --- | --- | --- | --- |
| `logs_read_config` | `GET /api/v1/logs/config/indexes` | Read log index names, filters, Standard and Flex Logs retention days, and daily rate-limit status without reading raw log contents. | Check records `insufficient_evidence` (`missing_permission`) naming `logs_read_config`; connection health becomes degraded. |
| `logs_read_archives` | `GET /api/v2/logs/config/archives` | Read configured log archive destinations (S3, Azure Blob, GCS), queries, and archive delivery health state (`WORKING`, `FAILING`, `UNKNOWN`). Archive `integration` credentials are dropped during decoding and never stored. | Check records `insufficient_evidence` (`missing_permission`) naming `logs_read_archives`; connection health becomes degraded. |
| `security_monitoring_rules_read` | `GET /api/v2/security_monitoring/rules` | List Cloud SIEM security detection rules, enabled states, rule types, and case severities. | Check records `insufficient_evidence` (`missing_permission`) naming `security_monitoring_rules_read`; connection health becomes degraded. |
| `monitors_read` | `GET /api/v1/monitor` | List Datadog alerting monitors (including log, audit, and event alert monitors), active/muted status, and overall alert state. | Check records `insufficient_evidence` (`missing_permission`) naming `monitors_read`; connection health becomes degraded. |

Raw log read permissions (`logs_read_data`, `logs_read_index_data`) are never requested by Open Compliance. Because Datadog's built-in **`Datadog Read Only Role`** grants both `logs_read_data` and `logs_read_index_data` by default, use a custom role with only the four permissions above or scope the Application Key strictly to those four permissions so raw log events stay unreadable.

### Test settings, schedule, troubleshooting and disconnect

- **Required log retention period (`min_log_retention_days`):** Set this parameter on the **Datadog log retention, archives and detection rules** test's **Settings** page under **Tests**. It starts unset with no invented default; while unset (and no definitive failure such as missing archives or zero detection rules is observed), the check records `insufficient_evidence` (`setting_not_set`) without degrading connection health. Per Datadog's Logs Indexes schema, `num_flex_logs_retention_days` is the **total** retention across Standard and Flex tiers (not additive with `num_retention_days`), so Open Compliance evaluates each index's effective retention as `max(num_retention_days, num_flex_logs_retention_days)`.
- **Unlicensed Cloud SIEM vs Log Management (`HTTP 404` / entitlement `403`):** If the organization does not have Cloud SIEM provisioned and page 0 of `GET /api/v2/security_monitoring/rules` returns HTTP `404` or an entitlement `403`, Open Compliance treats Cloud SIEM detection rules as empty (`0`) without recording `out_of_licence` or degrading connection health, and lets readable log, audit, or event alert monitors decide (`passed` when at least one is active, `failed` when none are active, or `insufficient_evidence` if monitors could not be read). A mid-pagination `404` on page `> 0` still records `pagination_gap`. Unlicensed Log Management indexes or archives (`GET /api/v1/logs/config/indexes` or `GET /api/v2/logs/config/archives` returning `404` or entitlement `403`) continue to record `insufficient_evidence` (`out_of_licence`) and degraded health.
- **Revoked or invalid keys vs missing permissions:** Each run first validates `DD-API-KEY` with `GET /api/v1/validate`. HTTP `401` or auth-failure `403` records `Revoked` health (`credentials_refused`) without reporting false missing RBAC permissions. Because `GET /api/v1/validate` verifies only `DD-API-KEY`, if all four resource endpoints return bare `403 {"errors": ["Forbidden"]}` with no permission text, Open Compliance conservatively classifies the run as `Revoked` (`credentials_refused`) rather than assuming missing RBAC scopes; check both the Application Key's active status and its role/key scopes if this occurs.
- **Rate limits and pagination:** On HTTP `429`, the client honors `X-RateLimit-Reset` first, then `Retry-After`, falling back to bounded exponential backoff within the run's lease deadline. Mid-pagination errors, duplicate IDs, or truncated pages record `insufficient_evidence` (`pagination_gap`), never `passed`.
- **Schedule, disconnect and offline replay:** Start a manual run via `POST /api/connectors/datadog/runs` or configure a 1–168 hour recurring schedule via `POST /api/connectors/datadog/schedule`. Disconnecting `datadog` on **Connectors** (`POST /api/connectors/inventory/datadog/disconnect`) stops manual runs, schedule enablement, and scheduled runs immediately while preserving historical checks and receipts; reconnecting restores collection. Every run records a full receipt and portable connector check (`POST /api/checks/{id}/connector-record`) that replays deterministically offline with `open-compliance-api verify-connector-check <file> <sha256:digest>`.

## KnowBe4 setup

The KnowBe4 connector reads one KnowBe4 KSAT console over HTTPS using the read-only **KnowBe4 Reporting API**, joins non-archived training enrolments against the workspace's latest recorded HR people roster, and runs the **Every active person completed security awareness training within the required window** check (`knowbe4-training-completion@1`). All 24 endpoints on the KnowBe4 Reporting API are `GET`-only; Open Compliance never writes to KnowBe4. The connector is unavailable in public demo mode.

### Connect KnowBe4 step by step

The **Connect KnowBe4** form asks for **Reporting API address** and **Reporting API key**. The Reporting API needs a Platinum, Diamond, SAT Foundations or SAT Advanced subscription.

1. **Reporting API address:** by your KnowBe4 region: `https://us.api.knowbe4.com`, `https://eu.api.knowbe4.com`, `https://ca.api.knowbe4.com`, `https://uk.api.knowbe4.com` or `https://de.api.knowbe4.com`.
2. In KSAT, select your email address in the upper right, then **Account Settings** > **Account Integrations** > **API**. Turn on **Enable Report API Access**. Open **Reporting API** and select **+ Create New API Token**. Enter a name, enable **Status** and select **Create Token**. [Click the token to copy it](https://support.knowbe4.com/hc/en-us/articles/115016090908-Reporting-API-Overview) before closing the window. You cannot view the full token again. Never use the User Event API key.
3. In Open Compliance, open **Connectors** > **KnowBe4**, choose **Connect KnowBe4**, fill both values and choose **Save and connect**.

The training check also needs a people roster from an HR connector. Connected looks like this: the **KnowBe4** row on **Connectors** reads **Connected** and the training check shows a result.

### Subscription requirement and Reporting API token

1. Confirm your KnowBe4 KSAT subscription is on **Platinum**, **Diamond**, **SAT Foundations**, or **SAT Advanced**. The KnowBe4 Reporting API is only included on those plans; lower plans refuse Reporting API requests with HTTP `403`, which records `insufficient_evidence` (`out_of_licence`).
2. Follow [step 2 above](#connect-knowbe4-step-by-step) to create and copy the **Reporting API** bearer token.
3. **Never use a User Event API key.** KnowBe4 issues a separate write-capable User Event API key (`POST /v1/events`); Open Compliance only authenticates with the read-only Reporting API Bearer token and issues strictly `GET` requests:

   | Endpoint | What it lets the connector read |
   | --- | --- |
   | `GET /v1/account` | Console name, subscription level, and account metadata. |
   | `GET /v1/users?cursor=0&per_page=500` | Active and archived KnowBe4 users (`id`, `email`, `aliases`, `status`, `department`) so active accounts match HR work emails and archived accounts never cause false duplicates. |
   | `GET /v1/training/campaigns?exclude_percentages=true&cursor=0&per_page=500` | Training campaigns (`campaign_id`, `name`, `status`) so `Cancelled` campaigns are ignored. |
   | `GET /v1/training/enrollments?exclude_archived_users=true&include_campaign_id=true&include_store_purchase_id=true&include_employee_number=true&cursor=0&per_page=500` | Training enrolment records (`enrollment_id`, `user`, `campaign_id`, `campaign_name`, `module_name`, `status`, `enrollment_date`, `completion_date`) for non-archived users. |

The Reporting API Bearer token stays in memory for each run only. It is never stored in PostgreSQL, logged, returned in HTTP responses, or written to receipts or checks, and redirects are disabled (`reqwest::redirect::Policy::none()`) so the `Authorization` header can never be forwarded elsewhere.

### Connect the server

Store only the Reporting API Bearer token in a file on the server readable by the app container's UID 10001 (mode `0400` or `0600`) and mount it read-only. The file is read fresh at the start of each run, so rotating the token by replacing the file needs no restart.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_KNOWBE4_WORKSPACE` | The workspace that owns the connector (never `demo`). |
| `OPEN_COMPLIANCE_KNOWBE4_BASE_URL` | One of the five official KnowBe4 HTTPS regional Reporting API origins with no path, query, fragment, port, or userinfo: `https://us.api.knowbe4.com` (US), `https://eu.api.knowbe4.com` (EU), `https://ca.api.knowbe4.com` (CA), `https://uk.api.knowbe4.com` (UK), or `https://de.api.knowbe4.com` (DE). |
| `OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE` | The container path of the file holding the KnowBe4 Reporting API Bearer token. With Docker Compose and `deploy/compose/knowbe4.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/knowbe4_api_key`. |

An operator starts a manual run with `POST /api/connectors/knowbe4/runs` and saves a recurring schedule of 1 to 168 hours with `POST /api/connectors/knowbe4/schedule`. Nothing runs on a schedule until an operator enables it. Disconnecting `knowbe4` in the connector inventory (`POST /api/connectors/inventory/knowbe4/disconnect`) stops manual and scheduled runs immediately while preserving all historical runs, checks, and receipts; `POST /api/connectors/inventory/knowbe4/reconnect` allows runs again.

### HR roster prerequisite and test settings

This connector reads no HR system directly. Each run reads the latest people roster recorded for the same workspace by an HR connector (such as Rippling; see [Rippling setup](#rippling-setup)). Without a recorded roster, when the latest roster is incomplete, or when no active people exist on the roster, the run records `insufficient_evidence` naming why.

Active HR people are matched case-insensitively by work email against active KnowBe4 users (`email` and `aliases`), falling back to non-cancelled enrolment emails when a user is absent from `/v1/users`. `Cancelled` campaigns are ignored. Any `Past Due` non-cancelled enrolment fails the person regardless of other completions; unrecognized enrolment statuses, expired completions alongside undated completions, missing work emails, collisions across multiple active people/users, or anonymized KnowBe4 consoles stay undecided (`insufficient_evidence`) rather than passing. Onboarding grace applies only to newly hired people with zero completions yet and never excuses `Past Due` or expired completions. Unmatched active HR people and unmatched active KnowBe4 users (with their HR status when known) are reported separately on the KnowBe4 screen.

Configure the three parameters for `knowbe4-training-completion@1` on the test's **Settings** page under **Tests**. Because no single compliance framework mandates one universal training window or onboarding grace period, all three start unset:

| Setting | Parameter name | Meaning | Default |
| --- | --- | --- | --- |
| Training completion window | `trainingWindowDays` (`training_window_days`) | Maximum whole days (`>= 1`) since a person's most recent qualifying training completion for it to count as current. | None (unset until an operator sets it) |
| Onboarding grace period | `onboardingGraceDays` (`onboarding_grace_days`) | Whole days (`>= 0`) after an active person's HR start date before an uncompleted hire fails; `0` means due the day after their start date. | None (unset until an operator sets it) |
| Excluded work emails | `excludedEmails` (`excluded_emails`) | Work email addresses of active people approved as exempt or out of scope for training. | None (unset until an operator sets it or confirms none) |

### Pagination, rate limits, health and replay

- Every list endpoint uses KnowBe4 cursor pagination (`cursor=0&per_page=500`, never legacy `page=` offset pagination) and follows next-cursor headers, same-origin `Link: rel="next"`, or JSON envelope cursors until complete. Repeated cursors, cross-origin or wrong-path `Link` URLs, full 500-item pages omitting a next cursor, and mid-pagination errors fail closed as `insufficient_evidence` (`pagination_gap`), never a pass.
- KnowBe4 publishes Reporting API limits of up to **4 requests per second**, **2,000 requests per day**, and a burst limit of 50 requests per minute. On HTTP `429`, Open Compliance retries up to its backoff budget honoring `Retry-After` when present and records `insufficient_evidence` (`rate_limit`) if throttling persists.
- HTTP `401` marks connection health `revoked` without reporting a missing permission. HTTP `403` indicating an excluded plan/subscription records `out_of_licence`; any other HTTP `403` records `missing_permission`.
- Each run stores a full receipt (including the HR roster snapshot read when the run started) and records a portable connector check mapped to the **Security awareness training** (`awareness-training`) starter control. Both replay deterministically offline within the 64 KiB portable check export budget (see [Replay a connector check](#replay-a-connector-check)).

## 1Password setup

The 1Password connector lists active and suspended 1Password users and 120-day MFA and sign-in audit event metadata through a read-only OAuth 2.0 API client, joins them against the workspace's latest recorded HR people roster, and runs two checks: **1Password workforce enrolment and leaver suspension** (`onepassword-enrolment-and-leavers@2`) and **1Password active accounts have no unremediated MFA disable events** (`onepassword-mfa-not-disabled@1`). It requires **1Password Business** or **1Password Enterprise Password Manager** (not 1Password Teams), calls only read endpoints (`POST /v1/oauth/token`, `GET /v1/accounts/{account}/users`, and `GET /v3/accounts/{account}/audit-events`), and writes nothing to 1Password. **No vault item contents, concealed fields, or secrets are ever requested, read, or stored.** The connector is unavailable in public demo mode.

### Connect 1Password step by step

The **Connect 1Password** form asks for **API address**, **Account ID**, **Client ID** and **Client secret**. You need permission to manage integrations in 1Password Business or Enterprise, for example as an owner, administrator or Security group member.

1. **API address:** by your 1Password region: `https://api.1password.com` (US), `https://api.1password.ca`, `https://api.1password.eu` or `https://api.ent.1password.com`.
2. **Account ID:** in the 1Password admin console, the 26 uppercase letters and digits shown for your account.
3. Open **Integrations**. If you already have integrations, select **Directory**. Choose **OAuth Application** > **Client credentials** > **Next**. Name the application and select only **View users** and **View audit events** (the scopes `users.view` and `audit-events.view` in [Create the OAuth 2.0 API client](#create-the-oauth-20-api-client)).
4. Choose **Next**. Copy the **Client ID** and **Client secret**. The secret is shown once.
5. In Open Compliance, open **Connectors** > **1Password**, choose **Connect 1Password**, fill the values and choose **Save and connect**.

Accounts that use automated provisioning cannot list users through this API; those checks then read insufficient evidence. Connected looks like this: the **1Password** row on **Connectors** reads **Connected** and the checks show results.

### Create the OAuth 2.0 API client

1. Under **Integrations**, select **Directory** if you already have integrations. Choose **OAuth Application** > **Client credentials** > **Next** and name the application Open Compliance. After selecting the scopes below, choose **Next** and note your 26-character uppercase alphanumeric **Account ID** (for example `WX52YXL2MVEPBK43P3R4XMWKXI`), **Client ID**, and **Client Secret**.
2. Grant only the following two read-only scopes:

   | Scope | UI label | What it lets the connector read |
   | --- | --- | --- |
   | `users.view` | View users | Lists active and suspended 1Password users (`GET /v1/accounts/{account}/users`) to match active workforce enrolment, leaver suspension, unmatched accounts, and active-account MFA status. |
   | `audit-events.view` | View audit events | Reads 1Password audit events (`GET /v3/accounts/{account}/audit-events`, 120-day lookback) to judge unremediated MFA-disable events and record sign-in metadata; no vault item contents or secrets are read or stored. |

   Never grant any user-management, group-management, or vault-item write or read scope.

Each run exchanges the client ID and client secret at `POST {base_url}/v1/oauth/token` using HTTP Basic authentication only (`grant_type=client_credentials`) for a short-lived bearer token (15-minute lifetime, `900` seconds). Tokens stay in memory for that run only. Neither the client secret nor any bearer access token is stored in PostgreSQL, written to logs, returned in HTTP responses, or recorded in receipts or checks.

### Connect the server

Store only the client secret in a file on the server readable by the app container's UID 10001 (mode `0400` or `0600`) and mount it read-only. The file is read fresh at the start of each run so rotating the secret by replacing the file needs no restart.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE` | The workspace that owns the connector (never `demo`). |
| `OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL` | One of the four official 1Password regional HTTPS origins, with no path: `https://api.1password.com` (`1Password.com (US)`), `https://api.1password.ca` (`1Password.ca (CA)`), `https://api.1password.eu` (`1Password.eu (EU)`), or `https://api.ent.1password.com` (`ent.1password.com (Enterprise)`). |
| `OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID` | Your 26-character uppercase alphanumeric 1Password Account ID (`A-Z0-9`). |
| `OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID` | The 1Password OAuth client ID (no whitespace or `:`). |
| `OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE` | The container path of the file holding the 1Password OAuth client secret. With Docker Compose and `deploy/compose/onepassword.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/onepassword_client_secret`. |

An operator starts a manual run with `POST /api/connectors/onepassword/runs` and saves a recurring schedule of 1 to 168 hours with `POST /api/connectors/onepassword/schedule`. Nothing runs on a schedule until an operator enables it. Disconnecting `onepassword` in the connector inventory (`POST /api/connectors/inventory/onepassword/disconnect`) stops manual and scheduled runs immediately while preserving all historical runs, checks, and receipts; `POST /api/connectors/inventory/onepassword/reconnect` allows runs again.

### HR people roster prerequisite, SCIM caveat, and test settings

This connector reads no HR system directly. For `onepassword-enrolment-and-leavers@2`, each run reads the latest HR people roster recorded for the same workspace by an HR connector such as Rippling (see [Rippling setup](#rippling-setup)); without a recorded roster, or when the latest roster is incomplete, `onepassword-enrolment-and-leavers@2` records insufficient evidence naming why while leaving 1Password connection health `verified`. `onepassword-mfa-not-disabled@1` does not require an HR people roster.

- **SCIM automated provisioning caveat:** 1Password does not support the Users API (`GET /v1/accounts/{account}/users`) on accounts that use SCIM automated provisioning. When 1Password returns a SCIM/precondition refusal (`failed_precondition`, `unimplemented`, or a provisioning error), Open Compliance records `insufficient_evidence` explaining the SCIM limitation rather than passing or failing.
- **Unmatched 1Password accounts:** Active 1Password accounts whose normalized email matches no HR roster entry fail `onepassword-enrolment-and-leavers@2` unless the operator approves their email or 1Password user ID in `approved_unmatched_accounts` (suspended unmatched accounts do not fail).
- **MFA-disable events and Unlock with SSO:** `onepassword-mfa-not-disabled@1` judges active 1Password accounts against 120-day `user.mfa.disable` and `account.mfa.disable` events when no later successful `user.mfa.create` event follows (without requiring an HR roster). Tenants that enforce Unlock with SSO set `sso_enforced` to `true`, reporting `not_applicable` so MFA is verified on the identity provider connector instead.

Configure the operator parameters on each test's **Settings** page under **Tests**:

| Rule | Setting | Parameter name | Meaning | Default |
| --- | --- | --- | --- | --- |
| `onepassword-enrolment-and-leavers@2` | Leaver grace days | `leaverGraceDays` (`leaver_grace_days`) | Whole number of days after a leaver's HR end date before an active 1Password account fails this check. | None (unset until an operator sets it) |
| `onepassword-enrolment-and-leavers@2` | Approved unmatched accounts | `approvedUnmatchedAccounts` (`approved_unmatched_accounts`) | 1Password account emails or user IDs approved to hold active access without matching a person on the HR people roster (set to confirmed none when zero unmatched accounts are approved). | None (unset until an operator sets it) |
| `onepassword-mfa-not-disabled@1` | Unlock with SSO enforced | `ssoEnforced` (`sso_enforced`) | Whether this 1Password account enforces Unlock with SSO (`true` reports `not_applicable`; `false` judges active accounts for unremediated MFA-disable events). | None (unset until an operator sets it) |

### Errors, health and replay

- Missing `users.view` or `audit-events.view` records insufficient evidence naming the missing scope and marks connection health degraded (`missing_permission`).
- Invalid, expired, or revoked client credentials (HTTP `401`, OAuth `unauthorized_client`, or an empty-body HTTP `403` from Events API v3) mark connection health revoked and never report a missing permission.
- HTTP `429` responses retry using `Retry-After` when present or exponential backoff within the run's retry budget; throttling beyond the budget, mid-pagination failures, repeated cursors, or empty `{}` user listings record insufficient evidence, never a pass.
- Each run keeps a full receipt (including the HR people roster snapshot read when the run started and 120-day MFA and sign-in event metadata) and records portable connector checks mapped to **Access removal for leavers and movers** (`leavers-and-movers`) and **Authentication standard** (`authentication-standard`). Both replay offline to the same outcome (see [Replay a connector check](#replay-a-connector-check)).

## PagerDuty setup

The PagerDuty connector reads one PagerDuty account over HTTPS (supporting both **US** and **EU** service regions) and runs four automated checks:

- **PagerDuty services have active on-call schedules and escalation policies** (`pagerduty-service-oncall-coverage@1`)
- **PagerDuty incidents record acknowledgement and resolution times** (`pagerduty-incident-acknowledgement-and-resolution@1`)
- **PagerDuty major incidents have completed post-incident reviews and follow-ups** (`pagerduty-post-incident-reviews-completed@1`)
- **PagerDuty account audit trail is enabled and readable** (`pagerduty-audit-trail-available@1`)

It sends only read-only `GET` requests to the PagerDuty REST API v2 and writes nothing to PagerDuty. The connector is unavailable in public demo mode.

### Connect PagerDuty step by step

The **Connect PagerDuty** form asks for **Region** and a **Read-only API key** (or an OAuth app's **Subdomain**, **OAuth client ID** and **OAuth client secret**).

1. **Region:** `us`, or `eu` if your PagerDuty address ends in `.eu.pagerduty.com`.
2. As an **Admin** or **Account Owner** in PagerDuty, go to **Integrations** > **Developer Tools** > **API Access Keys** > **Create New API Key**. Check the plan requirements below for Audit Trail and Post-Incident Reviews. Checks for unavailable features show insufficient evidence.
3. Enter `Open Compliance` in **Description**, check **Read-only API Key** and select **Create Key**. Copy the key before choosing **Close**. It appears in full only once.
4. In Open Compliance, open **Connectors** > **PagerDuty**, choose **Connect PagerDuty**, fill **Region** and the key, and choose **Save and connect**.

For a scoped OAuth app instead, follow [Mode B — Scoped OAuth 2.0 Private App (`client_credentials`)](#mode-b--scoped-oauth-20-private-app-client_credentials). Connected looks like this: the **PagerDuty** row on **Connectors** reads **Connected** and the checks show results.

### Authentication modes and server configuration

Open Compliance supports two mutually exclusive server-side credential modes (setting both is refused at startup). Credentials are read fresh from server secret files at the start of each run so key rotation requires no restart. Secrets, API keys, OAuth client secrets, and bearer tokens stay in memory only and are **never** accepted in browser payloads or HTTP request bodies, and are **never** written to logs, error messages, database receipts, exported checks, or setup probes.

| Setting | Mode | Value |
| --- | --- | --- |
| `OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE` | Both | Private workspace ID that owns the PagerDuty connector (required; never `demo`). |
| `OPEN_COMPLIANCE_PAGERDUTY_REGION` | Both | Optional PagerDuty service region: `us` (default, `https://api.pagerduty.com`) or `eu` (`https://api.eu.pagerduty.com`). See [PagerDuty Service Regions](https://docs.pagerduty.com/get-started/service-regions). |
| `OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN` | Required for OAuth; optional label for API key | PagerDuty account subdomain (`[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`, forming `https://<subdomain>.pagerduty.com` in US or `https://<subdomain>.eu.pagerduty.com` in EU). |
| `OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE` | Mode A: Read-only General Access API key | Container path of an operator-managed regular file (readable only by UID 10001, mode `0400` or `0600`) holding a **Read-only** General Access REST API key (`Authorization: Token token=<key>`). Never use a full-access write key. With Docker Compose and `deploy/compose/pagerduty.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/pagerduty_api_key`. |
| `OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID` | Mode B: Scoped OAuth 2.0 Private App | Client ID of a PagerDuty Scoped OAuth (`client_credentials`) Private App. |
| `OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE` | Mode B: Scoped OAuth 2.0 Private App | Container path of an operator-managed regular file (readable only by UID 10001, mode `0400` or `0600`) holding the OAuth app client secret. With Docker Compose and `deploy/compose/pagerduty-oauth.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/pagerduty_client_secret`. |

#### Mode A — Read-only General Access REST API key

1. In PagerDuty, go to **Integrations** > **Developer Tools** > **API Access Keys** and choose **Create New API Key** ([PagerDuty API Access Keys](https://docs.pagerduty.com/account-admin/api-access-keys)).
2. Enter a **Description**, check **Read-only API Key**, select **Create Key** and copy the key before choosing **Close**.
3. Place the key in a file outside the repository readable only by UID 10001 and set `OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE`, optional `OPEN_COMPLIANCE_PAGERDUTY_REGION` / `OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN`, and `OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE`.

#### Mode B — Scoped OAuth 2.0 Private App (`client_credentials`)

1. As a Manager, Global Admin or Account Owner, go to **Integrations** > **Developer Tools** > **App Registration**. On **My Apps**, choose **New App** and [register the app](https://docs.pagerduty.com/developer/register-an-app) with a name and description. Keep **App Type** set to **Private**. Under **Functionality**, select **Add** on the **OAuth** card and choose **Scoped OAuth** for the app token flow (`client_credentials`) ([PagerDuty Private Apps](https://docs.pagerduty.com/developer/private-apps)).
2. Grant only the read-only scopes listed in the table below (never grant `.write` scopes).
3. Each run requests a short-lived bearer token from `POST https://identity.pagerduty.com/oauth/token` (shared by both US and EU regions) using `scope=as_account-<region>.<subdomain>` plus the six core read-only scopes (`services.read`, `escalation_policies.read`, `schedules.read`, `oncalls.read`, `users.read`, `incidents.read`), and makes **separate, isolated** token requests for the optional plan-gated `incident_reviews.read` and `audit_records.read` scopes so a plan or app lacking either scope never blocks other PagerDuty checks. Returned OAuth token `scope` fields are verified before calling PagerDuty endpoints.
4. Store the client secret in a server secret file readable only by UID 10001 and set `OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE`, `OPEN_COMPLIANCE_PAGERDUTY_REGION`, `OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN`, `OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID`, and `OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE`.

### Read-only scopes and why each is needed

| Scope | Required or optional | Endpoint(s) read | Why Open Compliance needs it |
| --- | --- | --- | --- |
| `services.read` | Core | `GET /services` | List all enabled services and their assigned escalation policies for service on-call coverage. |
| `escalation_policies.read` | Core | `GET /escalation_policies` | Verify every enabled service's escalation policy targets an on-call schedule (v2 `schedule_reference` or v3 `schedule_v3_reference`) rather than only direct users. |
| `schedules.read` | Core | `GET /schedules` | Verify v2 on-call schedules referenced by escalation policies exist in the account. |
| `oncalls.read` | Core | `GET /oncalls` | Confirm at least one responder is actively on call at the observation time for each service's escalation policy and schedule. |
| `users.read` | Core | `GET /users` | Resolve responder names for active on-call assignments. |
| `incidents.read` | Core | `GET /incidents`, `GET /incidents/{id}/log_entries?is_overview=true` | List incidents in the configured lookback window and read overview log entries (`acknowledge_log_entry` and `resolve_log_entry`) to verify acknowledgement and resolution timestamps. |
| `incident_reviews.read` | Optional (plan-gated) | `GET /incidents/reviews`, `GET /incidents/reviews/action_items` | Verify every resolved major incident has a completed Post-Incident Review and all follow-up action items closed. |
| `audit_records.read` | Optional (plan-gated) | `GET /audit/records` | Verify whether PagerDuty's Admin Audit Records API is included on the account's plan and readable. |

### Plan availability and Post-Incident Reviews EOL notice

- **REST API v2 core endpoints** (`/services`, `/escalation_policies`, `/schedules`, `/oncalls`, `/users`, `/incidents`, `/incidents/{id}/log_entries`): available on [all current plans and some legacy plans](https://docs.pagerduty.com/account-admin/api-access-keys).
- **Post-Incident Reviews** (`/incidents/reviews`, `/incidents/reviews/action_items`): included on PagerDuty **Professional, Business, and Enterprise Incident Management** plans, and on **PD Reliability Platform** plans (not included on Free). Legacy PagerDuty Postmortems reached end-of-life on **31 October 2026** and the standalone Jeli UI reaches end-of-life on **22 December 2026** ([Post-Incident Reviews and Postmortems](https://docs.pagerduty.com/incident-management/incidents/post-incident-reviews-and-postmortems)); Open Compliance reads exclusively from `/incidents/reviews` and `/incidents/reviews/action_items`. When the connected PagerDuty plan does not include Post-Incident Reviews (HTTP `402`, error code `2014`, or plan-gating `403`), `pagerduty-post-incident-reviews-completed@1` records **`insufficient_evidence`** (`out_of_licence`) stating `"Post-incident reviews are not on this PagerDuty plan."` — never a pass. If an OAuth app omits optional `incident_reviews.read`, Check 3 records **`insufficient_evidence`** (`missing_permission`) while Checks 1, 2, and 4 still complete normally.
- **Audit Trail** (`/audit/records`): included on PagerDuty **Business, Enterprise for Incident Management, and legacy Digital Operations** plans (not included on Free or Professional plans) ([Audit Records API](https://docs.pagerduty.com/developer/audit-records-api)). When the connected plan does not include Audit Trail (HTTP `402`, error code `2014`, or plan-gating `403`), `pagerduty-audit-trail-available@1` records **`insufficient_evidence`** (`out_of_licence`) stating `"Audit trail is not on this PagerDuty plan."` — never a pass. If an OAuth app omits optional `audit_records.read`, Check 4 records **`insufficient_evidence`** (`missing_permission`) while Checks 1–3 still complete normally.

### Operator test settings

Configure PagerDuty rule parameters on each test's **Settings** page under **Tests** (never as deployment environment variables):

| Rule | Setting key | Meaning and documented bounds | Default |
| --- | --- | --- | --- |
| `pagerduty-incident-acknowledgement-and-resolution`, `pagerduty-post-incident-reviews-completed` | `incident_lookback_days` | Whole number of days of incidents and reviews examined in each run (`1` to `180` days). | **30 days**, from PagerDuty's [REST API v2 `GET /incidents` reference](https://docs.pagerduty.com/developer/api/reference) (1-month default range; 6-month maximum). |
| `pagerduty-post-incident-reviews-completed` | `major_incident_priorities` | PagerDuty priority names (for example `P1`, `SEV1`, matched case-insensitively against `priority.name` falling back to `priority.summary`) classifying resolved incidents as major incidents. | None: unset or confirmed empty uses PagerDuty's built-in `urgency == "high"`. |

### Scheduling, pagination, rate limits, and offline replay

- **Scheduling and on-demand runs:** Nothing runs on a schedule until an operator enables it on the **PagerDuty** screen (`POST /api/connectors/pagerduty/schedule`, 1 to 168 hours). Choose **Run now** (`POST /api/connectors/pagerduty/runs`) for an on-demand run.
- **Pagination and rate limits:** Classic offset endpoints send `limit=100`, `offset`, and `total=true`; exceeding PagerDuty's 10,000-record classic ceiling, truncating below `total`, or returning an empty page with `more: true` fails closed as `insufficient_evidence` (`pagination_gap`). Cursor endpoints (`/incidents/reviews`, `/incidents/reviews/action_items`, `/audit/records`) guard against repeated/blank cursors and `more: true` with no cursor. On HTTP `429` (PagerDuty documents 960 requests/min per token/key), the connector waits using `ratelimit-reset` or `Retry-After` (or exponential backoff) within the run deadline and fails closed as `rate_limit` if throttling persists.
- **Offline replay and secret hygiene:** Every run saves a complete receipt in PostgreSQL with all normalized inputs (no keys, client secrets, or bearer tokens) and records four portable checks with compact judged inputs that stay within the 64 KiB export limit and verify offline (see [Replay a connector check](#replay-a-connector-check)). Open **Setup check** as a workspace operator to verify **PagerDuty connection** and **PagerDuty workspace** without exposing secret contents.

## Jira Cloud setup

The Jira Cloud and Jira Service Management connector reads one Atlassian Cloud site over HTTPS through the official Atlassian API gateway (`https://api.atlassian.com/ex/jira/{cloudId}`) and evaluates two separate checks with independent ticket filters:

- **Change approvals (`jira.change-and-access-approvals@2`):** Every sampled change ticket implemented within the audit period must receive independent approval by someone other than the requester before reaching an implemented status, or—when both `emergency_label` and `retrospective_approval_days` are configured—carry the configured emergency change label and receive independent retrospective approval within that window after implementation.
- **Access request approvals (`jira.access-request-approvals@1`):** Every sampled access request granted within its separate audit period and ticket filter must receive independent approval by someone other than the requester before reaching a `granted_statuses` status (`approved_after_grant` always fails; retrospective emergency approval does not apply to access requests). Only this check maps to access-provisioning requirements (`SOC 2 CC6.2`, `ISO 27001 A.5.18`, `NIS2 CIR-11.2.2`, `DORA RTS-1774-ART-21`, and `DORA RTS-1774-ART-33`) and the **Approved access requests** starter control.

For both checks, the project's Jira Cloud `projectTypeKey` decides which approval rule applies per ticket: Jira Service Management (`service_desk`) projects use JSM approval records exclusively and never fall back to workflow transitions, while other Jira project types (such as Jira Software `software`, `business`, or `product_discovery`) use native workflow status transitions into operator-configured `approved_statuses`. It issues strictly read-only HTTP `GET` requests, reads metadata fields only (never issue descriptions or comments), and is unavailable in public demo or approval example modes.

### Connect Jira Cloud step by step

The **Connect Jira Cloud** form asks for **Cloud ID** and **API token or OAuth access token**. **Account email** is required for a scoped API token and must be blank for OAuth 2.0. **Site address** is optional and only used for display.

1. **Cloud ID:** open `https://<your site>.atlassian.net/_edge/tenant_info` in your browser and copy `cloudId`.
2. Use a dedicated Atlassian account with **Browse spaces** in every space containing change or access tickets, including access to secured tickets. For Jira Service Management (JSM), the account must also be able to view the customer requests.
3. Sign in to [Atlassian API tokens](https://id.atlassian.com/manage-profile/security/api-tokens) with that account. Choose **Create API token with scopes**, name the token, set an expiry (1–365 days) and choose **Jira**. Select `read:jira-work` and `read:jira-user`. Add `read:servicedesk-request` only for JSM projects.
4. Choose **Create**, then **Copy to clipboard**. You cannot retrieve the token later.
5. In Open Compliance, open **Connectors** > **Jira Cloud** > **Connect Jira Cloud**. Enter the cloud ID, scoped API token and token owner's email. If you already have an OAuth 2.0 (3LO) access token with the same scopes, skip steps 3–4, enter it instead and leave **Account email** blank. Optionally enter the site origin, such as `https://example.atlassian.net`. Choose **Save and connect**.
6. Under **Tests**, open each Jira test's **Settings** and name the projects and statuses to read.

Connected looks like this: the **Jira Cloud** row on **Connectors** reads **Connected** and the approval checks show results.

### Deployment settings and authentication

Credentials stay in an operator-managed regular file on the server (at most 64 KiB, opened non-blocking without following symlinks) and are read fresh on every run so rotating a token file needs no server restart. Tokens never enter browser payloads, PostgreSQL, logs, checks, or receipts.

Two read-only Atlassian token modes work against the same `https://api.atlassian.com/ex/jira/{cloudId}` gateway and classic scopes:

- **Atlassian Scoped API Token (recommended for unattended/scheduled runs):** Create a scoped API token for a dedicated read-only Atlassian user with only the required scopes below (valid up to 1 year), put the token in the file named by `OPEN_COMPLIANCE_JIRA_TOKEN_FILE`, and set `OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL` to that Atlassian account's email address. Open Compliance sends `Authorization: Basic base64(email:token)`.
- **Atlassian OAuth 2.0 (3LO) Bearer token:** Leave `OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL` unset and store a read-only OAuth 2.0 access token in `OPEN_COMPLIANCE_JIRA_TOKEN_FILE`. Open Compliance sends `Authorization: Bearer <token>`. Note that Atlassian OAuth 2.0 3LO access tokens expire after 1 hour, so unattended schedules require external token refresh or a Scoped API Token.

| Setting | Required | Purpose |
| --- | --- | --- |
| `OPEN_COMPLIANCE_JIRA_WORKSPACE` | Yes (when enabled) | Private workspace ID that owns the Jira Cloud connector |
| `OPEN_COMPLIANCE_JIRA_CLOUD_ID` | Yes (when enabled) | Atlassian Cloud ID UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`); all API calls route exclusively to `https://api.atlassian.com/ex/jira/{cloudId}` |
| `OPEN_COMPLIANCE_JIRA_TOKEN_FILE` | Yes (when enabled) | Path to an operator-managed regular file (at most 64 KiB) holding the read-only Atlassian Scoped API Token or OAuth 2.0 access token. With Docker Compose and `deploy/compose/jira.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/jira_token` |
| `OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL` | Optional | Atlassian account email for HTTP Basic authentication with a Scoped API Token; omit for OAuth 2.0 Bearer authentication |
| `OPEN_COMPLIANCE_JIRA_SITE_URL` | Optional | Display-only Jira Cloud site origin (`https://<subdomain>.atlassian.net` with no path, query, or fragment) used for human-readable target labels; never used as an API target |

### Required scopes, Jira permissions, and JSM plan notes

Never grant write or admin scopes (`write:jira-work`, `manage:jira-project`, `manage:jira-configuration`, or `write:servicedesk-request`).

| Scope | Access | Why Open Compliance needs it |
| --- | --- | --- |
| `read:jira-work` | Read-only (`GET`) | Check the connection with one small read while no test is set up yet (`GET /rest/api/3/project/search`, one project, nothing kept), search issues in configured projects (`GET /rest/api/3/search/jql`, metadata fields only including `project.projectTypeKey` and `labels`), read native status transition history (`GET /rest/api/3/issue/{key}/changelog`), and read remote pull request links (`GET /rest/api/3/issue/{key}/remotelink`) |
| `read:servicedesk-request` | Read-only (`GET`, `service_desk` projects only) | Read Jira Service Management approval records (`GET /rest/servicedeskapi/request/{key}/approval`: `finalDecision`, `approvers`, `createdDate`, and `completedDate`); never requested and not required when no `service_desk` project is in scope |
| `read:jira-user` | Read-only (`GET`) | Read requester and approver account identities (`accountId` and `displayName`) on issues, changelogs, and approval records so separation of duties is verified on immutable account IDs rather than display names |


In addition to token scopes, the dedicated read-only Atlassian user needs these Jira permissions:

- **Browse projects** (labeled **Browse spaces** in newer Jira UI) on every configured project; without it, Jira silently omits issues.
- **Issue security level** access for every security level applied to change or access tickets; otherwise Jira silently omits secured tickets.
- **Customer-request view permission** on Jira Service Management (`service_desk`) projects so `/rest/servicedeskapi/request/{key}/approval` is readable.
- **Project-type rule selection and JSM plan note:** Each ticket's Jira Cloud `projectTypeKey` decides the rule:
  - **`service_desk` projects (Jira Service Management):** Use `/rest/servicedeskapi/request/{key}/approval` exclusively and never fall back to workflow status transitions. JSM change management requires **Premium** or **Enterprise**. Existing Free and Standard service spaces retain their existing request types and work types. The behaviour of `/approval` on JSM Free or Standard plans is undocumented and may return HTTP `404`, which fails closed to `insufficient_evidence` / `approval_record_unavailable`.
  - **Other Jira project types (`software`, `business`, `product_discovery`):** Skip `/rest/servicedeskapi/request/{key}/approval` completely (so pure Jira Software sites never need `read:servicedesk-request`) and verify native workflow status transitions (`fieldId == "status"`, `fieldtype == "jira"`) into `approved_statuses`. If `approved_statuses` is unset or empty when a non-`service_desk` ticket is sampled, the ticket records `setting_not_set` (`insufficient_evidence`).
  - **Missing `projectTypeKey`:** Fails closed to `insufficient_evidence` (`unreadable_approval`, `source_unavailable`) and degrades connection health.

### Test settings

Configure each check's parameters on its own **Settings** page under **Tests**. Every parameter starts unset (`default: None`), so change tickets and access requests are filtered and judged apart:

**Change approvals (`jira.change-and-access-approvals@2`):**

| Setting | Key | Meaning | When unset |
| --- | --- | --- | --- |
| Jira project keys | `project_keys` | Project keys (for example `CHG`, `IT`) to sample (`[A-Za-z][A-Za-z0-9_]*`, max 64 chars, case-insensitive) | `insufficient_evidence` (`setting_not_set`) |
| Change issue types | `issue_types` | Issue type names (for example `Change`); confirming **None** includes all issue types in the configured projects | `insufficient_evidence` (`setting_not_set`) |
| Approved statuses | `approved_statuses` | Workflow statuses marking approval for non-`service_desk` projects (for example `Approved`); must be disjoint from `implemented_statuses` | Allowed for `service_desk`-only sites; `insufficient_evidence` (`setting_not_set`) if any non-`service_desk` ticket is sampled or `overlapping_settings` if overlapping `implemented_statuses` |
| Implemented statuses | `implemented_statuses` | Workflow statuses marking implementation (for example `Done`, `Implemented`); must be disjoint from `approved_statuses` | `insufficient_evidence` (`setting_not_set`) |
| Audit period in days | `lookback_days` | Positive whole number of days back from the run time (`1..=65535`) | `insufficient_evidence` (`setting_not_set`) |
| Emergency change label | `emergency_label` | Jira issue label marking an emergency change eligible for retrospective approval (for example `emergency`, case-insensitive) | Retrospective approvals disabled if `retrospective_approval_days` is also unset; `insufficient_evidence` (`setting_not_set`) if `retrospective_approval_days` is set and a ticket lacks pre-implementation approval |
| Retrospective approval window | `retrospective_approval_days` | Whole days after implementation (`0..=65535`) in which a labeled emergency ticket must receive independent retrospective approval | Retrospective approvals disabled if `emergency_label` is also unset; `insufficient_evidence` (`setting_not_set`) if `emergency_label` is set and a labeled emergency ticket lacks pre-implementation approval |

**Access request approvals (`jira.access-request-approvals@1`):**

| Setting | Key | Meaning | When unset |
| --- | --- | --- | --- |
| Jira access request project keys | `project_keys` | Project keys holding access request tickets (for example `IT`, `SEC`) to sample (`[A-Za-z][A-Za-z0-9_]*`, max 64 chars, case-insensitive) | `insufficient_evidence` (`setting_not_set`) |
| Access request issue types | `issue_types` | Issue type names treated as access requests (for example `Access Request`, `Service Request`); confirming **None** includes all issue types in the configured projects | `insufficient_evidence` (`setting_not_set`) |
| Approved statuses | `approved_statuses` | Workflow statuses marking approval prior to granting access for non-`service_desk` projects (for example `Approved`); must be disjoint from `granted_statuses` | Allowed for `service_desk`-only sites; `insufficient_evidence` (`setting_not_set`) if any non-`service_desk` ticket is sampled or `overlapping_settings` if overlapping `granted_statuses` |
| Access granted statuses | `granted_statuses` | Workflow statuses marking that access was granted or provisioned (for example `Access Granted`, `Done`); must be disjoint from `approved_statuses` | `insufficient_evidence` (`setting_not_set`) |
| Audit period in days | `lookback_days` | Positive whole number of days back from the run time (`1..=65535`) to sample granted access requests | `insufficient_evidence` (`setting_not_set`) |

### Error classification, pagination, and offline replay

- **Evaluation precedence:** On `service_desk` projects, every JSM approval gate must end independently approved (`finalDecision == "approved"`, `completedDate <= implemented_at`, approving `accountId != requester.accountId`); a `declined` record is superseded only by a strictly later independent `approved` record on the same gate, while `pending`, `self_approved`, post-implementation, undated `declined`, or missing-identity records are never superseded. On non-`service_desk` projects, the latest pre-implementation native status transition into `approved_statuses` (`fromString != toString`) must be authored by an account with `accountId != requester.accountId`. Reopened tickets re-implemented inside the audit window require a fresh approval strictly after the prior implementation. When both `emergency_label` and `retrospective_approval_days` are configured, a sampled ticket carrying `emergency_label` (case-insensitive) without pre-implementation approval passes as `retrospectively_approved` when it receives independent approval (`accountId != requester.accountId`) on or before `implemented_at + retrospective_approval_days`, and its key is recorded in `tickets_retrospectively_approved`; while the window is still open with no disqualifying approval, it records `emergency_approval_pending` (`insufficient_evidence`), and once the window expires without timely independent approval it fails (labeled emergency tickets whose retrospective deadline falls within `lookback_days` and that did not already pass before the audit period remain evaluated past deadline expiry even when `retrospective_approval_days >= lookback_days`). Setting only one of `emergency_label` or `retrospective_approval_days` fails closed (`setting_not_set`, `insufficient_evidence`) whenever a ticket requires emergency evaluation. Non-emergency post-implementation approvals, self-approvals, and unapproved tickets all **fail**. Zero sampled tickets in the audit period stay `insufficient_evidence` because missing **Browse projects** or issue security levels silently hide tickets.
- **Error classification:** HTTP `401` marks connection health `revoked` with `source_unavailable` (never `missing_permission`). HTTP `403` marks health `degraded` with `missing_permission` naming the refused scope (`read:jira-work` or `read:servicedesk-request`), except when another call in the same run already proved that scope granted (per-issue `403`s fail closed as `source_unavailable` without reporting an already-proven scope missing). HTTP `404` on `/approval` records `approval_record_unavailable` (`source_unavailable`), and HTTP `404` on `/remotelink` fails closed (`source_unavailable`, `degraded`). HTTP `429` retries honoring `Retry-After` or exponential backoff within the run deadline before recording `rate_limit`. Contradictory pagination flags, repeated `nextPageToken` cycles, `size != values.len()`, missing `isLast`/`isLastPage`, unknown `finalDecision` values, or deadline expiry all fail closed (`pagination_gap` / `insufficient_evidence`).
- **Linked pull requests and disabled Issue Linking:** Remote links matching pull/merge request paths (`/pull/`, `/merge_requests/`, `/pull-requests/`, `/pullrequest/`) are sanitized to `https` only, refusing URLs with `userinfo` and stripping query strings and fragments before storage. When global Jira **Issue Linking** is disabled on the site and `/remotelink` returns Jira's HTTP `403` issue-linking-disabled response, Open Compliance records an informational `issue-linking-disabled` observation, keeps connection health `verified`, does not report `read:jira-work` missing, and completes approval verification normally.
- **Offline replay:** Every run stores a normalized receipt in `jira_runs.receipt` (no tokens, descriptions, or comments) and compact portable check records (`<= 64 KiB`): the change check pinned to `change-approval`, `separation-of-duties`, and `non-code-change-management`, and the separate `jira.access-request-approvals@1` check pinned exclusively to the **Approved access requests** starter control and access-provisioning requirements (`SOC 2 CC6.2`, `ISO 27001 A.5.18`, `NIS2 CIR-11.2.2`, `DORA RTS-1774-ART-21`, `DORA RTS-1774-ART-33`). Both `Receipt::replay()` and `POST /api/checks/{id}/connector-record` (`portable::verify_judged`) reproduce the exact verdict offline for change `@1`/`@2` records and access-request `@1` records, including which approval rule decided each ticket and which emergency change tickets passed only through retrospective approval.

## Linear setup

The Linear connector reads one Linear workspace over HTTPS through Linear's official GraphQL endpoint (`https://api.linear.app/graphql`) and evaluates two separate checks with independent issue filters:

- **Change approvals (`linear.change-and-access-approvals@2`):** Every sampled change issue implemented within the audit period must have an independent workflow state transition (`IssueHistory`) into an operator-configured approved state by someone other than the issue creator before entering an implemented state, or—when both `emergency_label` and `retrospective_approval_days` are configured—carry the configured emergency change label and receive an independent approved workflow state transition within that window after implementation.
- **Access request approvals (`linear.access-request-approvals@1`):** Every sampled access request granted within its separate audit period and team/label filter must have an independent workflow state transition (`IssueHistory`) into an operator-configured approved state by someone other than the issue creator before entering a `granted_states` state (`approved_after_grant` always fails; retrospective emergency approval does not apply to access requests). Only this check maps to access-provisioning requirements (`SOC 2 CC6.2`, `ISO 27001 A.5.18`, `NIS2 CIR-11.2.2`, `DORA RTS-1774-ART-21`, and `DORA RTS-1774-ART-33`) and the **Approved access requests** starter control.

It issues strictly read-only GraphQL queries (zero mutations), reads metadata fields only (never issue descriptions, comments, or user emails), and is unavailable in public demo or approval example modes.

### Connect Linear step by step

The **Connect Linear** form asks for **Organization** and an **API key**. An OAuth app's **OAuth client ID** and **OAuth client secret** work instead of the key; fill in one or the other, never both.

1. **Organization:** the part after `linear.app/` in your Linear address.
2. In Linear, go to **Settings** > **Account** > **Security & access** (your own account's settings, at the bottom of the settings list, not the workspace's Administration; the address is `linear.app/<workspace>/settings/account/security`) and, under **Personal API keys**, choose **New API key**. Name it `Open Compliance`. If you cannot create one, a Linear admin allows it in **Settings** > **Administration** > **API** > **Member API keys**.
3. Give it the **Read** permission only, not full access. You can limit it to the teams whose issues the tests read.
4. Create the key and copy it. The key reads as you. It stops working if your account is suspended or removed and works again if the suspension is lifted.
5. In Open Compliance, open **Connectors** > **Linear**, choose **Connect Linear**, paste the key into **API key**, leave the OAuth fields empty and choose **Save and connect**.
6. Under **Tests**, open each Linear test's **Settings** and name the teams and states to read.

To connect without a person's key, use an OAuth app in place of steps 2–5.

1. As a [workspace admin](https://linear.app/docs/api-and-webhooks), open **Settings** > **Administration** > **API** and open [Create OAuth app](https://linear.app/settings/api/applications/new). Enable **Client credentials**. Linear documents at least one HTTP or HTTPS redirect URI for a [complete app manifest](https://linear.app/developers/oauth-app-manifests). Use a URI your organization controls if prompted. The connector uses client credentials and does not receive an OAuth redirect.
2. Choose **Connect Linear**, enter the organization and the app's **OAuth client ID** and **OAuth client secret**, leave **API key** empty and choose **Save and connect**. Open Compliance requests only the `read` scope.
3. The app initially has access to public teams. After the [first app token is issued](https://linear.app/developers/oauth-2-0-authentication#client-credentials-tokens), grant access to any required private teams on the app details page in Linear.

Connected looks like this: the **Linear** row on **Connectors** reads **Connected** and the approval checks show results.

### Deployment settings and authentication

Open Compliance supports two mutually exclusive server-side credential modes (setting `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE` alongside `OPEN_COMPLIANCE_LINEAR_CLIENT_ID` or `OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE` is refused at startup). Secret files must be operator-managed regular files on the server (at most 64 KiB, opened non-blocking without following symlinks) and are read fresh on every run so rotating a secret file needs no server restart. Client secrets and bearer access tokens stay in memory for one run only (wiped on drop) and never enter browser payloads, PostgreSQL, logs, checks, or receipts.

- **Mode A — OAuth 2.0 `client_credentials` app (`actor=app`, recommended for unattended and scheduled runs):** Create a Linear OAuth application with **Client credentials** enabled (`read` scope only) and set `OPEN_COMPLIANCE_LINEAR_CLIENT_ID` and `OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE`. On each run, Open Compliance exchanges those credentials at `POST https://api.linear.app/oauth/token` (`grant_type=client_credentials`, `scope=read`) for a fresh **30 days** (`expires_in: 2591999`) `actor=app` bearer token in memory (see [Linear OAuth 2.0 client credentials](https://linear.app/developers/oauth-2-0-authentication#client-credentials-tokens)). Scheduled runs keep working past the 30-day token lifetime without manual token rotation, and a running check automatically renews the in-memory token if `expires_in` elapses during the run (tracked at exact `expires_in` with no pre-expiry margin) or hits an authentication refusal mid-run. Rotating the client secret in Linear immediately invalidates previously issued client-credentials tokens; updating `OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE` takes effect on the next run with no server restart.
- **Mode B — API key or OAuth 2.0 bearer token file (`OPEN_COMPLIANCE_LINEAR_TOKEN_FILE`):** Sends a personal API key as `Authorization: <key>`, or `Authorization: Bearer <token>` for a pre-minted `read`-scope OAuth token, read fresh from `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE` on every run. Under Linear's OAuth 2.0 token lifetimes (migrated April 1, 2026):
  - **`client_credentials` (`actor=app`) app tokens:** Valid for **30 days**; if supplied via `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE` instead of Mode A, rotate externally before expiry.
  - **Authorization-code user tokens:** Access tokens expire after **24 hours** (with **30-day** rotating refresh tokens), so unattended schedules using `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE` require external refresh at least daily.
- **Personal API keys (`lin_api_...`) use the same setting:** write the key to `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE`. Open Compliance sends it as `Authorization: <key>`, without `Bearer`, as Linear expects. A key's permission cannot be read from the key string, so create it in Linear with **Read** only. The key belongs to one person and stops working when that person's account is removed; Mode A does not depend on a person.

| Setting | Mode | Purpose |
| --- | --- | --- |
| `OPEN_COMPLIANCE_LINEAR_WORKSPACE` | Both | Private workspace ID that owns the Linear connector |
| `OPEN_COMPLIANCE_LINEAR_ORGANIZATION` | Both | Linear workspace `urlKey` slug (lowercase ASCII letters, digits, and hyphens, max 64 chars); verified case-insensitively against `organization.urlKey` on every run so a misdirected token never reads another organization |
| `OPEN_COMPLIANCE_LINEAR_CLIENT_ID` | Mode A: OAuth 2.0 `client_credentials` app | Client ID of a read-only Linear OAuth application with `client_credentials` enabled |
| `OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE` | Mode A: OAuth 2.0 `client_credentials` app | Path to an operator-managed regular file (at most 64 KiB) holding the Linear OAuth app client secret; exchanged per run at `POST https://api.linear.app/oauth/token` for an in-memory `read`-scope app token. With Docker Compose and `deploy/compose/linear.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/linear_client_secret` |
| `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE` | Mode B: API key or OAuth 2.0 bearer token file | Path to an operator-managed regular file (at most 64 KiB) holding a Linear personal API key created with Read only (`lin_api_...`) or a pre-minted read-only Linear OAuth 2.0 (`read` scope) bearer access token. With Docker Compose and `deploy/compose/linear-token.yaml`, set this in `.env` to the host file path; the overlay mounts it read-only inside the container at `/run/secrets/linear_token` |

### Required scope, workflow model, and plan notes

Never grant write or admin scopes (`write`, `issues:create`, `comments:create`, or `admin`).

| Scope | Access | Why Open Compliance needs it |
| --- | --- | --- |
| `read` | Read-only GraphQL (`POST /graphql`, queries only) | Verify workspace identity (`organization.urlKey`), list accessible teams (`teams`), list active and archived issues and labels in configured teams (`issues` with `includeArchived: true`), read per-issue workflow state transitions (`IssueHistory`), and read linked pull request attachments (`attachments`) |

Plan and coverage notes:

- **Plan support:** GraphQL read access (`read` scope) works on **every Linear plan including Free**. Linear's workspace Audit Log (`auditEntries`, 90-day retention) requires **Linear Enterprise** and is not queried by this check.
- **State-transition approval model:** Linear has no native approval object, so approvals are verified from `IssueHistory` transitions where `fromState != toState`, `toState` matches `approved_states`, `createdAt <= implemented_at`, and `actor.id != creator.id`.
- **Private teams:** For a [personal API key](https://linear.app/docs/api-and-webhooks), the owner must have access to each required team and any team restrictions on the key must include it. For client credentials, grant the app access on its details page after token generation. For authorization-code user tokens, the authorizing user must belong to the team. Open Compliance resolves every configured `team_keys` entry against accessible `teams` before querying issues; any missing or hidden private team fails closed to `insufficient_evidence` (`missing_permission`).

### Test settings

Configure each check's parameters on its own **Settings** page under **Tests**. Every parameter starts unset (`default: None`), so change issues and access requests are filtered and judged apart:

**Change approvals (`linear.change-and-access-approvals@2`):**

| Setting | Key | Meaning | When unset |
| --- | --- | --- | --- |
| Linear team keys | `team_keys` | Team keys (for example `ENG`, `SEC`) to sample (`[A-Za-z0-9_-]+`, max 64 chars, case-insensitive) | `insufficient_evidence` (`setting_not_set`) |
| Change issue labels | `ticket_labels` | Issue label names (for example `change`); confirming **None** includes all issues in the configured teams | `insufficient_evidence` (`setting_not_set`) |
| Approved workflow states | `approved_states` | Workflow state names marking approval (for example `Approved`); must be disjoint from `implemented_states` | `insufficient_evidence` (`setting_not_set`) |
| Implemented workflow states | `implemented_states` | Workflow state names marking implementation (for example `Done`, `Deployed`); must be disjoint from `approved_states` | `insufficient_evidence` (`setting_not_set`) |
| Audit period in days | `lookback_days` | Positive whole number of days back from the run time (`1..=65535`) | `insufficient_evidence` (`setting_not_set`) |
| Emergency change label | `emergency_label` | Linear issue label marking an emergency change eligible for retrospective approval (for example `emergency`, case-insensitive) | Retrospective approvals disabled if `retrospective_approval_days` is also unset; `insufficient_evidence` (`setting_not_set`) if `retrospective_approval_days` is set and an issue lacks pre-implementation approval |
| Retrospective approval window | `retrospective_approval_days` | Whole days after implementation (`0..=65535`) in which a labeled emergency issue must receive independent retrospective approval | Retrospective approvals disabled if `emergency_label` is also unset; `insufficient_evidence` (`setting_not_set`) if `emergency_label` is set and a labeled emergency issue lacks pre-implementation approval |

**Access request approvals (`linear.access-request-approvals@1`):**

| Setting | Key | Meaning | When unset |
| --- | --- | --- | --- |
| Linear access request team keys | `team_keys` | Team keys holding access request issues (for example `IT`, `SEC`) to sample (`[A-Za-z0-9_-]+`, max 64 chars, case-insensitive) | `insufficient_evidence` (`setting_not_set`) |
| Access request issue labels | `ticket_labels` | Issue label names treated as access requests (for example `access-request`); confirming **None** includes all issues in the configured teams | `insufficient_evidence` (`setting_not_set`) |
| Approved workflow states | `approved_states` | Workflow state names marking approval before access is granted (for example `Approved`); must be disjoint from `granted_states` | `insufficient_evidence` (`setting_not_set`) |
| Access granted workflow states | `granted_states` | Workflow state names marking that access was granted or provisioned (for example `Access Granted`, `Done`); must be disjoint from `approved_states` | `insufficient_evidence` (`setting_not_set`) |
| Audit period in days | `lookback_days` | Positive whole number of days back from the run time (`1..=65535`) to sample granted access requests | `insufficient_evidence` (`setting_not_set`) |

### Error classification, pagination, and offline replay

- **Evaluation precedence:** All issue, label, history, and attachment queries pass `includeArchived: true` so archived implemented issues within the audit window are evaluated. A sampled implemented issue passes only when `approved_states` and `implemented_states` are disjoint and the latest pre-implementation `IssueHistory` transition into `approved_states` (`fromState != toState`, `createdAt <= implemented_at`) was authored by a non-empty `actor.id != creator.id`, or—when both `emergency_label` and `retrospective_approval_days` are configured—the issue carries `emergency_label` (case-insensitive) and receives an independent `IssueHistory` transition into `approved_states` on or before `implemented_at + retrospective_approval_days` (recording `retrospectively_approved` and listing its identifier in `tickets_retrospectively_approved`). Reopened issues re-implemented inside the audit window require a fresh approval transition strictly after the prior implementation. A labeled emergency issue still inside its retrospective approval window without a disqualifying transition records `emergency_approval_pending` (`insufficient_evidence`); once the window expires without timely independent approval it fails (labeled emergency issues whose retrospective deadline falls within `lookback_days` and that did not already pass before the audit period remain evaluated past deadline expiry even when `retrospective_approval_days >= lookback_days`). Setting only one of `emergency_label` or `retrospective_approval_days` fails closed (`setting_not_set`, `insufficient_evidence`) whenever an issue requires emergency evaluation. Non-emergency post-implementation approvals, self-approvals (including after rework), and missing approval transitions all **fail**. Missing `creator.id`, missing `actor.id` on the latest approval transition, overlapping `approved_states`/`implemented_states` (`overlapping_settings`), hidden/missing teams, organization mismatch, or zero sampled issues stay `insufficient_evidence`.
- **Error classification:** On `/oauth/token`, HTTP `401`, HTTP `400` with `invalid_client`, `unauthorized_client`, `unsupported_grant_type`, `access_denied`, `invalid_grant`, or Linear's client/grant/secret refusal `"Error"` payload, and non-scope HTTP `403`—as well as HTTP `401` or GraphQL `AUTHENTICATION_ERROR` on `/graphql`, or `organization.urlKey` mismatch—mark connection health `revoked` with `source_unavailable` (never `missing_permission`). On `/oauth/token`, HTTP `400` `invalid_scope` (or scope-related `"Error"`), scope-related HTTP `403`, or a token response omitting `read` scope—as well as HTTP `403` or GraphQL `FORBIDDEN` on `/graphql`, or inaccessible private teams—mark health `degraded` with `missing_permission`. On `/oauth/token`, HTTP `400` `invalid_request`, `temporarily_unavailable`, `server_error`, or unrecognized `400` bodies, as well as network or `5xx` errors, mark health `degraded` with `source_unavailable`. HTTP `429` (on either `/oauth/token` or `/graphql`) or GraphQL `RATELIMITED` retry honoring `Retry-After`, `X-RateLimit-Requests-Reset`, `X-RateLimit-Complexity-Reset`, or exponential backoff within the run deadline before recording `rate_limit`. Any unexpected GraphQL `errors` array, missing/empty/repeated `endCursor` when `hasNextPage == true`, or deadline expiry fails closed (`insufficient_evidence`).
- **Linked pull requests:** Attachments with PR `sourceType` (`github`, `gitlab`, `bitbucket`, `azure_devops`) or pull/merge request URL paths (`/pull/`, `/merge_requests/`, `/pull-requests/`, `/pullrequest/`) are sanitized to `https` only, refusing URLs with `userinfo` and stripping query strings and fragments before storage.
- **Offline replay:** Every run stores a normalized receipt in `linear_runs.receipt` (no tokens, descriptions, comments, or emails) and compact portable check records (`<= 64 KiB`): the change check pinned to `change-approval`, `separation-of-duties`, and `non-code-change-management`, and the separate `linear.access-request-approvals@1` check pinned exclusively to the **Approved access requests** starter control and access-provisioning requirements (`SOC 2 CC6.2`, `ISO 27001 A.5.18`, `NIS2 CIR-11.2.2`, `DORA RTS-1774-ART-21`, `DORA RTS-1774-ART-33`). Both `Receipt::replay()` and `POST /api/checks/{id}/connector-record` (`portable::verify_judged`) reproduce the exact verdict offline for change `@1`/`@2` records and access-request `@1` records, including which emergency change issues passed only through retrospective approval.

## Snyk setup

> **Snyk Enterprise plan required:** Snyk's REST API, Service Accounts, and custom roles require a **Snyk Enterprise** plan. **Free and Team plans are out of scope** (tokens from Free or Team plans return HTTP `401 Unauthorized`).

The Snyk connector reads accessible Snyk organizations, imported repository targets, active projects, latest scan timestamps, and open project issues from Snyk REST API (`2024-10-15`) through a read-only Enterprise Service Account API token (`Authorization: token <API_TOKEN>`). Each run evaluates **In-scope repositories actively scanned by Snyk** (`snyk.repositories-monitored@1`, requiring **every** active monitored Snyk project on a repository to have been scanned within `scan_window_days` and naming any stale projects on the repository row) and **Critical and high Snyk findings fixed within deadline** (`snyk.critical-high-within-sla@1`), syncs active-project open vulnerability findings (excluding license issues with `type: license` and `info` severity) into Open Compliance's single vulnerabilities register (`vulnerabilities`), and stores an offline-replayable receipt. A Snyk ignore is informational only — findings ignored in Snyk (including before the first sync) enter `/vulnerabilities` as `open` (marked as ignored in Snyk with dedicated history entries) and still count in `snyk.critical-high-within-sla@1` until accepted or marked false positive through Open Compliance's dual-control workflow; ignore reason, actor, and expiry are not fetched because reading them requires an additional Snyk permission (`org.project.ignore.read`) outside this read-only role. It issues strictly HTTP `GET` requests with redirects disabled and writes nothing to Snyk. Like the other enterprise connectors it refuses to start in public demo mode. See [Snyk setup](snyk-setup.md) for the complete Enterprise plan, regional host, permission, cross-SCM scope, vulnerabilities register, and live verification guide.

### Connect Snyk step by step

The **Connect Snyk** form asks for **Region**, **Service account token** and an optional **Organization ID**. Snyk Enterprise is needed.

1. **Region:** `SNYK-US-01` for `app.snyk.io`, `SNYK-US-02` for `app.us.snyk.io`, `SNYK-EU-01` for `app.eu.snyk.io`, or `SNYK-AU-01` for `app.au.snyk.io`.
2. A **Group Admin** can create a [service account](https://docs.snyk.io/platform-administration/service-accounts/service-accounts) for either a group or an organization. A **Group Member** who is also an **Org Admin** can create one for that organization. In the group or organization, open **Settings** > **Service accounts** > **Create a service account**. Enter a unique name.
3. For a group, choose **Group Viewer**. For one organization, select a custom role with only **View Organization**, **View Projects** and **View Project history**. Choose **Create** and copy the API token before closing. Snyk shows it only once.
4. **Organization ID** (optional): in the organization's **Settings** > **General**, copy **Organization ID** to read only that organization.
5. In Open Compliance, open **Connectors** > **Snyk**, choose **Connect Snyk**, fill the values and choose **Save and connect**.

Connected looks like this: the **Snyk** row on **Connectors** reads **Connected** and the checks show results. Set **scan window** under **Tests** > **Settings**.

### Enterprise plan, regional hosts, and narrowest read-only token

- **Snyk Enterprise plan required (Free and Team out of scope):** Snyk restricts REST API access, service accounts, and custom roles exclusively to **Snyk Enterprise** plans. Free and Team plans are out of scope because their API tokens return HTTP `401`.
- **Narrowest read-only role:** Create either a **Group-level service account** with **`Group Viewer`**, or an **Organization-level service account** with a custom role limited strictly to:
  - `View Organization` (`org.read`) — read a pinned organization (`GET /orgs/{org_id}`) and list its issues. Without an ID the client discovers accessible organizations via `GET /orgs`.
  - `View Projects` (`org.project.read`) — list targets including empty targets (`GET /orgs/{org_id}/targets?exclude_empty=false`) and active project scan metadata (`GET /orgs/{org_id}/projects`).
  - `View Project history` (`org.project.snapshot.read`) — together with both permissions above, read open vulnerability issues and Snyk ignore IDs (`GET /orgs/{org_id}/issues?status=open`, filtered client-side to project-scoped non-license issues; HTTP `400` is treated as an invalid response).
- **Never grant `Organization Collaborator`**, `Organization Admin`, `Group Admin`, or any write permission.

### Snyk settings

| Setting | Required | Value |
| --- | --- | --- |
| `OPEN_COMPLIANCE_SNYK_WORKSPACE` | Yes (when enabled) | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_SNYK_REGION` | Yes (when enabled) | Official Snyk region: `SNYK-US-01` (`api.snyk.io`), `SNYK-US-02` (`api.us.snyk.io`), `SNYK-EU-01` (`api.eu.snyk.io`), or `SNYK-AU-01` (`api.au.snyk.io`) — wrong region returns HTTP `401` |
| `OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE` | Yes (when enabled) | Path to the regular server-side file holding the Snyk Enterprise Service Account API token (`<= 64 KiB`, read fresh per run, wiped on drop, never logged or returned to browsers) |
| `OPEN_COMPLIANCE_SNYK_ORG_ID` | Optional | Canonical Snyk organization UUID to pin one organization; omit to discover all accessible organizations |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/snyk.yaml` mounts the token file read-only at `/run/secrets/snyk_api_token`. Open Compliance stores test settings independently per rule, so configure `scan_window_days` (and optional `in_scope_repositories`, if overriding automatic discovery) on **both** `snyk.repositories-monitored` and `snyk.critical-high-within-sla`, plus `critical_days` and `high_days` on `snyk.critical-high-within-sla`, under **Tests** > **Settings** (all start unset; when `in_scope_repositories` is unset, Open Compliance discovers selected repositories from connected GitHub, Azure DevOps, Bitbucket Cloud, and GitLab connectors, or falls back to all discovered Snyk targets). Operators run checks on demand (`POST /api/connectors/snyk/runs`), configure the 1–168 hour schedule (`POST /api/connectors/snyk/schedule`), inspect runs and triage trails (`GET /api/connectors/snyk`), verify `snyk_connection` and `snyk_workspace` in **Setup check**, and disconnect or reconnect via **Connectors**.

## Sophos Central setup

The Sophos Central connector connects to one Sophos Central tenant through a read-only OAuth2 client-credentials service principal and runs one read-only check:

- **Sophos Central endpoint protection coverage of managed computers** (`sophos-central-sensor-coverage@1`, `CC6.8`, `A.8.1`, `A.8.7`, `3.1.5.1`) — lists every endpoint in the tenant (`GET /endpoint/v1/endpoints`), joins them against the workspace's composed fleet device roster, and checks that each managed computer matches a healthy endpoint (`health.overall == "good"`) whose `lastSeenAt` timestamp falls within the operator's window.

It calls only read endpoints (`POST https://id.sophos.com/api/v2/oauth2/token`, `GET https://api.central.sophos.com/whoami/v1`, and `GET <dataRegion>/endpoint/v1/endpoints`) and writes nothing to Sophos Central. The connector is unavailable in public demo mode.

### Connect Sophos Central step by step

The **Connect Sophos Central** form asks for **API client ID** and **API client secret**.

1. Sign in to your tenant in Sophos Fusion Admin as a **Super Admin**. Go to **Global Settings** > **Access Control** > **API Credentials** > **Add Credential**.
2. Name it `Open Compliance`, enter a description, select **Service Principal Read-Only** and choose **Add**.
3. Copy the **Client ID**, then reveal and copy the **Client Secret** (shown once).
4. In Open Compliance, open **Connectors** > **Sophos Central**, choose **Connect Sophos Central**, fill both values and choose **Save and connect**.

Sophos removes expired credentials without warning, so replace them before they expire. Connected looks like this: the **Sophos Central** row on **Connectors** reads **Connected** and the coverage check shows a result.

### Create API credentials (read-only role)

1. In Sophos Fusion Admin, go to **Global Settings** > **Access Control** > **API Credentials**.
2. Create credentials using the narrowest built-in read-only role: **`Service Principal Read-Only`** (sufficient to call `/whoami/v1` and `/endpoint/v1/endpoints`). Do not grant `Service Principal Admin` or `Service Principal Super Admin` (a narrower `Service Principal Audit Log` role exists for audit logs only and cannot list endpoints).
3. Copy the **Client ID** and **Client Secret**.

> **Credential expiry:** Sophos Central removes expired API credentials without alert, so rotate credentials proactively and monitor Setup check and connector health.

Each run exchanges the client ID and secret (`scope=token`, `grant_type=client_credentials`) at `https://id.sophos.com/api/v2/oauth2/token`, discovers the tenant ID and official regional API host (`apiHosts.dataRegion`, matching `https://api-<region>.central.sophos.com`) from `https://api.central.sophos.com/whoami/v1`, and pages through `<dataRegion>/endpoint/v1/endpoints?pageSize=500` with `X-Tenant-ID`. Neither the client secret nor the bearer token is stored in PostgreSQL, written to logs, returned in HTTP responses, or recorded in receipts or checks.

### Connect the server

Store only the client secret in a regular file on the server readable by UID 10001 (mode `0400` or `0600`) and mount it read-only. The file is read fresh at the start of each run, so rotating the secret needs no restart.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_SOPHOS_CENTRAL_WORKSPACE` | The workspace that owns the connector (never `demo`). |
| `OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID` | The Sophos Central API client ID (no whitespace). |
| `OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE` | The server file holding the Sophos Central API client secret. |

With Docker Compose, `compose.yaml` forwards all three settings and `deploy/compose/sophos-central.yaml` mounts the secret file read-only at `/run/secrets/sophos_central_client_secret`; set `OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE` in `.env` to the host path.

An operator starts a manual run with `POST /api/connectors/sophos-central/runs` and saves a recurring schedule of 1 to 168 hours with `POST /api/connectors/sophos-central/schedule`. Nothing runs on a schedule until an operator enables it. Disconnecting `sophos_central` in connector inventory stops runs immediately while keeping historical runs, checks, and receipts readable and replayable.

### Device roster prerequisite and test settings

This connector reads no device management system directly. Each run reads the composed fleet device roster across every active device connector recorded for the workspace (Rippling, Microsoft Intune, Jamf Pro, Kandji, JumpCloud). If no device connector is connected or any active device roster is incomplete, `sophos-central-sensor-coverage@1` records `insufficient_evidence`.

Configure parameters on the test's **Settings** page under **Tests**:

| Setting | Parameter name | Meaning | Default |
| --- | --- | --- | --- |
| Last-seen window | `maxDaysSinceLastSeen` (`max_days_since_last_seen`) | Longest whole days since a Sophos Central endpoint's `lastSeenAt` timestamp for its sensor to count as reporting. | None (unset until an operator sets it) |
| Computers without a serial number allowed | `maxComputersWithoutSerial` (`max_computers_without_serial`) | Maximum number of managed computers lacking a serial number before the join stays undecided (`0` allows none). | None (unset until an operator sets it) |
| Excluded serial numbers | `excludedSerialNumbers` (`excluded_serial_numbers`) | Serial numbers of managed computers approved as out of scope or exempt. | None (unset until an operator sets it or confirms none) |

### Errors, health and replay

- HTTP `403` (missing `Service Principal Read-Only` role or non-tenant credential) records `insufficient_evidence`, names `Service Principal Read-Only`, and marks connection health degraded (`missing_permission`).
- Invalid or expired credentials (`401` on token exchange or `/endpoint/v1/endpoints`, or unreadable secret file) mark connection health revoked (`reason: None`).
- Failed pages, pagination gaps, rate limits beyond retry budget, or untrusted `dataRegion` hosts record `insufficient_evidence` (never a pass).
- Every run stores a full receipt and portable check (`sophos-central-sensor-coverage@1`, mapped to `malware-protection`) that replay offline to the same outcome.

Sources: [Sophos Central Getting Started (Tenant)](https://developer.sophos.com/getting-started-tenant/) and [Sophos Central API Credentials](https://docs.sophos.com/central/customer/help/en-us/ManageYourProducts/GlobalSettings/AccessControl/APICredentials/index.html).

## Snowflake setup

The Snowflake connector authenticates via key-pair JWT (`KEYPAIR_JWT`) against Snowflake SQL API v2, checks `IS_DATABASE_ROLE_IN_SESSION(...)`, and reads only `SNOWFLAKE.ACCOUNT_USAGE` views (`USERS`, `GRANTS_TO_USERS`, `LOGIN_HISTORY`) without reading customer tables. Each run evaluates **Every active Snowflake user has MFA or single sign-on** (`snowflake.users-mfa-or-sso@1`) and **Snowflake accounts of people who left are disabled** (`snowflake.leavers-disabled@1`). With Docker Compose, `compose.yaml` forwards all six `OPEN_COMPLIANCE_SNOWFLAKE_*` variables and `deploy/compose/snowflake.yaml` mounts the RSA private key PEM file read-only at `/run/secrets/snowflake_private_key`. See [Snowflake setup](snowflake-setup.md) for the narrowest read-only SQL grants (`SNOWFLAKE.SECURITY_VIEWER`, `SNOWFLAKE.GOVERNANCE_VIEWER`, `SNOWFLAKE.OBJECT_VIEWER`, and warehouse `USAGE`), edition notes, and Compose secret overlay (`deploy/compose/snowflake.yaml`).

### Connect Snowflake step by step

The **Connect Snowflake** form asks for **Account identifier**, **User**, **Role**, **Warehouse** and **Private key**.

1. Create a key pair on your computer:

   ```sh
   openssl genrsa 2048 | openssl pkcs8 -topk8 -inform PEM -out open-compliance-snowflake.p8 -nocrypt
   openssl rsa -in open-compliance-snowflake.p8 -pubout -out open-compliance-snowflake.pub
   grep -v -- ----- open-compliance-snowflake.pub | tr -d '\n'; echo
   ```

   The last line prints the public key on one line.
2. In Snowsight, as `ACCOUNTADMIN`, run the SQL in [Snowflake setup](snowflake-setup.md#create-the-narrowest-read-only-snowflake-role-and-service-user). Paste the printed public key as `RSA_PUBLIC_KEY`, and use one of your warehouses. [Snowflake’s view permissions](https://docs.snowflake.com/en/sql-reference/account-usage) assign `USERS`, `GRANTS_TO_USERS` and `LOGIN_HISTORY` to `SECURITY_VIEWER`. The connector also checks membership in `GOVERNANCE_VIEWER` and `OBJECT_VIEWER` before evaluating either check.
3. **Account identifier:** in Snowsight, open the account selector, choose **View account details**, and copy **Account identifier**, such as `myorg-myaccount`.
4. In Open Compliance, open **Connectors** > **Snowflake**, choose **Connect Snowflake**. Fill the account identifier, **User** `OPEN_COMPLIANCE_SVC`, **Role** `OPEN_COMPLIANCE_READER`, your warehouse, and for **Private key** choose **Choose file** and pick `open-compliance-snowflake.p8` (or paste all of it). Choose **Save and connect**.
5. Delete the key files from your computer.

Connected looks like this: the **Snowflake** row on **Connectors** reads **Connected** and the two checks show results.

## People joins setup

People joins combines the workspace's shared HR people roster (`hr_rosters`, composed across one or more connected HR connectors such as Rippling, BambooHR, and Deel) with operator-uploaded structured pre-employment screening records and security awareness training completion records to run three automated checks:

- **Every joiner completed a pre-employment background check before starting** (`people-joins-background-check-before-start@1`, pinned to starter control `background-checks`)
- **Every joiner completed security awareness training within the onboarding window** (`people-joins-training-completed-on-hire@1`, pinned to starter control `awareness-training`)
- **Every tenured active person completed recurring security awareness training** (`people-joins-training-completed-annually@1`, pinned to starter control `awareness-training`)

> **No direct pre-employment screening connector exists until a vendor confirms a read-only credential.** Open Compliance never connects to background-check APIs using write-capable keys. For security awareness training, upload a KnowBe4 / HR training completion CSV export or connect the read-only [KnowBe4 Reporting API](#knowbe4-setup) for recurring annual training.

Pre-employment screening provider status:

- **Supported today:** Structured CSV import (`screening_csv` / `text/csv`, covering Checkr and every other vendor without write-capable keys) and HRIS screening fields (`hris_fields` / HR roster fields).
- **Direct connectors only after written vendor confirmation of a read-only credential:** Rippling Background Checks (`GET /background-check-reports`, no read-only scope listed yet), Certn (CertnCentric API; legacy API retired 5 Aug 2026), Sterling (First Advantage), HireRight, Accurate, and KarmaCheck.
- **Not offered as direct connectors:** Checkr (full-access keys only; customer MCP adds a write tool), Zinc (full-access keys only), and GoodHire (documentation returns 404).

People joins has no external credential or connection of its own; it reads only local PostgreSQL records for the operator's workspace and never marks connection health `degraded` or `revoked` when an HR roster or upload is missing (those runs record `insufficient_evidence` with `source_unavailable` while keeping people-joins health `verified`).

### Privacy and strict CSV whitelisting

Every upload is parsed strictly in memory (up to `3 MiB` / `BODY_LIMIT_3M`) and **only whitelisted metadata columns are kept**. Open Compliance never stores raw CSV bytes, screening report PDFs, report URLs, criminal history details, personal email addresses, dates of birth, SSNs, or home addresses in PostgreSQL, logs, HTTP responses, error payloads, or run receipts.

- **Pre-employment screening imports (`POST /api/people-joins/screening-imports`, `application/json` or `text/csv`):**
  - **Accepted whitelisted columns:** at least one match key (`work_email` / `email`, `candidate_id`, or `person_id` / `employee_id`), `status` (required: `completed`, `pending`, etc.), optional opaque `record_id` / `check_id` / `report_id` (URLs such as `http://` or `https://` are refused), optional normalized `outcome_category` / `outcome` / `adjudication` / `result`, and optional `completed_on` / `completion_date` / `completed_at` (`YYYY-MM-DD` or RFC3339 date).
  - **One column per whitelisted slot:** Each whitelisted slot accepts at most one column per CSV file. For example, Checkr CSV exports that include both `result` and `adjudication` must keep one outcome column rather than both so Open Compliance never guesses which column wins; repeated identical or duplicate synonym whitelisted headers are rejected (`duplicate_header`).
  - **Personal email policy:** Personal email columns (such as `personal_email` or `home_email`) are discarded immediately during decoding and never stored, matching Open Compliance's HR roster zero-personal-PII policy. Accordingly, `match_key` accepts `work_email`, `candidate_id`, or `person_id`.
  - **HRIS fields ingestion:** Pass `sourceKind: "hris_fields"` with structured `records` (or populate HRIS screening fields on the workspace HR roster) to ingest screening metadata exported from your HRIS without using a direct screening vendor API.
- **Training completion imports (`POST /api/people-joins/training-imports`, `application/json` or `text/csv`):**
  - **Accepted whitelisted columns:** `work_email` / `email` / `user_email` (required), optional `record_id` / `enrollment_id`, optional `content_name` / `campaign_name` / `course_name` / `module_name`, `status` (required: `completed` / `passed`, `past_due` / `overdue`, `not_started` / `in_progress` / `enrolled`, `cancelled` / `canceled`), and optional `completed_on` / `completion_date` / `completed_at`.
  - **API training snapshots:** `people-joins-training-completed-on-hire@1` joins against uploaded KnowBe4 or HR training exports, while `people-joins-training-completed-annually@1` combines uploaded training exports with any active [KnowBe4 Reporting API](#knowbe4-setup) completion snapshots recorded in `training_completion_snapshots`. If KnowBe4's latest run failed or was anonymized, its snapshot is marked incomplete and annual training fails closed (`insufficient_evidence`) rather than trusting stale completions.
- **Bad-file handling:** Unsupported media types (such as `application/pdf`) return HTTP `415` (`unsupported_media_type`). Unparseable CSVs, missing required headers, repeated identical or duplicate synonym whitelisted headers (`duplicate_header`), ragged rows, invalid dates, URL-bearing `record_id` values, or control characters return HTTP `400` (`people_joins_import_invalid`) with only a structural `detail.reason` for file/header-level errors (`empty`, `invalid_utf8`, `missing_required_headers`, `duplicate_header`) and a `detail.reason` plus 1-based `detail.row` for row-level errors — never echoing cell contents and never overwriting an earlier valid import.

### API endpoints and operator access

All five routes require an authenticated workspace operator holding **Workspace administration** (`ADMINISTER`):

| Method & Path | Purpose |
| --- | --- |
| `GET /api/people-joins` | Read workspace people-joins health, composed HR roster summary, latest screening/training import metadata (no raw rows), active API training snapshots, latest run summary, and `setupNote`. |
| `POST /api/people-joins/screening-imports` | Upload sanitized pre-employment screening records via `application/json` (`sourceKind`: `screening_csv` or `hris_fields`) or raw `text/csv`. |
| `POST /api/people-joins/training-imports` | Upload sanitized training completion records via `application/json` (`sourceKind`: `knowbe4_csv`, `hris_training_csv`, or `hris_fields`) or raw `text/csv`. |
| `POST /api/people-joins/runs` | Evaluate all three people-joins rules synchronously against the current HR roster, latest imports, API training snapshots, and saved test settings; records three contract checks and an offline-replayable receipt. |
| `GET /api/people-joins/runs/{id}` | Read the sanitized run summary and offline-replayable receipt for one workspace run. |

### Operator test settings and offline replay

Every people-joins parameter starts **unset** (`default: None` — no invented thresholds, lookback windows, or outcome lists). Configure them on each test's **Settings** page under **Tests**:

| Rule | Parameters (all unset by default) |
| --- | --- |
| `people-joins-background-check-before-start@1` | `lookback_days` (`1..=65535`), `start_date_tolerance_days` (`0..=65535`), `accepted_outcomes` (e.g. `clear`, `approved`), `exempt_roles_or_countries` (`role:<val>`, `country:<val>`, or plain token; confirm **None** when nobody is exempt), `match_key` (`work_email`, `candidate_id`, or `person_id`), `max_unmatched_records` (`0..=u32::MAX`). |
| `people-joins-training-completed-on-hire@1` | `lookback_days` (`1..=65535`), `training_due_days` (`0..=65535`), `selected_training_content` (campaign/course/module names; confirm **None** to accept any non-cancelled completion), `exempt_roles_or_countries`, `max_unmatched_records`. |
| `people-joins-training-completed-annually@1` | `recurrence_days` (`1..=65535`; also defines minimum tenure), `selected_training_content`, `exempt_roles_or_countries`, `max_unmatched_records`. |

Every run persists a sanitized receipt (`people_joins_runs.receipt`) replayed offline by `Receipt::replay()` and three compact portable check records (`<= 64 KiB`) exported via `POST /api/checks/{id}/connector-record` and verified offline with `open-compliance-api verify-connector-check` (`portable::verify_judged`).

## Tenable Vulnerability Management setup

The Tenable Vulnerability Management connector reads configured scan definitions (`GET /scans`), asset inventory exports (`POST /assets/v2/export`), and vulnerability exports (`POST /vulns/export`) from Tenable's official cloud REST API using read-only API keys (`X-ApiKeys`). Each run evaluates **In-scope assets recently scanned by Tenable VM** (`tenable-vm.assets-scanned@1`) and **Critical and high Tenable VM findings fixed within deadline** (`tenable-vm.critical-high-within-sla@1`), feeds open findings (`critical`, `high`, `medium`, `low`; excluding `info`) across the deployment into Open Compliance's single vulnerabilities register (`vulnerabilities`), and stores an offline-replayable receipt (never storing keys, secret paths, or raw plugin `output`). Open Compliance never launches scans or modifies Tenable state and disables HTTP redirects. In public demo or approval example mode, or when a setting is refused, only the Tenable VM connector stays off and the startup log names the reason while the server and other connectors keep running. See [Tenable Vulnerability Management setup](tenable-vm-setup.md) for the complete guide.

### Connect Tenable Vulnerability Management step by step

The **Connect Tenable VM** form asks for **Access key**, **Secret key** and an optional **Deployment**.

1. For commercial Tenable VM, create a dedicated user with the **Basic** role, **Can View** on **All Assets** and **Can View** on scans ([Narrowest read-only role and permissions](#narrowest-read-only-role-and-permissions)). On FedRAMP GovCloud (`fedcloud`), [asset exports require the Administrator role](https://developer.tenable.com/reference/export-assets-v2), and without it checks that depend on the export show **Insufficient evidence**.
2. Sign in as that user and open the [user menu > **My Profile**](https://docs.tenable.com/vulnerability-management/Content/Settings/my-account/MyAccount.htm) > **API Keys**. Select **Generate**. [Generating keys replaces any existing pair](https://docs.tenable.com/vulnerability-management/Content/Settings/my-account/GenerateAPIKey.htm). Review the warning, select **Generate** again and copy the **Access Key** and **Secret Key** before closing the tab.
3. In Open Compliance, open **Connectors** > **Tenable VM**, choose **Connect Tenable VM**, fill both keys, leave **Deployment** empty for `cloud.tenable.com` (or `fedcloud`), and choose **Save and connect**.

Connected looks like this: the **Tenable VM** row on **Connectors** reads **Connected** and the checks show results. Set **scan window** under **Tests** > **Settings**.

### Narrowest read-only role and permissions

- **Commercial `cloud` (`https://cloud.tenable.com`):** Create a dedicated service user with **`Basic [16]`**, **`Can View`** on **`All Assets`** (to export assets and vulnerability findings), and **`Can View [16]`** on Scans (for supplemental `/scans` history), or a custom role limited strictly to `VM.VM_EXPLORE.VM_EXPLORE.EXPORT` and `VM.VM_SCAN.VM_SCAN.READ`. Never grant `Scan Operator [24]`, `Standard [32]`, `Scan Manager [40]`, or `Administrator [64]` on commercial `cloud`.
- **FedRAMP GovCloud (`fedcloud`, `https://fedcloud.tenable.com`):** Tenable documents that `POST /assets/v2/export` on FedRAMP GovCloud requires **`Administrator [64]`**. If `/assets/v2/export` returns HTTP `403`, `tenable-vm.assets-scanned@1` fails closed (`insufficient_evidence`, `missing_permission`) while any proven overdue critical or high finding from `/vulns/export` still fails `tenable-vm.critical-high-within-sla@1`.

### Tenable VM settings

| Setting | Required | Value |
| --- | --- | --- |
| `OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE` | Yes (when enabled) | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE` | Yes (when enabled) | Path to the regular server-side file holding the Tenable VM access key (`<= 64 KiB`, read fresh per run, wiped on drop, never logged or returned to browsers) |
| `OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE` | Yes (when enabled) | Path to the regular server-side file holding the Tenable VM secret key (`<= 64 KiB`, read fresh per run, wiped on drop, never logged or returned to browsers) |
| `OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT` | Optional | Official cloud deployment: `cloud` (default, `https://cloud.tenable.com`) or `fedcloud` (`https://fedcloud.tenable.com`) |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/tenable-vm.yaml` mounts both key files read-only at `/run/secrets/tenable_vm_access_key` and `/run/secrets/tenable_vm_secret_key`. Configure `scan_window_days` (and optional `in_scope_assets`) on **both** `tenable-vm.assets-scanned` and `tenable-vm.critical-high-within-sla`, plus `critical_days` and `high_days` on `tenable-vm.critical-high-within-sla`, under **Tests** > **Settings** (all start unset). Operators trigger runs via `POST /api/connectors/tenable-vm/runs`, configure schedules (`1`–`168` hours) via `POST /api/connectors/tenable-vm/schedule`, read status via `GET /api/connectors/tenable-vm`, verify `tenable_vm_connection` and `tenable_vm_workspace` in **Setup check**, and disconnect/reconnect via **Connectors**.

## Qualys VMDR setup

The Qualys VMDR connector reads host inventory (`GET /api/2.0/fo/asset/host/?action=list&truncation_limit=1000&details=Basic`) and host VM detections (`GET /api/2.0/fo/asset/host/vm/detection/?action=list&truncation_limit=1000&show_qds=1&show_results=0&status=New,Active,Re-Opened,Fixed`) from one official Qualys regional platform pod using read-only **`Reader`** API credentials (`Authorization: Basic` + `X-Requested-With: Open Compliance`). Each run evaluates **In-scope hosts recently scanned by Qualys VMDR** (`qualys-vmdr.hosts-scanned@1`) and **Critical and high Qualys VMDR findings fixed within deadline** (`qualys-vmdr.critical-high-within-sla@1`), feeds open Confirmed and Potential detections (`critical`, `high`, `medium`, `low` via QDS or Qualys severity 1–5; skipping `Info`, `Information Gathered`, and `Practice`) into Open Compliance's single vulnerabilities register (`vulnerabilities`), and stores an offline-replayable receipt (never storing credentials, secret paths, or raw XML). Qualys `IS_IGNORED=1` is recorded as informational audit metadata (`upstream_ignored`) and never waives SLA without an approved Open Compliance dual-control disposition. Open Compliance issues strictly HTTP `GET` requests with redirects disabled, enforces same-origin and exact-path validation on `CODE 1980` pagination URLs, ignores Qualys's standard external prolog `<!DOCTYPE ... SYSTEM "...">` without fetching external URLs while rejecting internal DTD subsets and `<!ENTITY` XML payloads fail-closed (XXE protection), and handles HTTP `409 Conflict` (`X-RateLimit-ToWait-Sec` and XML `1960`/`1965`) and HTTP `429` rate limits. In public demo or approval example mode, or when a setting is refused, only the Qualys VMDR connector stays off and the startup log names the reason while the server and other connectors keep running. See [Qualys VMDR setup](qualys-vmdr-setup.md) for the complete guide.

### Connect Qualys VMDR step by step

The **Connect Qualys VMDR** form asks for **Platform**, **Username** and **Password**.

1. **Platform:** identify your [Qualys platform](https://www.qualys.com/platform-identification) from the platform URL in the registration email: `qualysguard.qualys.com` is `US1`, `qualysguard.qg2.apps.qualys.com` is `US2`, `qualysguard.qualys.eu` is `EU1`, and so on.
2. A [Manager, User Administrator or Unit Manager](https://docs.qualys.com/en/vmdr/latest/user_accounts/win_user.htm) can add the account in [**VM/VMDR** > **Users** > **Users** > **New** > **User**](https://docs.qualys.com/en/admin/portal/latest/user/add_new_user_from_vm.htm). Give it the **Reader** role, turn on **API access**, and give it every host or tag in scope. Never use **Auditor**: it cannot see scanned hosts.
3. Open the [registration email](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-user/users/user_registration.htm) for the new account. For API-only access, use the platform URL and the account’s credentials with HTTP Basic authentication to [accept the Qualys license agreement via `/msp/acceptEULA.php`](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-user/users/accept_eula.htm) before connecting. This completes the first login and activates the account. If the account has web access, sign in and complete the **First Login** form instead. Set a password if prompted.
4. In Open Compliance, open **Connectors** > **Qualys VMDR**, choose **Connect Qualys VMDR**, fill the values and choose **Save and connect**.

Connected looks like this: the **Qualys VMDR** row on **Connectors** reads **Connected** and the checks show results. Set **scan window** under **Tests** > **Settings**.

### Narrowest read-only role and `Auditor` warning

- **Required role:** Assign **`Reader`** with **API access enabled**, scoped to all in-scope hosts/tags, to read both `/api/2.0/fo/asset/host/` and `/api/2.0/fo/asset/host/vm/detection/`.
- **NEVER use `Auditor`:** Qualys primary documentation states that *"Auditors have no permission to view VM scanned hosts."* Using `Auditor` returns HTTP `403` or Qualys XML error code `1901` (`missing_permission`) and fails closed to `insufficient_evidence`. Never assign `Scanner`, `Unit Manager`, or `Manager` write/admin roles either.

### Qualys VMDR settings

| Setting | Required | Value |
| --- | --- | --- |
| `OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE` | Yes (when enabled) | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM` | Yes (when enabled) | Official Qualys regional pod: `US1`, `US2`, `US3`, `US4`, `EU1`, `EU2`, `EU3`, `IN1`, `CA1`, `AE1`, `UK1`, `AU1`, or `KSA1` |
| `OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE` | Yes (when enabled) | Path to the regular server-side file holding the Qualys `Reader` API username (`<= 64 KiB`, read fresh per run, wiped on drop, never logged or returned to browsers) |
| `OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE` | Yes (when enabled) | Path to the regular server-side file holding the Qualys `Reader` API password (`<= 64 KiB`, read fresh per run, wiped on drop, never logged or returned to browsers) |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/qualys-vmdr.yaml` mounts both credential files read-only at `/run/secrets/qualys_vmdr_username` and `/run/secrets/qualys_vmdr_password`. Configure `scan_window_days` (and optional `in_scope_hosts`) on **both** `qualys-vmdr.hosts-scanned` and `qualys-vmdr.critical-high-within-sla`, plus `critical_days` and `high_days` on `qualys-vmdr.critical-high-within-sla`, under **Tests** > **Settings** (all start unset). Operators trigger runs via `POST /api/connectors/qualys-vmdr/runs`, configure schedules (`1`–`168` hours) via `POST /api/connectors/qualys-vmdr/schedule`, read status via `GET /api/connectors/qualys-vmdr`, verify `qualys_vmdr_connection` and `qualys_vmdr_workspace` in **Setup check**, and disconnect/reconnect via **Connectors**.

## PostHog setup

This connector reads one organization and one project. It checks two-factor authentication on owners and administrators, organization-wide two-factor enforcement, invitation permissions, SSO enforcement for verified cloud domains, the project’s default access level, IP address handling, session recording and the event query window. It makes only GET requests. It does not query events or download recordings.

### Connect PostHog step by step

1. Use an organization admin or owner account with access to the project. Check your [organization settings](https://posthog.com/docs/settings/organizations) for restrictions on personal keys. Setting [default project access](https://posthog.com/docs/settings/access-control) and enforcing [SSO on verified cloud domains](https://posthog.com/docs/settings/sso) require Boost, Scale or Enterprise. Check whether your plan includes two-factor enforcement. A self-hosted server can enforce SSO outside the API, so this check stays undecided there.
2. In PostHog account settings, open [Personal API keys](https://posthog.com/docs/api/personal-api-keys), choose **Create a personal API Key** and give it a label. Restrict it to the organization that owns your project. It needs organization endpoints as well as access to that project.
3. Select just these [read scopes](https://posthog.com/docs/api/scopes). Leave all write permissions and **All access** off. Copy the key once when it appears and keep it private.
   - `organization:read` reads organization policies and authentication domains.
   - `organization_member:read` reads role and two-factor status across the member list.
   - `project:read` reads project settings and the event retention window.
   - `access_control:read` reads the project's default member access.
4. Copy the [organization UUID and numeric project ID](https://posthog.com/docs/api/state-dependent-requests) from organization and project settings respectively. You can also identify them in the [organizations API](https://posthog.com/docs/api/organizations) and [projects API](https://posthog.com/docs/api/projects). Do not use a project token as an ID.
5. In **Connectors** > **PostHog** > **Connect**, enter both IDs and the personal key. For [US Cloud](https://posthog.com/docs/api) leave the address empty. For EU Cloud enter `https://eu.posthog.com`. For a self-hosted installation use the public HTTPS origin without a path. Re-enter the key when changing the address. Save and run the checks. If a source is unavailable, verify the key's scope, account permissions, plan and server version.

A finite query window means PostHog reports a positive number of months during which events are queryable. It does not prove deletion. The recording check reads the project switch, not user consent or client-side masking. The default access check excludes individual and role overrides. Unavailable, incomplete or unrecognized evidence cannot pass.

### PostHog settings

For server configuration with shared OIDC sign-in, use the following settings instead of entering the key in the form.

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_POSTHOG_WORKSPACE` | Private workspace ID, never `demo` |
| `OPEN_COMPLIANCE_POSTHOG_URL` | Optional HTTPS origin, defaults to `https://us.posthog.com` |
| `OPEN_COMPLIANCE_POSTHOG_ORGANIZATION` | Organization UUID |
| `OPEN_COMPLIANCE_POSTHOG_PROJECT` | Numeric project ID |
| `OPEN_COMPLIANCE_POSTHOG_AUTH_TOKEN_FILE` | Path to a regular file holding the personal API key, at most 64 KiB |

The Docker Compose overlay `deploy/compose/posthog.yaml` mounts the key at `/run/secrets/posthog_auth_token`. Rotate the file before revoking an old key. A run reads the current file and never includes the key in its receipt. Schedules are off until an administrator enables one.

## OCI setup

Oracle Cloud Infrastructure (OCI) uses signed GET requests. This connector reads active IAM users returned by ListUsers, their active API key ages, native Audit retention, Cloud Guard status and public access on buckets in the selected commercial region, including the root and nested active compartments. It reads no objects or audit events. Other regions and identities outside the IAM listing are outside its scope.

1. Ask an IAM administrator to create a dedicated user in the Default domain. Add it only to a new group named OCReaders. Give the group only the following policy at the tenancy root.

```text
Allow group Default/OCReaders to read users in tenancy
Allow group Default/OCReaders to inspect compartments in tenancy
Allow group Default/OCReaders to read buckets in tenancy
Allow group Default/OCReaders to read cloud-guard-config in tenancy
Allow group Default/OCReaders to read all-resources in tenancy where request.operation = 'GetConfiguration'
```

The final statement limits the broader read verb to the GetConfiguration operation. It also allows operations with that name in other services. Oracle’s [Audit policy reference](https://docs.oracle.com/en-us/iaas/Content/Identity/policyreference/auditpolicyreference.htm) lists only ListEvents for audit-events. If configuration access is denied, retention remains undecided. Do not grant write access.

2. Under the dedicated user’s **API keys**, choose **Add API key** and **Generate API key pair**. Download the private key securely, then choose **Add**. Keep the [configuration preview](https://docs.oracle.com/en-us/iaas/Content/API/Concepts/apisigningkey.htm) open.
3. In **Connectors** open **Oracle Cloud Infrastructure** and choose **Connect**. Enter the tenancy OCID, user OCID, region and fingerprint from the preview. Select the unencrypted RSA private PEM file. Save and keep the file private.
4. In **Tests**, set maximum key age and minimum native Audit retention in days. Neither has a default. Oracle [fixes native retention at 365 days](https://docs.oracle.com/en-us/iaas/Content/Audit/Tasks/settingretentionperiod.htm). Run the checks and review any missing permissions separately from failed resources.

For server configuration with shared OIDC, use `deploy/compose/oci.yaml`. Set `OPEN_COMPLIANCE_OCI_WORKSPACE` to the private workspace ID and `OPEN_COMPLIANCE_OCI_TENANCY`, `OPEN_COMPLIANCE_OCI_USER`, `OPEN_COMPLIANCE_OCI_REGION` and `OPEN_COMPLIANCE_OCI_FINGERPRINT` from the preview. Set `OPEN_COMPLIANCE_OCI_PRIVATE_KEY_FILE` to the path of the protected regular PEM file (at most 64 KiB). The server reads it again for each run.

## Anthropic setup

Connect one Claude Console organization. An [organization admin](https://platform.claude.com/docs/en/manage-claude/admin-api-keys) must create the key. Individual Console accounts cannot create it. **The Admin API key can change organization data.** Console offers no scope selector for this key. Open Compliance sends only GET requests to `https://api.anthropic.com` and does not follow redirects.

1. In Claude Console, open [Settings > Organization](https://platform.claude.com/settings/organization) and copy the organization ID. The connector checks this ID against `GET /v1/organizations/me` before collecting data.
2. Open [Admin keys](https://platform.claude.com/keys/admin-keys), choose **Create admin key**, enter a name, choose an expiration and select **Add**. Store the key securely when it appears. Claude Console displays it only once.
3. In **Connectors > Anthropic**, choose **Connect Anthropic**, enter the organization ID and Admin API key, and choose **Save and connect**. For a server-managed connection use the settings below instead.
4. In **Tests > Settings**, set the maximum age of an active API key, the grace period after someone leaves and the maximum age of the HR roster, all in days. Connect an HR source and collect a complete roster for this workspace. No threshold has a default.

The connector reads [users and roles](https://platform.claude.com/docs/en/api/organization/users/list), [invitations](https://platform.claude.com/docs/en/api/organization/invites/list), [workspaces](https://platform.claude.com/docs/en/api/organization/workspaces/list) and [API key metadata](https://platform.claude.com/docs/en/api/organization/api_keys/list). It reads no messages or key values.

- **Leaver access** matches work email against organization members and pending, unexpired invitations. Remove the membership or revoke the invitation if access remains after the grace period.
- **API key age and ownership** checks active keys against the age limit and flags keys with no bound user or service account. The creator may differ from the principal. Legacy workspace and admin keys can be unbound by design. Review those keys before replacing them.

### Anthropic settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_ANTHROPIC_WORKSPACE` | Private workspace ID with shared OIDC sign-in |
| `OPEN_COMPLIANCE_ANTHROPIC_ORGANIZATION` | Claude Console organization ID |
| `OPEN_COMPLIANCE_ANTHROPIC_ADMIN_KEY_FILE` | Path to a regular file containing the Admin API key, at most 64 KiB |

For Docker Compose, `deploy/compose/anthropic.yaml` mounts the key at `/run/secrets/anthropic_admin_key`. The server reads the file on each run. Replace it before the key expires.

## OpenAI setup

The connector uses GET requests to the OpenAI API Platform Admin API. It reads organization users and roles, invitations, non-archived projects and active project API key metadata. It does not read prompts, responses or audit events.

1. As an API Platform organization owner, copy the organization ID from [General](https://platform.openai.com/settings/organization/general).
2. In the same organization, open [Admin keys](https://platform.openai.com/settings/organization/admin-keys) and choose **Create new admin key**. Set **Organization Administration** to **Read** and leave every other permission off, including **Audit Logs**. Copy the key securely. A project key or ChatGPT workspace key cannot authenticate these requests. See [OpenAI’s Admin API guide](https://help.openai.com/en/articles/9687866-admin-and-audit-logs-api-for-the-api-platform).
3. As a workspace administrator, open **Connectors** > **OpenAI** > **Connect OpenAI**, enter the organization ID and admin key, and save. For a server-managed connection, use the settings below instead.
4. In **Tests**, set **Leaver grace days**, **Maximum key age** in days and **Maximum owners** on the corresponding tests. Run the workspace HR connector to get a complete people roster, then run OpenAI. An unset limit cannot produce a pass.

The leaver check matches work email without regard to case against current users and pending invitations. Access is overdue on the first UTC day after the end date plus the grace period. Only current owners count toward the owner limit.

The [project key listing](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/projects/subresources/api_keys/methods/list) includes user and service account owners, creation time and last use. The connector asks for active keys even when the owner lost project access. OpenAI may omit keys whose owner or redacted value it no longer retains. The check covers returned keys only. An explicitly null owner fails, while missing or malformed metadata prevents a pass. OpenAI can take time to reflect revocations.

Verify audit logging manually under **Data controls** > **Data retention**. The [audit events endpoint](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/audit_logs/methods/list) does not report the current switch state.

### OpenAI settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_OPENAI_WORKSPACE` | ID of the private workspace that owns the connection |
| `OPEN_COMPLIANCE_OPENAI_ORGANIZATION` | API Platform organization ID starting with `org-` |
| `OPEN_COMPLIANCE_OPENAI_ADMIN_KEY_FILE` | Path to a regular file containing the admin key, up to 64 KiB |

For Docker Compose, add `deploy/compose/openai.yaml` to mount the host file read-only at `/run/secrets/openai_admin_key`. The server reads the file again on each run.

## Clerk setup

**Clerk has no read-only instance secret key.** The key also permits writes. Open Compliance sends only GET requests to `https://api.clerk.com/v1` and follows no redirects. Use a dedicated key so you can revoke it separately.

### Connect Clerk step by step

1. In Clerk Dashboard, choose the application and environment you want to check. Use the [workspace Owner role or, on Business, Admin](https://clerk.com/docs/guides/dashboard/manage-team-access). The application must use [Organizations](https://clerk.com/docs/guides/organizations/configure) and have at least one user with the built-in `org:admin` role for a passing result.
2. Under **Configure** > **API keys**, add a secret key for Open Compliance. [Copy it when shown](https://clerk.com/changelog/2026-10-19-secret-keys-visible-only-on-creation) and store it securely. There are no read scopes to select.
3. On a trusted server, call [GET /v1/instance](https://clerk.com/docs/reference/backend/instance/get) using the key as a bearer credential. Copy the returned `id` starting with `ins_`. Keep the key out of command history and logs.
4. With shared OIDC sign-in enabled, open **Connectors** > **Clerk** > **Connect Clerk** as an administrator. Enter the instance ID and secret key, then choose **Save and connect**. Alternatively, configure the server settings below.
5. Choose **Run now** and open **Clerk organization administrator MFA**. Check the result and coverage separately from connection health. Enable a schedule if you want repeat runs.

### Clerk settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_CLERK_WORKSPACE` | Private workspace ID, excluding `demo` |
| `OPEN_COMPLIANCE_CLERK_INSTANCE_ID` | Expected instance ID, checked before each collection |
| `OPEN_COMPLIANCE_CLERK_SECRET_KEY_FILE` | Path to a regular file containing the secret key, at most 64 KiB |

With Docker Compose, include `deploy/compose/clerk.yaml` to mount the file at `/run/secrets/clerk_secret_key`. The server reads it on each run.

The check (`clerk.admin-mfa@1`) pages through [organization memberships](https://clerk.com/docs/reference/backend/organization/get-instance-organization-membership-list) and reads [each distinct administrator](https://clerk.com/docs/reference/backend/user/get-user) once. A reported `two_factor_enabled: false` fails the check. A pass requires complete evidence and MFA enabled for every administrator. Missing users, missing MFA status, an empty administrator list or interrupted reads cannot produce a pass. Receipts retain administrator IDs, display names when available and MFA status for offline replay.

This measures enrollment for the [built-in organization administrator role](https://clerk.com/docs/guides/organizations/control-access/role-sets). It excludes custom roles and Clerk Dashboard staff. The [Backend API](https://clerk.com/docs/reference/backend-api/2026-08-20) instance read does not expose instance-wide MFA enforcement, password policy or maximum session lifetime. Review those settings separately in Clerk Dashboard.

## Kubernetes setup

Connect one cluster to a private workspace using shared OIDC. The connector sends only HTTPS GET requests. It reads cluster-wide lists, so use it only where the workspace is permitted to see all namespaces. Pod lists can include environment values. The collector discards raw objects and keeps only names and policy facts. It never requests Secrets or pod logs.

### Connect Kubernetes step by step

1. Have a cluster administrator create a dedicated [ServiceAccount](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/) in an existing namespace. The examples use `evidence` and `oc-reader`. Run these commands against the intended cluster with a trusted kubectl context.

   ```sh
   kubectl -n evidence create serviceaccount oc-reader
   kubectl create clusterrolebinding oc-reader-view --clusterrole=view --serviceaccount=evidence:oc-reader
   kubectl create clusterrole oc-reader-bindings --verb=list --resource=clusterrolebindings.rbac.authorization.k8s.io
   kubectl create clusterrolebinding oc-reader-bindings --clusterrole=oc-reader-bindings --serviceaccount=evidence:oc-reader
   ```

2. The built-in [view ClusterRole](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#user-facing-roles) covers namespaces, pods and NetworkPolicies. The last two commands grant just the additional `list` verb on `clusterrolebindings` in `rbac.authorization.k8s.io`. Without it the bindings check has insufficient evidence. Do not grant cluster-admin.
3. In a trusted [kubeconfig](https://kubernetes.io/docs/reference/config-api/kubeconfig.v1/), find the selected cluster’s `server` and the PEM CA file referenced by `certificate-authority`. If embedded, decode `certificate-authority-data` from base64. Use an HTTPS DNS name with an optional port and no path. Private networks are supported for self-hosted clusters. Localhost, IP literals, link-local destinations and redirects are rejected.
4. Issue a [short-lived token](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_token/) with `kubectl -n evidence create token oc-reader`. Keep it private and rotate it before expiry. In **Connectors** open **Kubernetes**, choose **Connect Kubernetes**, enter the server, CA and token and save. Run the checks and review each permission before enabling a schedule.

### Kubernetes settings

For server-managed configuration set `OPEN_COMPLIANCE_KUBERNETES_WORKSPACE` to the owning workspace ID and `OPEN_COMPLIANCE_KUBERNETES_URL` to the API origin. Set `OPEN_COMPLIANCE_KUBERNETES_CA_FILE` and `OPEN_COMPLIANCE_KUBERNETES_AUTH_TOKEN_FILE` to paths outside the checkout. Add `-f deploy/compose/kubernetes.yaml` to the existing Compose invocation to mount both files read-only. Each run reads them again.

| Check | Evidence and limits |
| --- | --- |
| `kubernetes.cluster-admin-bindings@1` | Names [ClusterRoleBindings](https://kubernetes.io/docs/reference/kubernetes-api/rbac/cluster-role-binding-v1/) referencing cluster-admin, including bootstrap bindings. Review them before changing any grant. |
| `kubernetes.network-policies@1` | Compares [namespaces](https://kubernetes.io/docs/reference/kubernetes-api/core/namespace-v1/) with the complete [NetworkPolicy](https://kubernetes.io/docs/reference/kubernetes-api/networking/network-policy-v1/) list. Presence alone cannot establish traffic isolation. |
| `kubernetes.privileged-pods@1` | Names [pods](https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/) with privileged regular, init or ephemeral containers. |
| `kubernetes.pod-security@1` | Checks the explicit [enforce label](https://kubernetes.io/docs/tasks/configure-pod-container/enforce-standards-namespace-labels/) for baseline or restricted. Cluster defaults and exemptions are outside the check. |
| `kubernetes.secrets-encryption@1` | Always insufficient evidence. The resource API cannot verify [encryption at rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/). Ask the control plane administrator to verify storage separately. |

## Sentry setup

The Sentry connector reads the members of one Sentry organization (`GET /api/0/organizations/{organization}/members/`, on sentry.io or a self-hosted Sentry) through the Bearer auth token of an internal integration, and evaluates **Sentry member two-factor authentication** (`sentry.members-two-factor@1`): every accepted member must have two-factor authentication turned on, or sign in through the organization's SSO provider where you confirmed that the provider enforces multi-factor authentication. It issues strictly HTTP `GET` requests with redirects disabled, writes nothing to Sentry, and reads no project, event or issue data. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Sentry** > **Connect** in the app, or with the settings below.

### Connect Sentry step by step

The **Connect Sentry** form asks for an optional **Sentry address**, **Organization slug** and **Auth token**.

1. **Organization slug:** the name in your Sentry address, such as `example` in `example.sentry.io` or `sentry.io/organizations/example/`.
2. As a **Manager** or **Owner** of the Sentry organization, open the organization menu at the top left and choose **Settings** to open **Organization Settings** (not **Account Settings**, whose Developer Settings hold personal tokens and OAuth applications). In its side panel go to **Custom Integrations** > **Create New Integration**, then select **Get started** next to **Internal Integration**.
3. Name it `Open Compliance`, set **Member** to **Read**, leave every other permission at **No Access**, and save.
4. Under **Tokens**, copy the token.
5. In Open Compliance, open **Connectors** > **Sentry**, choose **Connect Sentry**, leave **Sentry address** empty for sentry.io, fill the rest and choose **Save and connect**.

Connected looks like this: the **Sentry** row on **Connectors** reads **Connected** and the two-factor check shows a result.

### Sentry settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_SENTRY_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_SENTRY_URL` | Optional. The `https://` address of a self-hosted Sentry, with no path. Unset reads `https://sentry.io` |
| `OPEN_COMPLIANCE_SENTRY_ORGANIZATION` | The organization slug, as in the address of its Sentry pages |
| `OPEN_COMPLIANCE_SENTRY_AUTH_TOKEN_FILE` | Path to the regular file holding the auth token (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/sentry.yaml` mounts the token file read-only at `/run/secrets/sentry_auth_token`. In Sentry, create an internal integration under **Settings** > **Custom Integrations** with the **Member: Read** permission only (`member:read`) and copy its token. Under **Tests** > **Settings**, **Excluded accounts** (`excluded_members`) leaves named email addresses out of scope, and **SSO provider enforces multi-factor authentication** (`sso_enforces_mfa`) records your confirmation: until it is confirmed, a member who signs in through SSO without Sentry two-factor authentication stays undecided and the check records insufficient evidence. Invitations that are not accepted yet are out of scope. Operators run checks on demand (`POST /api/connectors/sentry/runs`), configure the 1–168 hour schedule (`POST /api/connectors/sentry/schedule`), inspect recorded runs (`GET /api/connectors/sentry`), and disconnect or reconnect via **Connectors**.

## Notion setup

The Notion connector lists the people of one Notion workspace (`GET https://api.notion.com/v1/users`) through the API token of an internal connection, and evaluates **Notion members on the company's email domains** (`notion.members-allowed-domains@1`): every member's email address must be on a domain you allow. It issues strictly HTTP `GET` requests with redirects disabled, writes nothing to Notion, and reads no page or database content. Bots are out of scope, and Notion's API does not list guests, so the check does not cover them. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Notion** > **Connect** in the app, or with the settings below.

### Connect Notion step by step

The **Connect Notion** form asks for **Notion workspace name** and **Integration token**.

1. On [Free and Plus](https://www.notion.com/help/create-integrations-with-the-notion-api), only workspace owners can create internal connections. On Business and Enterprise, owners can also authorize members or groups. Switch to the intended workspace before opening the [Developer portal](https://app.notion.com/developers/connections).
2. Go to [Developer connections > New connection](https://developers.notion.com/guides/connections-and-tokens/internal-connections). Name it `Open Compliance`, choose **API token** under **Authentication method** and select **Create connection**.
3. On **Configuration**, clear every content capability you can, select [User information with email addresses](https://developers.notion.com/reference/capabilities), save and copy the **API token**. The [user listing](https://developers.notion.com/reference/get-users) needs no shared pages.
4. In Open Compliance, open **Connectors** > **Notion** > **Connect Notion**. Enter the workspace name, paste the API token into **Integration token** and choose **Save and connect**.
5. Under **Tests** > **Settings**, set **Allowed email domains**.

Connected looks like this: the **Notion** row on **Connectors** reads **Connected** and the email domain check shows a result.

### Notion settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_NOTION_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_NOTION_NAME` | The name of the Notion workspace the internal connection belongs to; checks and runs are recorded under it |
| `OPEN_COMPLIANCE_NOTION_TOKEN_FILE` | Path to the regular file holding the integration token (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all three variables and `deploy/compose/notion.yaml` mounts the token file read-only at `/run/secrets/notion_token`. Use the [internal connection above](#connect-notion-step-by-step). The optional [workspace lookup](https://developers.notion.com/reference/get-self.md) needs a content, property or comment capability to verify the workspace so you can replace the credential later without removing the connection, but is not required for collection or any check.

Under **Tests** > **Settings**, set **Allowed email domains** (`allowed_email_domains`): until it is set the check records insufficient evidence. A member whose email Notion does not report stays undecided. Operators run checks on demand (`POST /api/connectors/notion/runs`), configure the 1–168 hour schedule (`POST /api/connectors/notion/schedule`), inspect recorded runs (`GET /api/connectors/notion`), and disconnect or reconnect via **Connectors**.

## Confluence setup

The Confluence connector reads the current spaces of one Confluence Cloud site (`GET /wiki/api/v2/spaces`) and each space's permissions (`GET /wiki/api/v2/spaces/{id}/permissions`) with an Atlassian account's email address and API token, and evaluates **No Confluence space open to anonymous visitors** (`confluence.no-anonymous-space-access@1`): no space may grant a permission to anonymous users. It connects only to `https://<site>.atlassian.net`, issues strictly HTTP `GET` requests with redirects disabled, writes nothing to Confluence, and reads no page content. Confluence Data Center is not supported. Like the other enterprise connectors it refuses to start in public demo mode.

An administrator can connect it from **Connectors** > **Confluence** > **Connect** in the app, or with the settings below.

### Connect Confluence step by step

The **Connect Confluence** form asks for **Site**, **Account email** and **API token**.

1. **Site:** the first part of your Confluence address: `example` for `https://example.atlassian.net`.
2. Use a dedicated Atlassian account with [site access (**Can use**)](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-space/) that can [view every space](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-space-permissions/). The site lists only spaces visible to the account.
3. Sign in as that account and open [API tokens](https://id.atlassian.com/manage-profile/security/api-tokens). Choose **Create API token** (without scopes), name it, set an expiration date (1–365 days) and select **Create**. Select **Copy to clipboard** now. [Atlassian only shows the token once](https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/).
4. In Open Compliance, open **Connectors** > **Confluence**, choose **Connect Confluence**, fill the site, the account's email and the token, and choose **Save and connect**.

Connected looks like this: the **Confluence** row on **Connectors** reads **Connected** and the anonymous access check shows a result.

### Confluence settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_CONFLUENCE_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_CONFLUENCE_SITE` | The site name: `example` for `https://example.atlassian.net` |
| `OPEN_COMPLIANCE_CONFLUENCE_EMAIL` | The email address of the Atlassian account the API token belongs to |
| `OPEN_COMPLIANCE_CONFLUENCE_API_TOKEN_FILE` | Path to the regular file holding the API token (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all four variables and `deploy/compose/confluence.yaml` mounts the token file read-only at `/run/secrets/confluence_api_token`. Use a dedicated account that can view every space (a space the account cannot see is not listed, so the check cannot cover it), and create its token at **Atlassian account** > **Security** > **API tokens**. Use a classic (unscoped) API token: the connector signs in at the site's own address, where Atlassian's scoped tokens are not accepted. Under **Tests** > **Settings**, **Excluded spaces** (`excluded_spaces`) leaves named space keys out of scope, for example a public documentation space. A space whose permissions could not be read stays undecided. Operators run checks on demand (`POST /api/connectors/confluence/runs`), configure the 1–168 hour schedule (`POST /api/connectors/confluence/schedule`), inspect recorded runs (`GET /api/connectors/confluence`), and disconnect or reconnect via **Connectors**.

## Zendesk setup

The **Zendesk team member two-factor authentication** check (`zendesk.team-members-two-factor@1`) reads [List Users](https://developer.zendesk.com/api-reference/ticketing/users/users/#list-users) (`GET /api/v2/users`) for admins and agents. It checks the [two_factor_auth_enabled field](https://developer.zendesk.com/api-reference/ticketing/users/users/#json-format) for each active team member. It never requests tickets or end users, follows no redirects and cannot run in public demo mode.

### Connect Zendesk step by step

1. Sign in as a Zendesk admin. [Client credentials use the permissions of the person who created the client](https://developer.zendesk.com/documentation/authentication/oauth-migration/#client-credentials-grant). The check needs an admin to see other members’ two-factor status. Missing status gives insufficient evidence.
2. In **Admin Center** → **Apps and integrations** → **APIs** → **OAuth clients**, [create a confidential client](https://developer.zendesk.com/documentation/authentication/oauth-migration/). No redirect URL is needed. Set **Allowed scopes** to [`users:read`](https://developer.zendesk.com/api-reference/ticketing/oauth/grant_type_tokens/#scopes) only. Save the identifier and the secret shown once.
3. Open **Connectors** → **Zendesk** → **Connect Zendesk**. Choose **OAuth**. Enter the subdomain (`example` for `https://example.zendesk.com`), the identifier as **OAuth client ID** and the **OAuth client secret**. Choose **Save and connect**. Look for **Connected** and a result for the two-factor check.

The server seals the saved secret. Each run uses the [client credentials grant](https://developer.zendesk.com/documentation/authentication/oauth-migration/#client-credentials-grant) at `POST https://<subdomain>.zendesk.com/oauth/tokens` with only `users:read`. The bearer token stays in memory for that run. There is no refresh token or browser approval.

**Existing API tokens.** Keep the existing [admin email and API token](https://developer.zendesk.com/api-reference/introduction/security-and-auth/#api-token-deprecated) together. [Zendesk’s retirement timeline](https://developer.zendesk.com/documentation/authentication/oauth-migration/#migration-timeline) blocks API tokens for accounts created from July 28, 2026 and deactivates tokens after 30 days of inactivity. New token creation was blocked for all accounts on October 27, 2026. All remaining tokens stop working on April 30, 2027.

Use **Change credentials** to verify and replace the current secret with the same client ID or admin email. To switch methods, use **Remove connection** and connect again. For server-managed settings, replace both settings of the old method together and restart. Never configure both pairs.

### Zendesk settings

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
