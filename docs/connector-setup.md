# Bring your own connector credentials

An Open Compliance installation owns its provider registrations, credentials, and data scopes. Start with the connector's supported operations and request access to the fewest resources and read scopes needed by the selected checks.

## GitHub App setup

Configure [shared OIDC sign-in with MFA](../README.md#shared-sign-in-with-oidc) before connecting a real repository. Create a GitHub App for the installation [from its manifest](#create-the-github-app-in-one-step) or [by hand](#create-the-github-app-by-hand), with read-only permissions only, and install it on the repositories in scope. Configure the app with the workspace, numeric App ID, numeric installation ID, and one server-side private key source, then [select the repositories it collects](#select-repositories) in the app.

### Create the GitHub App in one step

[`deploy/github/app-manifest.json`](../deploy/github/app-manifest.json) describes the App: the read-only permissions below, no webhook and no events, private to its owner. GitHub creates an App from it in one step. [Registering a GitHub App from a manifest](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest)

1. Start Open Compliance with shared sign-in and open **GitHub connection** as a workspace operator. Before the App is configured the screen says the connection is not set up and offers **Create GitHub App**.
2. Choose **Create GitHub App**, enter the organization's login (as in `github.com/<organization>`; leave it empty for a personal account) and a name. App names are unique on GitHub. **Continue to GitHub** posts the manifest to GitHub with this installation's address as its return address.
3. On GitHub, review the App and its permissions and choose **Create GitHub App**. GitHub returns to the GitHub connection screen with a one-time code, valid for an hour. The server exchanges it with `POST /api/connectors/github/app-manifest/conversions` and shows the App ID and private key once. Open Compliance does not store or log the key.
4. Download the key and save it on the server as a file readable only by the app (for Docker Compose, under the secret directory, for example `/run/secrets/<app>.private-key.pem`). Set `OPEN_COMPLIANCE_GITHUB_APP_ID` to the App ID and `OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE` to the file's path.

The manifest flow needs the browser and GitHub; the server only makes the code exchange. Without the screen, open the manifest file, replace `compliance.example.com` with the installation's public address, and follow GitHub's manifest steps.

### Create the GitHub App by hand

In GitHub, open **Settings**, **Developer settings**, **GitHub Apps**, **New GitHub App** (for an organization: the organization's **Settings**, **Developer settings**, **GitHub Apps**). Turn **Webhook** off, keep the App private, grant exactly these permissions and generate a private key.

| Permission | Access | Used by |
| --- | --- | --- |
| Repository: Metadata | Read-only | Every GitHub test; GitHub grants it to every App |
| Repository: Pull requests | Read-only | Change approval |
| Repository: Administration | Read-only | Default branch protected, Approving review required, New commits need new approval, Force push and deletion blocked, Status checks required, Code owner review required, Dependabot alerts on, Secret scanning and push protection on |
| Repository: Contents | Read-only | Code owner review required (reads whether a CODEOWNERS file exists) |
| Organization: Administration | Read-only | Organization requires two-factor authentication |

No permission is write, and no other permission is requested. A test whose permission the installation has not accepted records insufficient evidence that names the permission, never a failure.

### Install the App and set the connection

1. Open the App's page on GitHub (`https://github.com/apps/<app>`), choose **Install**, pick the organization and **Only select repositories**, and select the repositories in scope. The installation's address ends with its numeric ID (`.../settings/installations/<id>`).
2. Set `OPEN_COMPLIANCE_GITHUB_WORKSPACE`, `OPEN_COMPLIANCE_GITHUB_APP_ID`, `OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID` and `OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE` as in the table below, and recreate the application service.
3. When the App gains a permission later, for example after an upgrade that adds a test, GitHub asks an organization owner to accept it on the installation page. Until then those tests show insufficient evidence, and the GitHub connection screen names each permission with **Open GitHub**.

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
| Status checks required | Classic protection or an active rule requires at least one status check | Security testing, Change approval |
| Code owner review required | Code owner review is required and a CODEOWNERS file exists in `.github/`, the root or `docs/` | Change approval, Separation of duties |
| Dependabot alerts on | GitHub reports Dependabot alerts as enabled | Vulnerability management |
| Secret scanning and push protection on | Both are enabled, read from the repository or its code security configuration | Authentication standard, Data leakage prevention |
| Organization requires two-factor authentication | The organization reports two-factor authentication as required (REST, confirmed by GraphQL when REST leaves it empty) | Authentication standard |

Each test fails only when every source it needs was read and none shows the setting on. A source the App cannot read (a permission not accepted, a rate limit, a page that did not arrive, a value GitHub hides from Apps) is insufficient evidence with its coverage reason, never a pass or a failure. Rulesets in evaluate or disabled mode do not count, because GitHub's rules for a branch list only active ones. Each repository token names only that repository by ID with the read permissions above that the installation has accepted.

#### Check it works

1. On **Connectors**, choose **Validate** for GitHub: every selected repository is reachable.
2. On **GitHub connection**, choose **Verify repositories**, select the repositories in scope, then choose **Run tests** under **Repository settings tests**.
3. Each repository row shows its results; **View tests** lists every test with its result, and **Open check** opens the recorded check with its observations. The organization's two-factor test appears under **Organization tests**. If a permission is missing, the screen names it with **Open GitHub**; accept it there and run the tests again. The results also appear in **Tests** and in the starter controls they support.

### Upgrade from one configured repository

A deployment that set `OPEN_COMPLIANCE_GITHUB_REPOSITORY` keeps collecting with no manual step. Its first verification, or its next scheduled job when the schedule names that repository, resolves the name to the repository's ID and selects it, recorded as done at upgrade rather than by a member. Its windows, checkpoints and evidence stay attached. After that the variable is no longer read for collection: once any repository is decided, manual capture, date windows and the schedule refuse to fall back to it (`409 connector_repository_not_selected`) until a repository is selected; map the repository to a scope entry and decide the other repositories the installation reaches. A deployment without the variable starts with nothing selected.

### Verify repository access

A signed-in operator can send a same-origin `POST /api/connectors/github/verify` with their `workspaceId` and `memberId`. The app requests read-only Pull requests and Metadata permissions, then uses the token to confirm the configured repository is the only accessible repository in its scope. The response reports reachability separately from recorded collection coverage. The coverage includes the last complete checkpoint and the most recent recorded window, which can be incomplete. A scope with no recorded attempts returns an empty history. The request saves the repository identity for the newest successful probe in the configured scope after rechecking the operator. If probes overlap, the order they began determines which successful identity is retained. It leaves evidence and collection checkpoints in place. [GitHub installation tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app) · [Installation repositories](https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation)

### Read recorded coverage

Operators can use `GET /api/connectors/github/coverage` to read recorded coverage for the configured scope without contacting GitHub. The view shows the last successful verification time, the exclusive end of the last complete collection, and the latest stored window. A complete window includes its stored pull request capture count, which may be zero. A partial window reports no count and leaves the complete checkpoint in place. A configured scope without a saved verification displays as unverified.

An enabled schedule for the matching installation and immutable repository provides a cadence. Coverage becomes stale when the checkpoint is older than that interval at the database UTC time. Without a matching enabled schedule, the view shows recorded coverage without classifying its freshness. Verify reports live reachability separately from the saved coverage and rule outcomes.

### Collect a date window

In **GitHub connection**, collect pull requests merged from the inclusive UTC start up to the exclusive UTC end. Choose a past cutoff. After the first complete window, start each new window at the reported checkpoint. An empty but complete window advances the checkpoint. After confirming the repository identity, repeating a completed window returns its recorded count and the current checkpoint without listing pull requests again.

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

Run Prowler 5.53.0 using your own authorized AWS configuration and request a JSON-OCSF report for just this check. [Pinned report format](https://github.com/prowler-cloud/prowler/blob/5.53.0/docs/user-guide/cli/tutorials/reporting.mdx) · [Pinned check](https://github.com/prowler-cloud/prowler/blob/5.53.0/prowler/providers/aws/services/s3/s3_account_level_public_access_blocks/s3_account_level_public_access_blocks.py)

```sh
prowler aws --checks s3_account_level_public_access_blocks -M json-ocsf
```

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

## Google Workspace setup

The on-demand Google Workspace connector collects Directory 2-Step Verification evidence for the configured roster. Configure the client and server-side secret using the on-demand consent settings below.

1. Select an organization-owned Google Cloud project and enable the Admin SDK API.
2. Configure the OAuth audience and request `https://www.googleapis.com/auth/admin.directory.user.readonly`. Have the consenting administrator confirm access to the selected Directory accounts.
3. Create a **Web application** OAuth client. Register the exact public HTTPS origin followed by `/api/connectors/google-workspace/callback` as an authorized redirect URI.
4. Configure shared OIDC sign-in for Open Compliance. Set the connector workspace ID, literal Google customer ID, comma-separated immutable user IDs, and client ID on the server. Put only the OAuth client secret value in a private file readable by the app container's UID 10001. Use the connector overlay to mount it read-only.

```sh
export OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE=/secure/open-compliance/google-client-secret
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f compose.google-workspace.yaml run --rm --no-deps app check-deployment
```

Use the same project and overlay files when starting the deployment. Add any database or CA overrides used by that installation. With a current database and valid shared sign-in settings, preflight reports `googleWorkspace: configured`. A live acceptance run also requires completing operator consent and verifying the resulting receipt against the selected test accounts. [Create a Google Cloud project](https://developers.google.com/workspace/guides/create-project) · [Create access credentials](https://developers.google.com/workspace/guides/create-credentials) · [Directory API scopes](https://developers.google.com/workspace/admin/directory/reference/rest/v1/users/get)

### On-demand Directory consent

Configure shared OIDC sign-in, then register the installation's exact public origin followed by `/api/connectors/google-workspace/callback` as the Google client redirect. Set `OPEN_COMPLIANCE_GOOGLE_WORKSPACE`, `OPEN_COMPLIANCE_GOOGLE_CUSTOMER`, `OPEN_COMPLIANCE_GOOGLE_USER_IDS` (comma-separated immutable Directory IDs), and `OPEN_COMPLIANCE_GOOGLE_CLIENT_ID`. Mount the client secret read-only and point `OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE` to its container path.

A signed-in workspace operator posts to `/api/connectors/google-workspace/start` from the application origin, then opens the returned authorization URL. After consent the operator confirms collection in the same browser. Each attempt expires after ten minutes. Starting again replaces the previous attempt for that session. The API consumes the verifier before contacting Google and rechecks operator access before saving observations. Read the most recent run using `GET /api/connectors/google-workspace/latest`. A successful read of the selected roster records complete coverage. A Directory failure records incomplete coverage and insufficient evidence. The result applies only to the selected accounts.

Each run is also recorded as an Evidence check through the shared connector contract, so it can be reviewed, linked to a control revision and selected for an audit engagement like a GitHub check. The collection and `latest` responses name it in `checkId`. The check records the requested accounts, collection time and source coverage separately from the outcome. Partial or unknown coverage never records a passing result. Delivering the same run twice keeps one check. The `latest` response also reports connection health. A revoked or degraded connection is recorded on its own and never changes a stored result. Runs saved before this upgrade keep their receipts and exports, and gain a check when the server starts.

### Replay an exported Directory run

A signed-in workspace operator can download a specific run with a same-origin POST to `/api/connectors/google-workspace/runs/{id}/export`. Use the stored run ID from the collection response. The JSON download contains private customer and user IDs, the recording time, configured roster, observation flags, source coverage and recorded rule result. Keep it in private evidence storage. Deliver the response's `X-Content-SHA256` value through a trusted channel for the recipient.

With the exported file and the pinned digest, replay the rule with networking disabled and a read-only mount.

```sh
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$PWD/google-directory-run.json,target=/run.json,readonly" \
  open-compliance-verifier verify-google-directory /run.json "$expected_digest"
```

The verifier checks the exact exported bytes, validates the selected scope, then recomputes the recorded rule version. Incomplete collections replay as insufficient evidence. The digest authenticates the bytes only to the extent that the recipient trusts its source.

### Replay a connector check

Any check recorded through the connector contract can be downloaded with a same-origin POST of `{"workspaceId": "<workspace>"}` to `/api/checks/{id}/connector-record`. Operators and reviewers with a grant for the check can download it. The JSON contains the rule identity and version, target, collection run, source coverage, outcome and observations, with an `X-Content-SHA256` integrity pin. Replay it offline with `open-compliance-api verify-connector-check <file> <sha256:digest>`. The verifier confirms that the check ID addresses exactly this record, that the rule version is known, and that partial or unknown coverage does not report a passing outcome.

## Credential management

Operators manage enabled connectors on the **Connectors** screen (`/?view=connectors`, API `/api/connectors/inventory`). It lists each provider with its selected resources, where its secret is read from, its connection health, the last attempt, the last complete run and the next scheduled run. Environment settings are the bootstrap: a connector nobody has changed uses them unchanged. After a rotation the inventory's reference is the active one: startup, every scheduled run, manual capture, the setup check and `check-deployment` sign with it, and the `*_FILE` key is no longer read. A connector secret never stops the server: when the active key cannot be read, the server starts, GitHub health shows failing with the reason, and collection waits until the file is readable again or another reference is rotated in. A restored file needs no restart: manual capture, Verify and Validate read it again on their next use, and a scheduled run reads it when it starts. `check-deployment` reports GitHub as invalid while the key in force cannot be read or holds no RSA private key.

| Setting | Purpose |
| --- | --- |
| `OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY` | Absolute path of the directory every runtime secret reference must resolve inside, for example `/run/secrets` in Docker Compose. Without it, rotation on the Connectors screen is unavailable and the `*_FILE` settings stay the only source. The directory must be owned by the operator and not shared with other services. |

- **Validate** makes a dry read: GitHub mints a repository-scoped token for each selected repository and reports which are reachable and which read permissions are missing. The result is recorded as connection health.
- **Change scope** sets the GitHub repositories the connector may read. Names compare case-insensitively, as on GitHub. Scheduled runs, manual capture and date windows collect only the configured repository and only while it is selected; the screen marks it as collected, and shows no next run while it is left out.
- **Rotate secret** takes a file name or a path inside the secret directory, never the secret itself. A reference with `..`, a path outside the directory, a symbolic link at any step, a hard link, anything but a regular file, or a file over 4 KiB (a 4096-bit RSA key in PEM is about 3.3 KB) is refused. Mount key files directly, not through links. The new key passes a dry read against every selected repository first, the next run uses it without a restart, and the replaced reference is kept until a run with the new one completes. GitHub Apps accept two private keys at once, so delete the old key in GitHub only after the screen no longer lists a previous reference.
- **Disconnect** stops every new run, scheduled or manual, and records who disconnected and when. Earlier runs, checks and receipts stay readable and exportable. **Reconnect** resumes collection with the recorded selection and reference.
- Health is its own state (healthy, degraded, failing, disconnected), separate from source coverage and check results. Every change is an Activity event; secret values never appear in responses, logs, Activity or the database.
- Google Workspace appears with its customer account, the number of selected users and its client secret file; its scope and secret still come from the deployment settings.

Support local deployment with operator-managed secret files or service environment injection. Docker Compose deployments can use the same documented key names with their preferred secret manager. Credential rotation must revalidate the scope and preserve evidence from previous runs.

## Optional Doppler injection

Doppler can inject server environment variables for a deployment that already uses it. Use the dedicated Open Compliance workspace and its `open-compliance` project, with a config in the appropriate `dev`, `stg`, or `prd` environment. Authenticate the CLI to that workspace or use a service token scoped to one of its configs. Project names can repeat across workspaces, so verify the credential's workspace before selecting the project and config. Keep the credential on the host.

Compose accepts `OPEN_COMPLIANCE_DATABASE_URL` as an optional direct override for the application. To keep the URL in a mounted file, use the external PostgreSQL overlay. [External PostgreSQL configuration](../README.md#use-external-postgresql) The defaults keep the synthetic demo usable without a secret manager. Connector-specific keys will be documented when each connector ships. After setting the desired server environment in Doppler, an authorized operator can run:

```sh
doppler run --project open-compliance --config dev -- docker compose up -d
```

Use a config-scoped read-only service token for noninteractive deployments and keep it in the host or pipeline's secret store. Verify environment resolution without printing values, and recreate the app service after rotating a secret it reads at startup. [Doppler CLI](https://docs.doppler.com/docs/cli) · [Doppler service tokens](https://docs.doppler.com/docs/service-tokens)
