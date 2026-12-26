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

To change a connection later, choose **Edit connection** in the menu of the connector's page. It has every field of the connect form. A saved key stays as it is when you leave its field empty, but a new address, site or region asks for the key again: a saved key is only ever sent to the address it was entered for. On AWS, each added account has **Edit account** in its own menu. A new key for an account the app has read is tried before it is saved, and refused when it does not open that account. After any other change, such as another account, address or sign-in method, the server checks only how the values are written. They replace the former ones when you save, and the run that follows shows whether they work, so check them first. The schedule and the test settings stay. Google Workspace, Slack and the connectors that connect an account in a step of its own (Azure DevOps, Bitbucket, DigitalOcean, GitLab, JumpCloud, MongoDB Atlas, Render) have **Change credentials** there instead.

A setting the server's environment sets (for example in `.env` or `settings.env`) keeps that value and cannot be changed in the app. Saving keys needs the server encryption secret; the cloud installer always sets one. Connectors no longer need shared sign-in to start, on a server set up either way, and an administrator can run them by hand; [shared sign-in with OIDC and MFA](sign-in-and-access.md#shared-sign-in-with-oidc) is still recommended for the administrators who connect them. Scheduled GitHub and Google Workspace collection works with either sign-in method. The public demo refuses connectors.

An administrator can also **Turn off** any connector. Its settings then read as unset, whether they were saved in the app or set in the environment, and its tests stop running until it is turned on again. Saving settings, turning a connector off and turning it on are recorded in **Activity**.

The rest of this guide sets connectors up on the server instead, which suits servers managed as code.

## First result from a clean install

Each path below starts from a fresh clone and ends with a verified connection and a first result in the browser. It names every file you create or change: `.env` beside `compose.yaml`, which Compose reads for every command, and the secret files, kept outside the checkout: one per connector, and the server encryption secret for scheduled Google Workspace collection. Each secret file is mounted by a Compose overlay that ships with the checkout. Nothing else is edited. Run every command from the checkout with the same `-p` project name and the same `-f` files.

On a server installed with the [cloud installer](../deploy/cloud/README.md#settings), put the settings in `/var/lib/opencompliance/settings.env` instead of `.env`, name each connector's overlay in `OC_CONNECTORS` there, and run `sudo opencompliance update`: the installer keeps its own Compose files and adds the overlays. The installer already has an encryption secret and its overlay: leave out the steps that create one, the `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` line and `compose.encryption-secret.yaml`, because a second secret would make the stored connector credentials unreadable.

### Before either connector

1. Set up [shared sign-in with OIDC](sign-in-and-access.md#shared-sign-in-with-oidc) and, for an address other people use, [HTTPS](self-hosting.md#run-shared-deployments-over-https). Put those settings in `.env`. Connectors also start with invitation-link sign-in, and an administrator can run them by hand. Scheduled GitHub and Google Workspace collection works with either sign-in method.
2. Start Open Compliance (`docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml up --build -d`), link your identity as an operator of the `default` workspace with `link-oidc-identity`, and sign in.
3. Add at least one system to **Program scope**: every repository you collect is mapped to a scope entry.
4. Open **Connectors**. GitHub and Google Workspace both read **Not connected**.

### First GitHub check

1. Open **GitHub** and choose **Create GitHub App**. Follow [Create the GitHub App in one step](connectors/github-app-setup.md#create-the-github-app-in-one-step): GitHub returns to the screen, which shows the App ID and the private key once.
2. Save the key on the host outside the checkout, for example `/secure/open-compliance/github-app.pem`, owned by UID 10001 (the app container's user) with mode `0400`.
3. Install the App on the repositories in scope and note the installation ID from the installation's address ([Install the App and set the connection](connectors/github-app-setup.md#install-the-app-and-set-the-connection), step 1).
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

6. **GitHub** now reads **Connected · Not checked yet**. Choose **Verify repositories**, then select each repository in scope with its scope entry ([Select repositories](connectors/github-app-setup.md#select-repositories)). Every selected repository is listed as reachable, and GitHub reads **Connected · Verified**.
7. Selecting the first repository starts a 24-hour schedule for all selected repositories. To see results immediately, choose **Run now** on **GitHub**. Each repository row counts its results; pressing the repository opens them, and **Open check** there opens the recorded check. The same checks are listed under **Tests**.

### First Google Workspace run

1. Create the Google Cloud project, the OAuth audience with the nine read-only scopes and the **Web application** client, as [Google Workspace setup](connectors/google-workspace-setup.md#google-workspace-setup) steps 1 to 3 say.
2. Save only the client secret value on the host outside the checkout, for example `/secure/open-compliance/google-client-secret`, readable by UID 10001.
3. Scheduled collection needs the server encryption secret. A server has one, and a second would hide the first. If you ran `scripts/setup.sh`, or connected something before, keep the secret you have and go on. Otherwise save one on the host outside the checkout, for example `openssl rand -base64 32 > /secure/open-compliance/encryption-secret`, readable by UID 10001 ([handoff signing](offline-verification.md#verify-an-audit-handoff-package-offline) says what it protects). Without it each collection needs an operator to approve access in Google.
4. Add to `.env`:

   ```sh
   OPEN_COMPLIANCE_GOOGLE_WORKSPACE=default
   OPEN_COMPLIANCE_GOOGLE_CUSTOMER=<customer ID>
   OPEN_COMPLIANCE_GOOGLE_CLIENT_ID=<client ID>
   OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE=/secure/open-compliance/google-client-secret
   OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE=/secure/open-compliance/encryption-secret
   ```

   Leave out the last line without scheduled collection, and when the server has its secret already. Both `_FILE` settings are host paths here: `deploy/compose/google-workspace.yaml` mounts the client secret and `compose.encryption-secret.yaml` the encryption secret, read-only as Compose secrets, and point the app at their container paths.
5. Check the settings, then recreate the app with the overlays (leave out `compose.encryption-secret.yaml` without scheduled collection). The check reports `googleWorkspace: configured`. Add `deploy/compose/github.yaml` too when you use both connectors.

   ```sh
   docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
     -f deploy/compose/google-workspace.yaml -f compose.encryption-secret.yaml run --rm --no-deps app check-deployment
   docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
     -f deploy/compose/google-workspace.yaml -f compose.encryption-secret.yaml up -d
   ```

6. **Google Workspace** now reads **Connected · Not checked yet**. Choose **Connect Google Workspace**, then **Continue to Google**, and approve the read-only scopes in Google as a super admin. Google returns you to an Open Compliance page, **Finish connecting Google Workspace**, with one button, **Collect administrator evidence**: choose it, and the browser comes back to **Google Workspace** with the run.
7. The first run lists every administrator it found under **Administrator roster**. None is confirmed yet, so the run is incomplete: the screen reads **Connected · Last run incomplete**, and **Last complete run** reads **None yet**. Confirm or exclude each administrator ([Administrator roster](connectors/google-workspace-setup.md#administrator-roster)), then choose **Run again**. With the encryption secret from steps 3 to 5, storing the Google grant starts a 24-hour schedule. You can change the interval or turn it off on **Google Workspace**.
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

Only these attempts set the state: for GitHub, each scheduled run, and **Verify connection**, **Verify repositories**, **Run now**, **Run again**, **Record pull request** and **Collect evidence** on **GitHub**; for Google Workspace, each collection, from **Run now**, **Run again** or the schedule.

After you remove the GitHub App installation, the next verification or scheduled run reads **Needs attention · Access refused or revoked**: GitHub refuses a token for a removed installation as it refuses a missing permission. After you remove Open Compliance's access in the Google account, the next scheduled collection reads the same, because Google refuses the stored grant; **Reconnect** asks Google for access again, so it does not try the stored grant. Earlier runs, checks and their exports stay readable.

A verification or run that reached only part of the provider reads **Needs attention** with what stopped the rest, for example **A permission is missing** when a selected repository is outside the App's installation or Google refused one administrator listing. A test whose own permission or scope is missing records insufficient evidence that names that permission or scope in its result, and the connection state stays as it was ([GitHub](connectors/github-app-setup.md#repository-and-organization-settings-tests), [Google Workspace](connectors/google-workspace-setup.md#tests-over-every-user-and-the-enforcement-policy)).

### Connector response size limit

Set `OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES` to a whole number of bytes greater than zero to cap how much of any connector HTTP response body the server will read (including OIDC discovery and token responses).

- **Unset (default):** Nothing changes. Connector readers that already enforce a built-in size limit keep that limit, and readers without a built-in limit stay uncapped.
- **Set:** Applies to every HTTP connector reader and replaces any built-in reader limit with the configured byte count. An invalid value (`0`, negative, non-numeric, or whitespace-padded) stops the server at startup.
- **Over the limit:** The server stops reading that response, ends that read as incomplete (`insufficient_evidence`, `source_unavailable`) with a reason stating that the response was larger than the deployment allows, and continues the remaining reads in the run. Never recorded as a pass.

## Cloud systems in Assets

**Assets**, under **Connectors**, lists the systems these connections read for their tests. It asks for no permission beyond theirs.

| Connection | What it lists |
|---|---|
| AWS | [EC2, RDS, S3, Lambda, EKS, EFS, ElastiCache, OpenSearch and Redshift](connectors/aws-account-setup.md#aws-systems-in-assets) |
| Azure | Virtual machines, SQL databases, storage accounts, key vaults, App Service apps, function apps and Kubernetes clusters |
| Google Cloud | Compute Engine instances, Cloud SQL instances, Cloud Storage buckets, BigQuery datasets, Cloud Run services, functions, App Engine services and Kubernetes clusters |
| DigitalOcean | Droplets, managed databases, Kubernetes clusters and App Platform apps |
| Cloudflare | Zones |
| Supabase, Vercel, Netlify | Projects and sites |
| Render | Services, Postgres and Key Value |
| Oracle Cloud | Object Storage buckets |
| Kubernetes | Namespaces, except the cluster's own |

- The machines under Google Cloud and DigitalOcean Kubernetes nodes are left out: the cluster is listed instead.
- Every new system starts without an owner and out of scope. Filter the list, select rows and give them one owner or one scope entry at once.
- A system missing from a complete listing reads **Not seen**. A listing that could not be read to its end changes nothing, and the page names the connection to check.
- A product your credentials may not read is not listed.
- When you turn off a Google Cloud API after its systems were listed, those systems stay in the list as they were, and the page keeps saying that the Google Cloud listing is incomplete.

## [GitHub App setup](connectors/github-app-setup.md)

### [Create the GitHub App in one step](connectors/github-app-setup.md#create-the-github-app-in-one-step)

### [Create the GitHub App by hand](connectors/github-app-setup.md#create-the-github-app-by-hand)

### [Install the App and set the connection](connectors/github-app-setup.md#install-the-app-and-set-the-connection)

### [Select repositories](connectors/github-app-setup.md#select-repositories)

### [Repository and organization settings tests](connectors/github-app-setup.md#repository-and-organization-settings-tests)

### [Upgrade from one configured repository](connectors/github-app-setup.md#upgrade-from-one-configured-repository)

### [Read recorded coverage](connectors/github-app-setup.md#read-recorded-coverage)

### [Collect a date window](connectors/github-app-setup.md#collect-a-date-window)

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

Each workspace binds full Prowler scan imports to one 12-digit AWS account. If the [AWS connector](connectors/aws-account-setup.md#aws-account-setup) is configured for the workspace, its account is used automatically; otherwise set the workspace's declared AWS account ID and expected scope (`expectedChecks`, `expectedRegions`, `expectedServices`, or `catalogRuleIds`) before importing:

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

## [AWS account setup](connectors/aws-account-setup.md)

### [Create the role](connectors/aws-account-setup.md#create-the-role)

### [Find the accounts of an organization](connectors/aws-account-setup.md#find-the-accounts-of-an-organization)

## [Google Workspace setup](connectors/google-workspace-setup.md)

### [Opt-in Alert Center service-account setup (domain-wide delegation)](connectors/google-workspace-setup.md#opt-in-alert-center-service-account-setup-domain-wide-delegation)

### [Consent and the encrypted refresh token](connectors/google-workspace-setup.md#consent-and-the-encrypted-refresh-token)

### [Administrator roster](connectors/google-workspace-setup.md#administrator-roster)

### [Tests over every user and the enforcement policy](connectors/google-workspace-setup.md#tests-over-every-user-and-the-enforcement-policy)

### [Replay a connector check](connectors/google-workspace-setup.md#replay-a-connector-check)

## [Okta setup](connectors/okta-setup.md)

### [Create the API service app](connectors/okta-setup.md#create-the-api-service-app)

### [Connect the server](connectors/okta-setup.md#connect-the-server)

## [Rippling setup](connectors/rippling-setup.md)

### [Create the API token](connectors/rippling-setup.md#create-the-api-token)

## [Google Cloud setup](connectors/google-cloud-setup.md)

### [Leave out projects or folders](connectors/google-cloud-setup.md#leave-out-projects-or-folders)

### [Access the tests need](connectors/google-cloud-setup.md#access-the-tests-need)

### [Set up with the script](connectors/google-cloud-setup.md#set-up-with-the-script)

### [The same steps with gcloud](connectors/google-cloud-setup.md#the-same-steps-with-gcloud)

## [Slack setup](connectors/slack-setup.md)

### [Enterprise organization (optional)](connectors/slack-setup.md#enterprise-organization-optional)

## [Email domain setup](connectors/email-domain-setup.md)

## [Website setup](connectors/website-setup.md)

## Credential management

Operators manage enabled connectors on the **Connectors** screen (`/connectors`, API `/api/connectors/inventory`). It lists each provider with its selected resources, where its secret is read from, its connection health, the last attempt, the last complete run and the next scheduled run. Environment settings are the bootstrap: a connector nobody has changed uses them unchanged. After a rotation the inventory's reference is the active one: startup, every scheduled run, manual capture, the setup check and `check-deployment` sign with it, and the `*_FILE` key is no longer read. A connector secret never stops the server: when the active key cannot be read, the server starts, GitHub health shows failing with the reason, and collection waits until the file is readable again or another reference is rotated in. A restored file needs no restart: manual capture and Verify read it again on their next use, and a scheduled run reads it when it starts. `check-deployment` reports GitHub as invalid while the key in force cannot be read or holds no RSA private key.

| Setting | Purpose |
| --- | --- |
| `OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY` | Absolute path of the directory every runtime secret reference must resolve inside, for example `/run/secrets` in Docker Compose. Without it, rotation on the Connectors screen is unavailable and the `*_FILE` settings stay the only source. The directory must be owned by the operator and not shared with other services. |

- **Change scope** sets the GitHub repositories the connector may read. Names compare case-insensitively, as on GitHub. Scheduled runs, manual capture and date windows collect only the configured repository and only while it is selected; the screen marks it as collected, and shows no next run while it is left out.
- **Rotate secret** takes a file name or a path inside the secret directory, never the secret itself. A reference with `..`, a path outside the directory, a symbolic link at any step, a hard link, anything but a regular file, or a file over 4 KiB (a 4096-bit RSA key in PEM is about 3.3 KB) is refused. Mount key files directly, not through links. The new key passes a dry read first, against every selected repository, or against the installation when none is selected; the next run uses it without a restart, and the replaced reference is kept until a run with the new one completes. GitHub Apps accept two private keys at once, so delete the old key in GitHub only after the screen no longer lists a previous reference.
- **Disconnect** stops every new run, scheduled or manual, and records who disconnected and when. Earlier runs, checks and receipts stay readable and exportable. For Azure DevOps, Bitbucket Cloud, DigitalOcean, GitLab, JumpCloud, MongoDB Atlas and Render it also deletes the key, both the copy stored with the connection and the settings typed in the app, so connecting again asks for them; a key file of the server's environment stays where it is. **Reconnect** resumes collection with the recorded selection and reference.
- Health is its own state (healthy, degraded, failing, disconnected), separate from source coverage and check results. Every change is an Activity event; secret values never appear in responses, logs or Activity. A secret entered in the app is kept encrypted in the database.
- Google Workspace appears with its customer account and its client secret file; its scope and secret still come from the deployment settings, and its administrator roster is confirmed on the Google Workspace screen.

Support local deployment with operator-managed secret files or service environment injection. Docker Compose deployments can use the same documented key names with their preferred secret manager. Credential rotation must revalidate the scope and preserve evidence from previous runs.

## Optional Doppler injection

Doppler can inject server environment variables for a deployment that already uses it. Use the dedicated Open Compliance workspace and its `open-compliance` project, with a config in the appropriate `dev`, `stg`, or `prd` environment. Authenticate the CLI to that workspace or use a service token scoped to one of its configs. Project names can repeat across workspaces, so verify the credential's workspace before selecting the project and config. Keep the credential on the host.

Compose accepts `OPEN_COMPLIANCE_DATABASE_URL` as an optional direct override for the application. To keep the URL in a mounted file, use the external PostgreSQL overlay. [External PostgreSQL configuration](self-hosting.md#use-external-postgresql) The defaults keep the synthetic demo usable without a secret manager. Each connector's guide lists its keys. After setting the desired server environment in Doppler, an authorized operator can run:

```sh
doppler run --project open-compliance --config dev -- docker compose up -d
```

Use a config-scoped read-only service token for noninteractive deployments and keep it in the host or pipeline's secret store. Verify environment resolution without printing values, and recreate the app service after rotating a secret it reads at startup. [Doppler CLI](https://docs.doppler.com/docs/cli) · [Doppler service tokens](https://docs.doppler.com/docs/service-tokens)

## [Azure setup](connectors/azure-setup.md)

## [Microsoft Entra ID setup](connectors/microsoft-entra-id-setup.md)

### [Create the app registration](connectors/microsoft-entra-id-setup.md#create-the-app-registration)

### [Microsoft Entra ID permissions](connectors/microsoft-entra-id-setup.md#microsoft-entra-id-permissions)

## [JumpCloud setup](connectors/jumpcloud-setup.md)

### [Required read-only scopes](connectors/jumpcloud-setup.md#required-read-only-scopes)

## [Supabase setup](connectors/supabase-setup.md)

### [Supabase permissions](connectors/supabase-setup.md#supabase-permissions)

## [Vercel setup](connectors/vercel-setup.md)

## [Cloudflare setup](connectors/cloudflare-setup.md)

## [Netlify setup](connectors/netlify-setup.md)

## [Render setup](connectors/render-setup.md)

### [1. Create a fine-grained workspace-scoped API key](connectors/render-setup.md#1-create-a-fine-grained-workspace-scoped-api-key)

### [2. Optional: Organization Audit log API key (Scale / Enterprise)](connectors/render-setup.md#2-optional-organization-audit-log-api-key-scale--enterprise)

## [DigitalOcean setup](connectors/digitalocean-setup.md)

### [2. Custom Read-Only Token Scopes & Mandatory Companion Scopes](connectors/digitalocean-setup.md#2-custom-read-only-token-scopes--mandatory-companion-scopes)

## [MongoDB Atlas setup](connectors/mongodb-atlas-setup.md)

## [Microsoft Intune setup](connectors/microsoft-intune-setup.md)

### [Microsoft Intune permissions](connectors/microsoft-intune-setup.md#microsoft-intune-permissions)

## [Jamf Pro setup](connectors/jamf-pro-setup.md)

## [Kandji (Iru) setup](connectors/kandji-iru-setup.md)

## [Fleet setup](connectors/fleet-setup.md)

## [SentinelOne setup](connectors/sentinelone-setup.md)

## [Tailscale setup](connectors/tailscale-setup.md)

## [Auth0 setup](connectors/auth0-setup.md)

## [Personio setup](connectors/personio-setup.md)

### [Connect Personio step by step](connectors/personio-setup.md#connect-personio-step-by-step)

## [HiBob setup](connectors/hibob-setup.md)

### [Connect HiBob step by step](connectors/hibob-setup.md#connect-hibob-step-by-step)

## [CrowdStrike Falcon setup](connectors/crowdstrike-falcon-setup.md)

### [Create the API client](connectors/crowdstrike-falcon-setup.md#create-the-api-client)

## [Microsoft Defender for Endpoint setup](connectors/microsoft-defender-for-endpoint-setup.md)

### [Create the app registration](connectors/microsoft-defender-for-endpoint-setup.md#create-the-app-registration)

## [Azure DevOps Services setup](connectors/azure-devops-services-setup.md)

### [Azure DevOps permissions and scopes](connectors/azure-devops-services-setup.md#azure-devops-permissions-and-scopes)

## [Bitbucket Cloud setup](connectors/bitbucket-cloud-setup.md)

## [GitLab setup](connectors/gitlab-setup.md)

## [BambooHR setup](connectors/bamboohr-setup.md)

### [Credentials, scopes, and read-only verification](connectors/bamboohr-setup.md#credentials-scopes-and-read-only-verification)

## [Deel setup](connectors/deel-setup.md)

## [Datadog setup](connectors/datadog-setup.md)

### [Create a read-only service account and keys](connectors/datadog-setup.md#create-a-read-only-service-account-and-keys)

### [Datadog permissions](connectors/datadog-setup.md#datadog-permissions)

## [KnowBe4 setup](connectors/knowbe4-setup.md)

### [Connect KnowBe4 step by step](connectors/knowbe4-setup.md#connect-knowbe4-step-by-step)

## [1Password setup](connectors/1password-setup.md)

### [Create the OAuth 2.0 API client](connectors/1password-setup.md#create-the-oauth-20-api-client)

## [PagerDuty setup](connectors/pagerduty-setup.md)

### [Mode B — Scoped OAuth 2.0 Private App (`client_credentials`)](connectors/pagerduty-setup.md#mode-b--scoped-oauth-20-private-app-client_credentials)

## [Jira Cloud setup](connectors/jira-cloud-setup.md)

## [Linear setup](connectors/linear-setup.md)

## [Snyk setup](connectors/snyk-setup.md)

## [Sophos Central setup](connectors/sophos-central-setup.md)

## [Snowflake setup](connectors/snowflake-setup.md)

## [People joins setup](connectors/people-joins-setup.md)

## [Tenable Vulnerability Management setup](connectors/tenable-vulnerability-management-setup.md)

### [Narrowest read-only role and permissions](connectors/tenable-vulnerability-management-setup.md#narrowest-read-only-role-and-permissions)

## [Qualys VMDR setup](connectors/qualys-vmdr-setup.md)

## [PostHog setup](connectors/posthog-setup.md)

## [OCI setup](connectors/oci-setup.md)

## [Anthropic setup](connectors/anthropic-setup.md)

## [OpenAI setup](connectors/openai-setup.md)

## [Clerk setup](connectors/clerk-setup.md)

## [Doppler setup](connectors/doppler-setup.md)

### [Connect Doppler step by step](connectors/doppler-setup.md#connect-doppler-step-by-step)

## [Hetzner setup](connectors/hetzner-setup.md)

### [Connect Hetzner step by step](connectors/hetzner-setup.md#connect-hetzner-step-by-step)

## [Kubernetes setup](connectors/kubernetes-setup.md)

## [Sentry setup](connectors/sentry-setup.md)

## [Terraform setup](connectors/terraform-setup.md)

### [Connect Terraform step by step](connectors/terraform-setup.md#connect-terraform-step-by-step)

## [Notion setup](connectors/notion-setup.md)

### [Connect Notion step by step](connectors/notion-setup.md#connect-notion-step-by-step)

## [Confluence setup](connectors/confluence-setup.md)

## [Zendesk setup](connectors/zendesk-setup.md)
