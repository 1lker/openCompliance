# Google Workspace setup

The Google Workspace connector collects Directory 2-Step Verification evidence for the administrator roster an operator confirms, and ten tenant-wide tests: whether every active user is enrolled in 2-Step Verification, whether the number of super admins is in range, whether 2-Step Verification enforcement is in force for every organizational unit and group that has a policy, whether the accounts of the people an HR connector records as having left are suspended, whether managed Chrome browser security policies are enforced, whether managed ChromeOS and mobile devices run vendor-supported OS releases, whether managed ChromeOS and mobile devices run latest or previous OS releases, whether managed Chrome browsers and extensions are vendor-supported, whether required system-defined security alert rules are active and routed to Alert Center and monitored recipients, and (with opt-in Alert Center service-account auth) whether Google Workspace Alert Center security alerts are triaged within operator SLAs. After an operator's consent it collects on a schedule without a browser, using a refresh token that Open Compliance keeps encrypted.

## Connect Google Workspace step by step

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

   All nine are read-only. Step 2 of the server steps below says what each one reads. `https://www.googleapis.com/auth/admin.reports.audit.readonly` is optional and only [suggests vendors](#vendor-suggestions).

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
2. Check the next scheduled run. When the server can store the grant, collection repeats every 24 hours by default. This needs the server's encryption secret, which the cloud installer sets.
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
2. Configure the OAuth audience with exactly these read-only scopes, and nothing broader but the optional one for [vendor suggestions](#vendor-suggestions):
   - `https://www.googleapis.com/auth/admin.directory.user.readonly` reads each account's `isEnrolledIn2Sv`, `isEnforcedIn2Sv`, `isAdmin`, `isDelegatedAdmin`, `suspended`, `archived`, `orgUnitPath` and `lastLoginTime` fields, and its `primaryEmail` and `name.fullName` so operators decide on people rather than numeric IDs. It also reads the account's `aliases` and `nonEditableAliases`, the other addresses the leaver test matches a work email to. It reads every user of the customer for the enrollment, super admin count and leaver tests, and the roster accounts for the administrator test. While Google Workspace is chosen as the [source of people](people-joins-setup.md#people-from-an-identity-provider), it also reads each account's department and title.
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
5. For scheduled collection, set `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` (see [handoff signing](../offline-verification.md#verify-an-audit-handoff-package-offline); the same server secret is used). Without it the screen says up front that scheduled collection is not set up, and each collection needs an operator to approve access in Google.

```sh
export OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE=/secure/open-compliance/google-client-secret
docker compose -p open-compliance-shared -f compose.yaml -f compose.https.yaml \
  -f deploy/compose/google-workspace.yaml run --rm --no-deps app check-deployment
```

Use the same project and overlay files when starting the deployment. Add any database or CA overrides used by that installation. With a current database and valid settings, preflight reports `googleWorkspace: configured`. A live acceptance run also requires completing operator consent against a test tenant and verifying the resulting check. [Create a Google Cloud project](https://developers.google.com/workspace/guides/create-project) · [Create access credentials](https://developers.google.com/workspace/guides/create-credentials) · [Directory API scopes](https://developers.google.com/workspace/admin/directory/v1/guides/authorizing) · [Directory API limits](https://developers.google.com/workspace/admin/directory/v1/limits)

## Opt-in Alert Center service-account setup (domain-wide delegation)

Google's [Alert Center API](https://developers.google.com/workspace/admin/alertcenter/guides/auth) requires a Google Cloud service account with domain-wide delegation impersonating a Workspace administrator who has Alert Center view privilege. This configuration is opt-in: when both settings below are omitted, only `google-workspace.alert-center-alerts-triaged` records insufficient evidence (`missing_permission`), while the other Google Workspace checks and connection health continue unchanged.

1. In your organization-owned Google Cloud project, enable the **Google Workspace Alert Center API** (`alertcenter.googleapis.com`).
2. Create a dedicated service account with no Google Cloud IAM roles and download its JSON key file. Mount the key file read-only for the app container's UID 10001; it is read per run and wiped from memory after signing.
3. In Google Admin console under **Security** > **Access and data control** > **API controls**, choose [**Manage Domain Wide Delegation**](https://developers.google.com/identity/protocols/oauth2/service-account#delegatingauthority) > **Add new** and add the service account's unique Client ID and grant **only** `https://www.googleapis.com/auth/apps.alerts` (and no broader scope).
4. Set both server variables together:
   - `OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_CREDENTIALS_FILE`: container path to the service account JSON key file.
   - `OPEN_COMPLIANCE_GOOGLE_ALERT_CENTER_DELEGATED_ADMIN`: primary email of a Google Workspace administrator with Alert Center view privilege (used as the JWT `sub` claim).

Collection calls `GET https://alertcenter.googleapis.com/v1beta1/alerts` ([Alert Center `alerts.list` reference](https://developers.google.com/workspace/admin/alertcenter/reference/rest/v1beta1/alerts/list)), following `nextPageToken` until absent and retrying HTTP 503 quota errors with exponential backoff starting at 5 seconds ([Alert Center usage limits](https://developers.google.com/workspace/admin/alertcenter/guides/limits)). Private keys and bearer tokens are never stored in the database, logged, returned in responses, or written to receipts.

## Vendor suggestions

Turn on **Vendor suggestions** to have **Vendors** > **Suggested** offer the apps people sign in to with their Google account that the vendor register does not hold. It is off until an administrator turns it on, and nothing else uses its permission: no check, no health and no missing scope depends on it.

1. In the Google Cloud console, under **Data Access**, add `https://www.googleapis.com/auth/admin.reports.audit.readonly`.
2. On the **Google Workspace** page, choose **Turn on** next to **Vendor suggestions** under **Access**, or tick **Suggest vendors from the apps people sign in to with Google** while you connect. Then choose **Continue to Google** and allow it. Only the administrator who connects Google Workspace approves it: nobody else is asked, and a connection that leaves it off is not asked again.

The scope lets its holder read Google's audit reports, which say who did what. Open Compliance uses it for one request, `GET /admin/reports/v1/activity/users/all/applications/token` with `eventName=authorize`, and tells Google with `fields` to send only the event's name and its parameters, so the person, the address and the time of a sign-in never reach the server. Of the parameters only `app_name` is kept, and only when the starter catalog knows that name. What is stored is the catalog's own name, because anyone can name an app anything, also after a person. Each run reads the newest 10,000 approvals at most; Google [keeps them for six months](https://knowledge.workspace.google.com/admin/reports/data-retention-and-lag-times) and lists a new one within a few hours. An app that was allowed earlier and not since is not suggested.

Choose **Turn off** and approve again without it to stop: that run deletes the stored names, and Open Compliance no longer reads the reports. Your earlier approval can stay listed in the Google account until you disconnect Google Workspace. Disconnecting deletes the names at once. A suggestion never becomes a vendor by itself: see [Vendor suggestions](../vendor-register.md#vendor-suggestions).

## Consent and the encrypted refresh token

Register the installation's exact public origin followed by `/api/connectors/google-workspace/callback` as the Google client redirect. Set `OPEN_COMPLIANCE_GOOGLE_WORKSPACE`, `OPEN_COMPLIANCE_GOOGLE_CUSTOMER` and `OPEN_COMPLIANCE_GOOGLE_CLIENT_ID`. Mount the client secret read-only and point `OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE` to its container path.

A signed-in workspace operator starts a collection on the Google Workspace screen (`POST /api/connectors/google-workspace/start` from the application origin) and approves the read-only scopes in Google. After consent the operator confirms collection in the same browser. Each attempt expires after ten minutes. Starting again replaces the previous attempt for that session. The API consumes the verifier before contacting Google and rechecks operator access before saving anything.

When the encryption secret is set, consent asks Google for offline access and Open Compliance keeps the refresh token Google returns. The token is sealed with AES-256-GCM under a key derived from the server secret with HKDF-SHA256 and the info string `open-compliance/google-refresh-token/v1`, with a fresh nonce for every seal and the workspace and connection bound in as associated data. Only the sealed bytes are stored in PostgreSQL; the token never appears in a response, log, Activity entry, export or backup listing. A later consent replaces the stored token. Back the secret up with the database: a token sealed under a lost or changed secret cannot be opened, and the next scheduled run treats it as revoked.

`GET /api/connectors/google-workspace/status` returns, for operators only, whether scheduled collection is available, the stored grant (who consented, when, and the scopes Google granted, never the token), scopes the grant lacks, whether vendor suggestions are on, connection health, the schedule and the administrator roster. Activity records each consent and the collection it ran, each schedule change, roster decision and disconnect. Scheduled runs, like scheduled GitHub runs, are recorded as runs and checks, not as Activity under a person's name.

## Scheduled collection

The first consent that stores a refresh token starts a 24-hour schedule. Later consents keep your settings, including a schedule you turned off. An operator can change the interval or disable collection on the Google Workspace screen (`PUT /api/connectors/google-workspace/schedule` with `intervalHours` from 1 to 168). The same poll, lease and fence that run scheduled GitHub collection run it. Each due run refreshes an access token from the stored refresh token, reads role assignments and the roster accounts, and records the result through the shared check contract with the run time, the roster size and the coverage. Google quota errors (`429`, or `403` with a rate-limit reason) are retried with exponential backoff that honours `Retry-After`; a collection that still hits the limit records partial coverage with the `rate_limit` reason. Every list is read until Google returns no page token, including empty pages that still carry one.

## Administrator roster

Each collection reads every role assignment: super admins and delegated administrators, assigned directly or through a group (whose members are read with derived membership). The result is compared with the roster an operator confirmed, and every difference is listed on the screen:

- **New administrator, not yet in roster**, with one of four causes the status names: it became an administrator after the roster was set up; it was excluded and now holds a role the exclusion did not cover (shown with the earlier exclusion and its reason); it was excluded or removed, stopped being an administrator and is one again; or, on an upgraded install, it was not in the list the upgrade started the roster from.
- **Removed**: in the roster but no longer holds an administrator role.
- **Unexpected**: already an administrator at the first complete read of an install with no seeded roster, but not in the roster.

The roster never changes on its own. An operator accepts each difference or excludes the account from the checked population, with a reason (`POST /api/connectors/google-workspace/roster/{userId}`). An exclusion covers the roles the account held when it was decided: when the account gains another role, or drops out of the roles Google reports and comes back, it is a difference again. An operator returns an excluded account to the roster with the same request (`accept`) and a reason. Accepting a removed administrator keeps it as removed, with the reason. An exclusion request carries the roles the operator was shown; when Google reported other roles since, the server answers 409 and the drawer shows the current roles to review again. Every decision is kept with its reason, who decided and when; the review drawer lists the account's earlier decisions, and Activity names the account, the decision and its reason. Coverage is complete only when the list of differences is empty and every roster account was read; a missing scope or an unread account makes coverage partial, and partial coverage never passes.

The check evaluates enrollment (`isEnrolledIn2Sv`) and enforcement (`isEnforcedIn2Sv`) as separate parts: an account that is enrolled but not enforced fails the enforcement part, and both counts are shown. Suspended and archived roster accounts cannot sign in; they are listed on their own and not evaluated.

## Tests over every user and the enforcement policy

Each collection also lists every user of the customer (500 per page, until Google returns no page token) and every 2-Step Verification enforcement and system-defined alert policy, and records ten tenant-wide test results through the shared check contract. Each result is pinned to its rule version, the customer and the run, and each is mapped to the starter controls that use it. A suspended or archived account cannot sign in and is counted, not judged.

| Test | Passes when | Fails when | Insufficient evidence when |
| --- | --- | --- | --- |
| All active users enrolled in 2-Step Verification (`google-workspace.all-users-2sv@2`) | Every active account outside the excluded ones has `isEnrolledIn2Sv` true. | One active account is not enrolled; the result names it, its organizational unit and whether enforcement is on. | The user list could not be read in full or the user scope was not granted, or there is nobody to judge, or an active user is not enrolled while Excluded accounts is not set. |
| Super admin count in range (`google-workspace.super-admin-count@2`) | The number of active super admins, break-glass accounts left out, is at least the minimum and at most the maximum. | The count is below the minimum or above the maximum; the result lists each counted account with its last sign-in. | The user list could not be read in full or the user scope was not granted, or the list is empty, or Break-glass accounts is not set and leaving out some counted accounts could change the verdict. |
| 2-Step Verification enforcement in force (`google-workspace.2sv-enforced-policy@2`) | An organizational unit has a policy of its own, every organizational unit and group with a policy of its own has an enforcement start time that has passed, and every active account reports enforcement on. | A unit or group has no start time, one still in the future, or the start of 1970, which means enforcement is off; only groups have a policy and no organizational unit does; an active account reports enforcement off, also when the policies could not be read; or there is no policy and an account shows it. | The policies or the user list could not be read, the policy scope was not granted, Google refused the policy list because the account is not a super admin or the Cloud Identity API is not enabled, or a start time could not be read; or Excluded accounts is not set and leaving out the active accounts without enforcement could change the verdict. A failure found in partial data stays a failure. |
| Accounts of people who left are suspended (`google-workspace.leavers-suspended@1`) | Every person the latest people roster records as having left has no account, or a suspended or archived one, or is not due yet, and at least one person was judged. | A person who left still has an account that can sign in after their end date plus the leaver grace days; the result names the person's work email, the account and how many days have passed. | The user list could not be read in full or is empty, the workspace has no source of people, the latest roster was not read in full, or a person who left has no work email, or has an account that can still sign in after their end date while Leaver grace days is not set, no end date is recorded, or the account is reached by more than one person on the roster, or the work email by more than one account. |
| Managed Chrome browser security policies enforced (`google-workspace.chrome-browser-policies@1`) | Every organizational unit enforces mandatory Chrome hardening, intrusive ads blocking, default extension blocking, a force-installed approved ad-blocker extension, and every operator-required schema, with no legacy plugins and no recommended-only security policies. | Any organizational unit omits or weakens a required mandatory policy, permits legacy plugins, lacks a force-installed approved ad-blocker, or sets a security policy as recommended-only. | The OrgUnits or Chrome Policy scope was not granted, Google refused or could not answer, no organizational units or Chrome policies exist, or required settings are unset while no other violation was found. |
| Managed ChromeOS and mobile devices run vendor-supported OS releases (`google-workspace.chromeos-mobile-os-eol@2`) | Both device inventories were read in full, maximum sync age is set, every active ChromeOS device has a current or future `autoUpdateThrough` (or fallback `autoUpdateExpiration` / `supportEndDate`), and every active ChromeOS and mobile device has fresh `lastSync` telemetry and a vendor end-of-support date on or after the run's UTC date in the shipped lifecycle catalog or `support_date_overrides` (`ISM-1501`). | Any active ChromeOS device is past `autoUpdateThrough` (or fallback `autoUpdateExpiration` / `supportEndDate`), even with settings unset or missing mobile scope, or any active device runs an OS past its end-of-support date. | Either device scope was not granted, Google refused or could not answer, no active devices exist, required fields are blank, `lastSync` is future or stale, `max_sync_age_days` is unset, or a device runs an OS without a published fixed end-of-support date (such as Android, iOS, or iPadOS) without an override. |
| Managed ChromeOS and mobile devices run latest or previous OS release (`google-workspace.chromeos-mobile-os-release-currency@1`) | Both device inventories were read in full, maximum sync age is set, and every active ChromeOS and mobile device has fresh `lastSync` telemetry and runs a latest or previous (N or N-1) release in the shipped lifecycle catalog or `release_currency_overrides` (`ISM-1407`, judged apart from `ISM-1501`). For ChromeOS, latest and previous follow from the Stable dates Google publishes, as of the day of the run. | Any active ChromeOS or mobile device runs an OS classified as older than the vendor's latest or previous release. | Either device scope was not granted, Google refused or could not answer, no active devices exist, OS version or `lastSync` is blank/future/stale, `max_sync_age_days` is unset, or an OS is unmapped without an override. |
| Managed Chrome browsers and extensions are vendor-supported (`google-workspace.chrome-browser-version-extensions@2`) | Both Chrome Management reports were read in full, every active managed Chrome browser major version has a vendor end-of-support date on or after the run's UTC date in the shipped lifecycle catalog or `support_date_overrides`, no Adobe Flash Player is installed (matched by Chromium PepperFlash component IDs and canonical Flash product names), and no flagged unsupported extension is installed across browser devices, ChromeOS users, or managed profiles (`ISM-1704`). | Any active managed Chrome browser major version is past its end-of-support date, Adobe Flash Player is installed, or any flagged unsupported extension is installed (including disabled apps still present on disk under `ISM-1704`). | The Chrome Management reports scope was not granted, Google refused or could not answer, no active browsers were reported, a version cannot be parsed or is unmapped without an override, or the unsupported extension list is unset while extensions exist. |
| Google Workspace Alert Center alerts triaged within SLA (`google-workspace.alert-center-alerts-triaged@1`) | Alert Center service-account config is present, `alerts.list` was read to the last page, required SLA settings are configured, and zero non-deleted (`deleted != true`) alerts at or above `min_severity` remain `NOT_STARTED` beyond their severity triage SLA (or `IN_PROGRESS` beyond `max_in_progress_hours` when set) from `createTime`. | Any non-deleted alert at or above `min_severity` remains `NOT_STARTED` older than its configured severity triage SLA from `createTime`, or `IN_PROGRESS` older than `max_in_progress_hours` when set. | Service-account config or `apps.alerts` DWD authorization is missing, the Alert Center API is disabled (HTTP 403), HTTP 503/429 exceeds the retry budget, `nextPageToken` pagination truncates, required SLA settings are unset, or an open non-deleted alert has empty `metadata.severity` while `empty_severity_policy` is unset. Partial automated evidence for `ISM-1228`. |
| System-defined security alert rules are active and email monitored recipients (`google-workspace.system-alert-notifications@1`) | Cloud Identity `policies.list` (`rule.system_defined_alerts`) was read to the last page with `cloud-identity.policies.readonly`, `required_alert_rules` is configured, and every required alert rule is `ACTIVE`, has `alertCenterConfig.status = ENABLED`, and emails at least one recipient (matching `approved_recipients` when configured). | Any required alert rule is missing, `INACTIVE`, has Alert Center delivery `DISABLED`, has empty email `recipients`, or has no recipient matching `approved_recipients` when configured. | The `cloud-identity.policies.readonly` scope was not granted, Google refused with HTTP 403 (e.g. non-super-admin), HTTP 429 exceeded retries, a response mismatched the customer or setting type, `nextPageToken` pagination truncated, a required rule's fields were unreadable, or `required_alert_rules` is unset. Narrow supporting check for `ISM-0123`. |

The leaver test reads no HR system itself: it reads the latest people roster the workspace's own source of people recorded, such as Rippling, BambooHR, Deel or Personio (see [the people list](people-joins-setup.md)), so that source must serve the same workspace as Google Workspace. Each person the roster records as having left is matched to the account whose primary email or one of whose aliases is their work email, without regard to case. A person with no account under that email passes, and so does a suspended or archived account. An account that can still sign in counts against the person once their end date plus the leaver grace days is before the day of the run; until then the person is not due yet, and when nobody who left is due the result is not applicable. Leaver grace days has no default: while it is not set, a person whose account can still sign in after their end date is undecided, the result records insufficient evidence with partial coverage and an evidence gap that says so, and every other person is judged as with any value. An empty user list is an evidence gap too, never a result that judges anyone. The result names the roster it read, when it was read and from which HR system. A complete roster keeps deciding this test until a newer run of the HR connector replaces it, so check the roster's date on the result. A roster read in part lists nobody, so the result is insufficient evidence until the HR connector reads the whole roster again.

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

## Disconnect and revocation

**Disconnect**, on the Google Workspace screen (`POST /api/connectors/google-workspace/disconnect`) or on the Connectors screen (`POST /api/connectors/inventory/google_workspace/disconnect`), revokes the stored token at Google's revocation endpoint, deletes the sealed token, stops the schedule, marks the connector disconnected and records Activity. Both screens do the same, and a disconnect takes the same lock on the connector as consent: a consent still waiting for Google's answer when a disconnect completes is refused and stores nothing, also after a reconnect. **Reconnect** on the Connectors screen lets an operator approve access again with a new consent. When Google does not confirm the revocation, the token is still deleted and the screen asks the administrator to remove Open Compliance from the Google account's third-party access. When Google refuses a stored token on its own (the administrator removed access, or an administrator role was taken away), the next scheduled run deletes the token, records connection health as revoked and records insufficient evidence; earlier runs and checks stay. The schedule stays on, so every later run also records insufficient evidence until an operator reconnects or turns the schedule off. The screen says so, and that any operator in the workspace can reconnect; turning the schedule on again needs stored access.

## Upgrading from the selected list

Earlier releases checked a list of up to 25 user IDs in `OPEN_COMPLIANCE_GOOGLE_USER_IDS`. On the first start after the upgrade, the server seeds the roster from that list once and records when it did; the screen shows the date. After that the variable is ignored and can be removed. Accounts the first collection finds beyond the seeded list appear as **New administrator, not yet in roster** until an operator accepts or excludes them. Seeding runs once: a later start with a different list changes nothing. Runs recorded under the selected list keep their receipts, exports and checks.

Each run is also recorded as an Evidence check through the shared connector contract, so it can be reviewed, linked to a control revision and selected for an audit engagement like a GitHub check. The collection and `latest` responses name it in `checkId`. The check records the customer and roster accounts, collection time and source coverage separately from the outcome. Partial or unknown coverage never records a passing result. Delivering the same run twice keeps one check. The `latest` response also reports connection health. A revoked or degraded connection is recorded on its own and never changes a stored result. Runs saved before this upgrade keep their receipts and exports, and gain a check when the server starts.

## Replay an exported Directory run

Runs of the administrator roster are exported from their check page as a connector record (see below). Runs recorded under the earlier selected list keep their own export: a signed-in workspace operator can download a specific run with a same-origin POST to `/api/connectors/google-workspace/runs/{id}/export`. Use the stored run ID from the collection response. The JSON download contains private customer and user IDs, the recording time, configured roster, observation flags, source coverage and recorded rule result. Keep it in private evidence storage. Deliver the response's `X-Content-SHA256` value through a trusted channel for the recipient.

With the exported file and the pinned digest, replay the rule with networking disabled and a read-only mount.

```sh
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  --mount "type=bind,source=$PWD/google-directory-run.json,target=/run.json,readonly" \
  open-compliance-verifier verify-google-directory /run.json "$expected_digest"
```

The verifier checks the exact exported bytes, validates the selected scope, then recomputes the recorded rule version. Incomplete collections replay as insufficient evidence. The digest authenticates the bytes only to the extent that the recipient trusts its source.

## Replay a connector check

Any check recorded through the connector contract can be downloaded with a same-origin POST of `{"workspaceId": "<workspace>"}` to `/api/checks/{id}/connector-record`. Operators and reviewers with a grant for the check can download it. The JSON contains the rule identity and version, target, collection run, source coverage, outcome and observations, with an `X-Content-SHA256` integrity pin. Replay it offline with `open-compliance-api verify-connector-check <file> <sha256:digest>`. The verifier confirms that the check ID addresses exactly this record, that the rule version is known, and that partial or unknown coverage does not report a passing outcome.
