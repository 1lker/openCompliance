# Google Cloud setup

The Google Cloud connector reads the configuration of the selected projects, or of every project in an organization except [those you leave out](#leave-out-projects-or-folders), through a read-only service account, and runs its tests when an operator chooses **Run now** and on the schedule the operator sets on the Google Cloud screen. Each test records one result per project, with connection health, source coverage and outcome kept apart. A project, API or permission that could not be read leaves that project's test as insufficient evidence; it never passes. The connector calls only read methods (list, get, `getIamPolicy` and `testIamPermissions`) and never stores a Google token: each run mints short-lived tokens and forgets them.

Google Cloud holds provider credentials, so the server refuses its settings in public demo mode, and **Setup check** names the reason.

## Connect Google Cloud step by step

In **Connect Google Cloud**, choose the scope with **Organization ID** or **Projects** and provide a **Service account key**. This takes about ten minutes. You need a Google account that may change IAM on the projects, or on the organization.

**1. Choose what Open Compliance reads**

- **A few projects:** you fill **Projects**. In the [Google Cloud console](https://console.cloud.google.com), open the project picker at the top of the page. Copy the value in the **ID** column, such as `my-app-prod`. Do not use the project name or the project number.
- **Every project of an organization:** you fill **Organization ID**. Open the project picker, select the organization (the row with the building icon) and copy its **ID**, a number such as `123456789012`. `gcloud organizations list` shows it too. You can [leave out projects or folders](#leave-out-projects-or-folders) later.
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
2. The server reads every project right after the save and then every 24 hours. Choose **Run now** to read again at once, and change the schedule on the same page. A project you take off the list, or one that a complete read of the organization no longer finds, stops counting on Tests, Home and the controls, its failures included; its recorded results stay readable. Once it is read again, it counts from that run. While a listed project, or one that a read of the organization found, was never read, a test that passed on the others reads insufficient evidence.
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
| `OPEN_COMPLIANCE_GCP_ORGANIZATION_ID` | Instead of projects: the numeric organization ID; every active project under it that the service account can see is read, except [what an administrator leaves out](#leave-out-projects-or-folders) |
| `OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT` | The read-only service account that Application Default Credentials (or the host identity when `OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY=true`) impersonate (preferred) |
| `OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE` | Instead of impersonation or host identity: a service account key file on the server. Its `token_uri` must be the one Google wrote into the file |
| `OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY` | Set to `true` (or `1`) on a Google Cloud host to authenticate via the host metadata server (`metadata.google.internal`) instead of an Application Default Credentials file. May be paired with `OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT` to impersonate that account from the host identity, or used alone; cannot be combined with `OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE` |
| `OPEN_COMPLIANCE_GCP_MAX_KEY_AGE_DAYS` | Optional. Oldest a user-managed service account key may be; default 90, the limit of Google's SERVICE_ACCOUNT_KEY_NOT_ROTATED finding and CIS GCP 1.7 |
| `OPEN_COMPLIANCE_GCP_PUBLIC_SOURCE_RANGES` | Optional. Source ranges that count as the internet in firewall rules; default `0.0.0.0/0,::/0`: every IPv4 address, as in Google's OPEN_FIREWALL condition, and every IPv6 address. A rule also counts when its ranges only together hold such a range, for example `0.0.0.0/1` and `128.0.0.0/1`. The former default `0.0.0.0/0` alone reads as the new one; any other list stays as you set it |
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

## Leave out projects or folders

With **Organization ID**, the connector reads every active project the service account can see. An administrator can leave out projects or folders on the Google Cloud page, such as a folder of test projects. Each one needs a reason of up to 200 characters. A workspace can leave out up to 100 projects and folders of an organization.

- A folder leaves out everything inside it, also projects added to it later.
- What is left out is still listed by name, but the resources of its projects are not read. Their last results stop counting at once, and their systems in **Assets** show as **Not seen**. The recorded results stay readable.
- Every check of the other projects says what was left out, since when and why. It names up to ten projects and folders and counts the rest. An auditor can see that the organization was not read in full.
- Firewall policies that a left out folder owns are still read, because such a policy can apply to a project that is read.
- What you leave out belongs to the organization it was left out of. If you change the **Organization ID**, it does not apply to the new one. It applies again if you change back.
- If Google cannot list everything inside a left out folder, the run counts as incomplete. If it cannot list the folders in it, no firewall test passes, because such a policy could go unseen.
- A project or folder that was deleted or moved out of the organization shows as **No longer in the organization** and is not counted as left out.
- When you stop leaving something out, the next run reads it again, and its results count from that run.

Both changes are recorded in Activity with the project or folder and the reason. If a schedule is on, they make the next run due right away. Otherwise choose **Run now**.

This needs no new permission. With **Projects** there is nothing to leave out: the list itself says what is read.

## Essential Eight per-workspace test settings

Organization-specific parameters for the fourteen parameterized Google Cloud Essential Eight tests are configured per workspace on each test's **Settings** page under **Tests**, by a member whose presets grant `test_settings` (administrators and compliance managers). Every change is recorded in Activity with its before and after values and applies from the next run. Each check records the settings it was judged with so offline replay reproduces the recorded outcome.

None of these settings carry default values. Leaving a required setting unset evaluates as insufficient evidence naming the setting and its **Settings** page (unconditional resource failures, such as an unrestricted vault, an unlocked retention policy, or a failed backup job, still evaluate as failed). Values outside provider-documented bounds or formats are refused on save with HTTP 400 naming the parameter. `google-cloud.vm-os-version-and-eol` (ISM-1501), `google-cloud.vm-os-release-currency` (ISM-1407), and `google-cloud.unsupported-online-service-runtimes` (ISM-1905) read the shipped versioned lifecycle catalog by default, with optional per-workspace `support_date_overrides` and `release_currency_overrides`.

| Test | Setting key | Purpose and provider-documented bounds | Default and unset behavior |
| --- | --- | --- | --- |
| Backup and DR vaults restrict IAM access and modification to approved backup administrators (`google-cloud.backupdr-vault-iam-controls`) | `approved_backup_admin_principals` | Google Cloud IAM principal identifiers (`user:...`, `group:...`, `serviceAccount:...`, `domain:...`, `principal://...`, `principalSet://...`) approved to hold Backup and DR administration roles; no whitespace or control characters ([IAM Principal Identifiers](https://docs.cloud.google.com/iam/docs/principal-identifiers)). | None: unset evaluates as insufficient evidence (unrestricted or public vaults still fail). Choosing **None** confirms zero approved principals, so any principal holding restricted backup roles fails. |
| Compute Engine VMs comply with designated application control OS policy assignments (`google-cloud.osconfig-app-control-policies`) | `app_control_policy_assignment_ids` | VM Manager OS Policy Assignment IDs (RFC 1035: 1 to 63 characters `[a-z0-9-]`, starting with a letter and not ending with `-`) or full `projects/<project>/locations/<location>/osPolicyAssignments/<id>` resource names ([OS Policy Assignments REST](https://docs.cloud.google.com/compute/docs/osconfig/rest/v1/projects.locations.osPolicyAssignments/create)). | None: unset or confirmed none evaluates as insufficient evidence. |
| Compute Engine VMs run vendor-supported operating system releases (`google-cloud.vm-os-version-and-eol`) | `support_date_overrides` | Optional per-workspace overrides to the shipped versioned OS support-date catalog for `ISM-1501`, formatted as `<shortName>:<version>=<YYYY-MM-DD>` or `<licenseToken>=<YYYY-MM-DD>` (strict 10-character calendar date, single spaces only, no spaces around `:` or `=`, no duplicate keys with conflicting dates). | Uses the shipped versioned lifecycle catalog by default when unset or confirmed none. Platforms whose vendor publishes no end-of-support date evaluate as insufficient evidence unless overridden. |
| Compute Engine VMs run latest or previous operating system releases (`google-cloud.vm-os-release-currency`) | `release_currency_overrides` | Optional per-workspace overrides to the shipped versioned N / N-1 release-currency catalog for `ISM-1407`, formatted as `<shortName>:<version>=<latest\|previous\|older>` or `<licenseToken>=<latest\|previous\|older>` (judged apart from vendor end-of-support dates under `ISM-1501`). | Uses the shipped versioned lifecycle catalog by default when unset or confirmed none. Unmapped platforms evaluate as insufficient evidence unless overridden. |
| Backup and DR backup plans and associations succeed and meet retention and freshness targets (`google-cloud.backupdr-plan-coverage-and-jobs`) | `min_backup_retention_days` | Minimum Backup and DR plan rule retention period in days. Whole number from `1` to `36135` days (1 day to 99 years; [Backup Vault](https://docs.cloud.google.com/backup-disaster-recovery/docs/concepts/backup-vault)). | None: unset evaluates as insufficient evidence (inactive associations or failed backup jobs still fail). |
| Backup and DR backup plans and associations succeed and meet retention and freshness targets (`google-cloud.backupdr-plan-coverage-and-jobs`) | `max_backup_age_hours` | Maximum age in whole hours of the latest successful Backup and DR backup. Positive whole number of hours (`1` or greater; no provider-documented upper bound). | None: unset evaluates as insufficient evidence. |
| Backup and DR vaults enforce irreversible immutability locks (`google-cloud.backupdr-vault-immutability-lock`) | `min_backup_retention_days` | Minimum enforced retention duration in days for active BackupVault locks. Whole number from `1` to `36135` days (1 day to 99 years; [Backup Vault](https://docs.cloud.google.com/backup-disaster-recovery/docs/concepts/backup-vault)). | None: unset evaluates as insufficient evidence (unlocked vaults or zero-retention locks still fail). |
| Backup and DR restore operations succeed within the restore-testing interval (`google-cloud.backupdr-restore-operations`) | `restore_test_interval_days` | Maximum interval in days between completed successful Backup and DR restore operations. Positive whole number (`1` or greater; no provider-documented upper bound). | None: unset evaluates as insufficient evidence. |
| Backup and DR vaults meet security, encryption, and resilience requirements (`google-cloud.backupdr-vault-security-and-resilience`) | `require_backup_vault_cmek` | Whether active BackupVaults must use Customer-Managed Encryption Keys (`true` or `false`). | None: unset evaluates as insufficient evidence (unrestricted vaults or zero enforced retention still fail). |
| Backup and DR vaults meet security, encryption, and resilience requirements (`google-cloud.backupdr-vault-security-and-resilience`) | `allowed_backup_vault_locations` | Google Cloud location IDs permitted for BackupVault resilience: 1 to 63 characters `[a-z0-9-]`, starting and ending alphanumeric ([Cloud Locations](https://docs.cloud.google.com/about/locations)). | None: unset or confirmed none evaluates as insufficient evidence. |
| Cloud Logging centrally collects allowed and blocked application control events (`google-cloud.cloud-logging-app-control-events`) | `app_control_log_window_hours` | Opt-in lookback window in whole hours for Cloud Logging application control events. Positive whole number of hours (`1` or greater; [Cloud Logging entries.list](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list) documents no fixed upper ceiling). | None: unset evaluates as insufficient evidence. Also controls the opt-in `logging.logEntries.list` probe in **Verify connection** and `entries:list` collection during runs. |
| Designated backup Cloud Storage buckets enforce irreversible Bucket Lock (`google-cloud.storage-bucket-lock-immutability`) | `backup_buckets` | Names of Cloud Storage backup buckets that must enforce a locked retention policy. 3 to 63 characters (or up to 222 with dots where every dot-separated label is 1 to 63 characters), `[a-z0-9._-]`, starting and ending alphanumeric, no `..`, not IPv4, and not starting with `goog` or containing `google`/`g00gle` ([Bucket Naming](https://docs.cloud.google.com/storage/docs/buckets#naming)). | None: unset evaluates as insufficient evidence. Choosing **None** confirms no Cloud Storage backup buckets and evaluates as not applicable (even when `min_backup_retention_days` is unset). |
| Designated backup Cloud Storage buckets enforce irreversible Bucket Lock (`google-cloud.storage-bucket-lock-immutability`) | `min_backup_retention_days` | Minimum locked retention period in days for backup Cloud Storage buckets. Whole number from `1` to `36525` days (`3,155,760,000` seconds divided by `86,400`; [Bucket Lock](https://docs.cloud.google.com/storage/docs/bucket-lock)). | None: unset evaluates as insufficient evidence when `backup_buckets` is non-empty (unlocked or zero-retention buckets still fail). |
| Managed Google Cloud online services use supported runtimes and Kubernetes versions (`google-cloud.unsupported-online-service-runtimes`) | `support_date_overrides` | Optional per-workspace overrides to the shipped versioned managed-runtime support-date catalog, formatted as `<service>:<id>=<YYYY-MM-DD>` (`cloud-functions:<runtime>`, `app-engine:<runtime>`, `gke:<major.minor>`) or unqualified `<runtime>=<YYYY-MM-DD>` (service-qualified overrides take precedence; strict 10-character calendar date, no spaces, no duplicate keys with conflicting dates). | Uses the shipped versioned lifecycle catalog by default when unset or confirmed none. Runtimes whose vendor publishes no fixed end-of-support date evaluate as insufficient evidence unless overridden. |
| Security Command Center threat findings are triaged within the SLA (`google-cloud.scc-threat-findings-triaged`) | `min_severity` | Lowest Security Command Center threat finding severity checked against triage SLAs: `low`, `medium`, `high`, or `critical`. `ISM-1228` names no numeric SLA. | None: unset evaluates as insufficient evidence. |
| Security Command Center threat findings are triaged within the SLA (`google-cloud.scc-threat-findings-triaged`) | `critical_triage_sla_hours`, `high_triage_sla_hours`, `medium_triage_sla_hours`, `low_triage_sla_hours` | Maximum age in whole hours, from `createTime` (or `eventTime`), that an active, unmuted `THREAT` finding of that severity may stay open. Positive whole number of hours (`1` or greater). Only severities at or above `min_severity` are needed. | None: an unset SLA at or above `min_severity` evaluates as insufficient evidence; an overdue finding with a set SLA still fails. |
| Server event logs reach a central log store or trigger log-based alerts (`google-cloud.logging-sinks-and-alerts`) | `siem_sink_destinations` | Cloud Logging sink destinations that feed your central log store or SIEM, exactly as the sink shows them: `logging.googleapis.com/...`, `pubsub.googleapis.com/...`, `bigquery.googleapis.com/...`, or `storage.googleapis.com/...` (no spaces, up to 2048 characters; [sink destinations](https://docs.cloud.google.com/logging/docs/export/configure_export_v2#dest-path)). A matching enabled project sink, or a folder or organization sink with `includeChildren`, passes when its filter and exclusions keep Linux `syslog` and Windows `System` and `Security` event logs from Compute Engine. | None: with both settings unset the test evaluates as insufficient evidence while VMs run. Choosing **None** relies on alert policies alone. A project with no running VM passes. |
| Server event logs reach a central log store or trigger log-based alerts (`google-cloud.logging-sinks-and-alerts`) | `log_alert_policies` | Cloud Monitoring alert policies, by display name or `projects/<project>/alertPolicies/<id>` (1 to 512 characters), that must each be enabled, log-based (a log-match condition or a condition on a `logging.googleapis.com` metric), and notify at least one channel. | None: passes when every listed policy is ready, or when a central sink passes. Fails only when every configured path fails; one path failing while the other is unset evaluates as insufficient evidence. |
| Security log buckets are locked and only approved administrators can change them (`google-cloud.logging-bucket-and-sink-immutability`) | `log_buckets` | Cloud Logging bucket IDs that hold your security logs, such as `_Default` or a central `security-logs` bucket: 1 to 100 letters, digits, underscores, hyphens, or periods ([log buckets](https://docs.cloud.google.com/logging/docs/buckets)). Each bucket with that ID, in any location, must be active and locked. `_Required` counts as locked for 400 days. | None: unset evaluates as insufficient evidence. Choosing **None** checks only sinks and administrators. An unlocked named bucket fails whatever else is set. |
| Security log buckets are locked and only approved administrators can change them (`google-cloud.logging-bucket-and-sink-immutability`) | `min_log_retention_days` | Minimum number of days a named log bucket, or a Cloud Storage bucket an enabled log sink exports to, must keep logs. Whole number from `1` to `3650` (the Cloud Logging maximum). | None: unset evaluates as insufficient evidence while a locked bucket needs comparing. A sink to a Cloud Storage bucket without a locked retention policy fails whatever this is. |
| Security log buckets are locked and only approved administrators can change them (`google-cloud.logging-bucket-and-sink-immutability`) | `approved_log_admin_principals` | Google Cloud IAM principals allowed to hold Logging Admin, Logs Configuration Writer, Owner, or Editor on the project or its folders and organization (`user:`, `group:`, `serviceAccount:`, `domain:`, `principal://`, or `principalSet://`). Google-managed service agents are not counted. | None: unset evaluates as insufficient evidence. A public grant (`allUsers`, `allAuthenticatedUsers`) of those roles fails whatever this is. |

Earlier builds read these 13 Google Cloud Essential Eight deployment environment variables, which have been removed and are no longer read by the server; configure their replacements on each test's **Settings** page under **Tests**: `OPEN_COMPLIANCE_GCP_APPROVED_BACKUP_ADMIN_PRINCIPALS` (`approved_backup_admin_principals` on `google-cloud.backupdr-vault-iam-controls`), `OPEN_COMPLIANCE_GCP_APP_CONTROL_POLICY_ASSIGNMENT_IDS` (`app_control_policy_assignment_ids` on `google-cloud.osconfig-app-control-policies`), `OPEN_COMPLIANCE_GCP_SUPPORTED_OS_RELEASES` and `OPEN_COMPLIANCE_GCP_UNSUPPORTED_OS_RELEASES` (replaced on `google-cloud.vm-os-version-and-eol` by the shipped versioned lifecycle catalog plus optional `support_date_overrides`), `OPEN_COMPLIANCE_GCP_MIN_BACKUP_RETENTION_DAYS` (`min_backup_retention_days` on `google-cloud.backupdr-plan-coverage-and-jobs`, `google-cloud.backupdr-vault-immutability-lock`, and `google-cloud.storage-bucket-lock-immutability`), `OPEN_COMPLIANCE_GCP_MAX_BACKUP_AGE_HOURS` (`max_backup_age_hours` on `google-cloud.backupdr-plan-coverage-and-jobs`), `OPEN_COMPLIANCE_GCP_RESTORE_TEST_INTERVAL_DAYS` (`restore_test_interval_days` on `google-cloud.backupdr-restore-operations`), `OPEN_COMPLIANCE_GCP_REQUIRE_BACKUP_VAULT_CMEK` (`require_backup_vault_cmek` on `google-cloud.backupdr-vault-security-and-resilience`), `OPEN_COMPLIANCE_GCP_ALLOWED_BACKUP_VAULT_LOCATIONS` (`allowed_backup_vault_locations` on `google-cloud.backupdr-vault-security-and-resilience`), `OPEN_COMPLIANCE_GCP_APP_CONTROL_LOG_WINDOW_HOURS` (`app_control_log_window_hours` on `google-cloud.cloud-logging-app-control-events`), `OPEN_COMPLIANCE_GCP_BACKUP_BUCKETS` (`backup_buckets` on `google-cloud.storage-bucket-lock-immutability`), and `OPEN_COMPLIANCE_GCP_SUPPORTED_ONLINE_SERVICE_RUNTIMES` and `OPEN_COMPLIANCE_GCP_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES` (replaced on `google-cloud.unsupported-online-service-runtimes` by the shipped versioned lifecycle catalog plus optional `support_date_overrides`).

## Access the tests need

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
compute.firewallPolicies.list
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
  - `roles/iam.securityReviewer` — `resourcemanager.projects.getIamPolicy`, `iam.serviceAccounts.list`, `iam.serviceAccountKeys.list`, `storage.buckets.list`, `storage.buckets.getIamPolicy`, `compute.networks.list`, `compute.firewalls.list`, `cloudsql.instances.list`, `run.locations.list`, `run.services.list`, `run.services.getIamPolicy`, `cloudfunctions.functions.list`, `cloudfunctions.functions.getIamPolicy`, `cloudkms.locations.list`, `cloudkms.keyRings.list`, `cloudkms.cryptoKeys.list`, `cloudkms.keyRings.getIamPolicy`, `cloudkms.cryptoKeys.getIamPolicy`, `essentialcontacts.contacts.list` (for `google-cloud.essential-contacts-security`), `monitoring.alertPolicies.list` (for `google-cloud.logging-sinks-and-alerts`), `logging.buckets.list` (for `google-cloud.logging-bucket-and-sink-immutability`), and `securitycentermanagement.securityCenterServices.list` (for `google-cloud.scc-threat-detection-enabled` and `google-cloud.scc-threat-findings-triaged`), plus `resourcemanager.projects.list`, `resourcemanager.folders.list`, `resourcemanager.organizations.getIamPolicy`, and `resourcemanager.folders.getIamPolicy` in organization scope. With a list of projects the inherited policies are not read, and the basic-roles, audit-logs, and service-account-admin results say so. The firewall tests also list firewall policies (`compute.firewallPolicies.list`). They do not judge the rules inside a policy yet, so a project with an attached policy does not pass; hierarchical policies are looked for only in organization scope, where the Compute Engine API must also be on in the service account's own project.
  - `roles/osconfig.viewer` — `osconfig.vulnerabilityReports.list`, `osconfig.inventories.list`, `osconfig.osPolicyAssignments.list`, and `osconfig.osPolicyAssignmentReports.list`.
  - `roles/securitycenter.findingsViewer` — `securitycenter.findings.list`.
  - `roles/serviceusage.serviceUsageViewer` — `serviceusage.services.list`.
  - `roles/cloudfunctions.viewer` — `cloudfunctions.functions.list`, `cloudfunctions.functions.getIamPolicy`, and `resourcemanager.projects.get` (`run.services.get` is not used by the connector).
  - `roles/appengine.appViewer` — `appengine.services.list` and `appengine.versions.list`.
  - `roles/container.clusterViewer` — `container.clusters.list`.
  - `roles/bigquery.metadataViewer` — grants `bigquery.datasets.get` (and `resourcemanager.projects.list`) to inspect BigQuery dataset metadata and ACLs for `google-cloud.bq-dataset-not-public` without table data access (`roles/iam.securityReviewer` does not include `bigquery.datasets.get`). Where dataset access checks are [enforced](https://docs.cloud.google.com/bigquery/docs/dataset-access-control), Google also requires `bigquery.datasets.getIamPolicy` to show who can read a dataset. If the test reports a dataset without its access list, add this role.
- **Custom role `openComplianceReadOnly` (9 read-only list permissions that overlap with Security Reviewer):**
  - `backupdr.backupVaults.list`, `backupdr.backupPlans.list`, `backupdr.backupPlanAssociations.list`, `backupdr.locations.list`, `backupdr.operations.list` — `roles/backupdr.viewer` includes backup object access and is flagged as a restricted backup role by `google-cloud.backupdr-vault-iam-controls`.
  - `cloudsecurityscanner.scans.list`, `cloudsecurityscanner.scanruns.list` — Web Security Scanner has no read-only predefined viewer role (`roles/cloudsecurityscanner.runner` can start and stop scans).
  - `compute.instances.list` — `roles/compute.viewer` also grants VM screenshots and guest attributes.
  - `logging.sinks.list` — `roles/logging.viewer` grants opt-in log-content reading and `roles/logging.configWriter` grants write access.
- **Opt-in log-content reading:** The one-project role omits `logging.logEntries.list`. Grant it separately only if you enable log-content checks. The deployment script already grants it through Security Reviewer. **Verify connection** probes `logging.logEntries.list` and runs call `entries:list` only when `app_control_log_window_hours` is configured on `google-cloud.cloud-logging-app-control-events`'s **Settings** page. Missing `logging.logEntries.list` makes only `google-cloud.cloud-logging-app-control-events` insufficient evidence and never degrades connector health. To opt in, create a custom role granting `logging.logEntries.list` (or bind `roles/logging.viewer` if your policy allows reading project logs) on the target projects or organization.

The identity that runs Open Compliance needs only **Service Account Token Creator** (`roles/iam.serviceAccountTokenCreator`) on that one service account. Tokens are scoped to `cloud-platform.read-only` and `compute.readonly` where the API accepts them (Resource Manager, Cloud Storage, Compute Engine, and BigQuery); a bucket's allow policy, IAM, Cloud SQL Admin, Cloud Run Admin, Cloud KMS, Backup and DR, OS Config, Service Usage, Security Command Center, Web Security Scanner, Cloud Functions, App Engine, GKE, and Cloud Logging accept `cloud-platform`, and the IAM roles keep every call read-only. [Security Reviewer](https://docs.cloud.google.com/iam/docs/roles-permissions/iam#iam.securityReviewer) · [BigQuery Metadata Viewer](https://docs.cloud.google.com/iam/docs/roles-permissions/bigquery#bigquery.metadataViewer) · [Service account impersonation](https://docs.cloud.google.com/iam/docs/service-account-impersonation) · [generateAccessToken](https://docs.cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateAccessToken)

## Set up with the script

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

`google-cloud.scc-threat-detection-enabled`, `google-cloud.scc-threat-findings-triaged` and `google-cloud.scc-vulnerability-sla` read the Security Center Management API (`securitycentermanagement.googleapis.com`), which the script leaves as it is, like Security Command Center itself: Event Threat Detection and Virtual Machine Threat Detection come with the Premium and Enterprise tiers. Enable the API in each project read where Security Command Center runs; with it off, or on the Standard tier, the tests report insufficient evidence rather than passing. The vulnerability test needs it only while Security Command Center lists no vulnerability finding: an empty list counts only when one of its vulnerability scanners is on.

## The same steps with gcloud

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

## Connect the server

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

## Check it works

Start from an installation with the settings above in place.

1. Sign in as a workspace operator and open **Setup check**. The **Google Cloud service account** probe mints a token with the configured credential and names what is wrong if it cannot.
2. Open **Connectors** > **Google Cloud** and choose **Verify connection**. It checks every permission the tests need with `testIamPermissions` for each project and names any that are missing; `POST /api/connectors/google-cloud/verify` also returns `identity` (and `sourceIdentity` when impersonating), and the **Google Cloud** screen shows them under **Access** as **Identity used** and **Source identity**. With `OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY=true`, **Credential** reads **Host metadata identity** and **Identity used** is the service account the host answered as; if `OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT` is also set, **Identity used** is that impersonated account and **Source identity** is the host's own account. With an organization it also checks the permission to read the policy of the organization and of each folder above the projects, because the basic-roles, audit-logs, and service-account-admin tests read those policies.
3. Choose **Run now**. It reads every project once, except those left out.
4. Choose **Enable schedule**, keep or change the interval (24 hours unless you change it, 1 to 168), and save. The first run of a schedule you save here is one interval later. Connected in the app, the schedule is already on: the first read follows the save and the next ones every 24 hours.
5. The results appear on the **Google Cloud** screen, one row per test and project, and in **Tests**, where each test shows its controls and framework requirements. Each result is also an Evidence check that can be reviewed and selected for an audit engagement.
