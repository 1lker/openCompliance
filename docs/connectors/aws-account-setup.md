# AWS account setup

The AWS connector reads one or [several AWS accounts](#several-accounts-in-one-workspace), each through its own read-only IAM role, and records each AWS test as a check: account-level S3 Block Public Access, no public general purpose S3 buckets, CloudTrail logging in every selected Region, root user MFA, no root access keys, the IAM password policy, GuardDuty, EBS encryption by default, IAM Access Analyzer, the AWS Config recorder, Security Hub, MFA for IAM users with a console password, MFA for IAM administrators, no custom policy that grants full administrator access, no remote administration port or high-risk port open to the internet, encryption of attached EBS volumes, no public EBS snapshots or AMIs, no publicly accessible RDS DB instance, encryption at rest of RDS DB instances, DB clusters and snapshots, no public RDS snapshots, encryption at rest of Amazon DocumentDB and Amazon Neptune clusters, no public DocumentDB or Neptune snapshots, no SQS queue, SNS topic, KMS key, Lambda function or ECR repository policy open to everyone, Lambda function URLs that require IAM authentication, no public Systems Manager document, data-at-rest and exposure checks across EFS, ElastiCache, OpenSearch (encryption at rest and VPC placement), Redshift, DAX and AWS Backup, exposure and credential checks across EC2 Auto Scaling launch configurations, Amazon Bedrock AgentCore (runtimes, gateways, custom browsers, and custom code interpreters), AWS CodeBuild plaintext AWS credentials, AWS DMS replication instances, Amazon EMR primary nodes and block public access, Amazon MSK clusters, and Amazon SageMaker notebook instances, Essential Eight and security posture checks covering AWS Account Management `SECURITY` alternate contact, CloudTrail and CloudWatch log protection (`ISM-1815`), CloudWatch server log forwarding and security alert wiring (`ISM-1906`, `ISM-1907`), GuardDuty Runtime Monitoring and server coverage (`ISM-1906`, `ISM-1907`), GuardDuty and Security Hub threat findings timely triage (`ISM-1228`), Amazon Inspector vulnerability SLAs and scanning coverage including `EC2_HYBRID` discovery, Systems Manager Windows features, application control compliance and supported OS versions, AWS Backup vault access, plan coverage and jobs, restore testing, Vault Lock immutability and resilience, centralised CloudWatch application control logging, S3 backup bucket Object Lock, and supported Lambda and EKS runtimes, plus AWS IAM Identity Center checks covering approved administrator permission sets and assignments, workforce leaver account deactivation reconciled against the HR people roster, and permission set session duration. Further tests cover automatic rotation of KMS keys, VPC flow logs, the expiry of ACM certificates in use, HTTPS and a web application firewall on CloudFront distributions, IMDSv2 on EC2 instances, and HTTPS on S3 buckets. It complements the [Prowler import](../connector-setup.md#import-a-prowler-report), which stays available. Open Compliance never calls an AWS write API.

## Connect AWS step by step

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

## How it connects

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

## Per-workspace test settings

Organization-specific parameters for the eighteen parameterized AWS Essential Eight and security posture tests and the three AWS IAM Identity Center tests are configured per workspace on each test's **Settings** page under **Tests**, by a member whose presets grant `test_settings` (administrators and compliance managers). Every change is recorded in Activity with its before and after values and applies from the next run. Each check records the settings it was judged with so offline replay reproduces the recorded outcome.

Only the settings of the RDS backup test and the access key test have a default, published by AWS. For the others, leaving a required setting unset evaluates as insufficient evidence naming the setting and its **Settings** page (unconditional resource failures, such as a public vault policy, an unlocked vault, or an unencrypted recovery point, still evaluate as failed), except for optional allowlists (such as `approved_security_contacts` and `securityhub_threat_products`) and optional boolean mode flags (such as `verify_ssm_manage_agent` and `require_ec2_hybrid_discovery`) whose unset behavior is documented per row below. Values outside provider-documented bounds or formats are refused on save with HTTP 400 naming the parameter. `aws-ssm-os-version-and-eol` (ISM-1501) and `aws-ssm-os-release-currency` (ISM-1407) read the shipped versioned operating-system lifecycle catalog by default, with optional per-workspace `support_date_overrides` and `release_currency_overrides`.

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
| S3 backup buckets protected with Object Lock Compliance mode (`aws-s3-object-lock-compliance`) | `s3_object_lock_min_retention_days` | Minimum default retention period in days for S3 Object Lock Compliance mode. Whole number from `1` to `36500` days ([S3 DefaultRetention](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DefaultRetention.html), [S3 Object Lock Overview](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html#object-lock-overview)). | None: unset evaluates as insufficient evidence when `s3_backup_buckets` is non-empty (unlocked or Governance-mode buckets still fail). |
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
| GuardDuty and Security Hub threat findings timely triage (`aws-security-findings-timely-triage`) | `securityhub_threat_products` | Optional Security Hub `ProductName` values included as threat detectors (1 to 256 chars, exact AWS case-sensitive `ProductName` casing, maximum 20 entries per AWS `AwsSecurityFindingFilters.ProductName`, e.g. `GuardDuty`, `Inspector`, `Macie`; [AwsSecurityFindingFilters](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_AwsSecurityFindingFilters.html)). | None: unset or confirmed **None** evaluates all non-posture Security Hub threat findings. A name that no finding to triage carries is looked up with `securityhub:DescribeProducts`, which `SecurityAudit` includes, and in the stored findings, so that permission is needed when product names are set. A name Security Hub does not know, or that could not be looked up, leaves the test at insufficient evidence. So does any name except `GuardDuty` when Security Hub is off in every selected Region. |
| RDS databases have automated backups (`aws-rds-backups-enabled`) | `min_retention_days` | The fewest days RDS must keep automated backups. Whole number from `1` to `35`, the longest RDS allows | `7` days ([Security Hub CSPM RDS.11](https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html)) |
| IAM access keys replaced on time (`aws-iam-access-keys-rotated`) | `max_access_key_age_days` | The most days an active access key may go without being replaced. Whole number from `1` to `3650` | `90` days ([Security Hub CSPM IAM.3](https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html)) |
| ACM certificates in use are not about to expire (`aws-acm-certificates-not-expiring`) | `min_certificate_days` | The fewest days a certificate in use must still be valid. Whole number from `14` to `365` | `30` days ([Security Hub CSPM ACM.1](https://docs.aws.amazon.com/securityhub/latest/userguide/acm-controls.html)) |
| AWS IAM Identity Center privileged access approved (`aws-identity-center-privileged-access-approved`) | `approved_admin_principals` | Workforce user IDs, usernames, or email addresses approved to hold administrator permission sets in AWS IAM Identity Center (matched case-insensitively). Each entry must be 1 to 254 characters with no whitespace or control characters ([Identity Store User](https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_User.html)). | None: unset evaluates as insufficient evidence even when zero administrator assignments exist. Choosing **None** confirms zero approved administrators, so any administrator permission set assignment fails. |
| AWS IAM Identity Center accounts disabled or removed for leavers (`aws-identity-center-leavers-deactivated`) | `leaver_grace_days` | Non-negative whole number of days after a person's end date in the HR people roster by which their AWS IAM Identity Center account must be disabled or removed. | None: unset evaluates as insufficient evidence when an enabled Identity Center account matches a leaver past their end date. If every leaver is already disabled or absent (or not yet past their end date), the check still settles without it. |
| AWS IAM Identity Center permission set session duration (`aws-identity-center-session-duration`) | `max_session_duration_hours` | Maximum allowed AWS IAM Identity Center permission set session duration in whole hours, from `1` to `12` ([Configure session duration](https://docs.aws.amazon.com/singlesignon/latest/userguide/howtosessionduration.html), [PermissionSet](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_PermissionSet.html)). | None: unset evaluates as insufficient evidence. |

Earlier builds read these 14 AWS Essential Eight deployment environment variables, which have been removed and are no longer read by the server; configure their replacements on each test's **Settings** page under **Tests**: `OPEN_COMPLIANCE_AWS_BACKUP_ADMIN_PRINCIPALS` (`backup_admin_principals` on `aws-backup-vault-access-controls`), `OPEN_COMPLIANCE_AWS_APP_CONTROL_COMPLIANCE_TYPE` (`app_control_compliance_type` on `aws-ssm-app-control-compliance`), `OPEN_COMPLIANCE_AWS_APP_CONTROL_ASSOCIATION` (`app_control_association` on `aws-ssm-app-control-compliance`), `OPEN_COMPLIANCE_AWS_SUPPORTED_OS_VERSIONS` and `OPEN_COMPLIANCE_AWS_UNSUPPORTED_OS_VERSIONS` (replaced on `aws-ssm-os-version-and-eol` by the shipped versioned lifecycle catalog plus optional `support_date_overrides`), `OPEN_COMPLIANCE_AWS_BACKUP_MIN_RETENTION_DAYS` (`backup_min_retention_days` on `aws-backup-plan-coverage-and-jobs` and `aws-backup-vault-lock-immutability`), `OPEN_COMPLIANCE_AWS_BACKUP_MAX_JOB_AGE_DAYS` (`backup_max_job_age_days` on `aws-backup-plan-coverage-and-jobs`), `OPEN_COMPLIANCE_AWS_RESTORE_TEST_INTERVAL_DAYS` (`restore_test_interval_days` on `aws-backup-restore-testing`), `OPEN_COMPLIANCE_AWS_BACKUP_RESILIENCE_MODE` (`backup_resilience_mode` on `aws-backup-vault-security-and-resilience`), `OPEN_COMPLIANCE_AWS_BACKUP_REQUIRE_CMK` (`backup_require_cmk` on `aws-backup-vault-security-and-resilience`), `OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_PARAMETER` (`cw_app_control_parameter` on `aws-cloudwatch-app-control-event-logging`), `OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_EVENT_WINDOW_HOURS` (`cw_app_control_event_window_hours` on `aws-cloudwatch-app-control-event-logging`), `OPEN_COMPLIANCE_AWS_S3_BACKUP_BUCKETS` (`s3_backup_buckets` on `aws-s3-object-lock-compliance`), and `OPEN_COMPLIANCE_AWS_S3_OBJECT_LOCK_MIN_RETENTION_DAYS` (`s3_object_lock_min_retention_days` on `aws-s3-object-lock-compliance`).

## AWS systems in Assets

Manual and scheduled runs inventory EC2 instances, RDS instances and clusters (Aurora, DocumentDB and Neptune included), S3 general purpose buckets, Lambda functions, EKS clusters, EFS file systems, ElastiCache replication groups, OpenSearch and Elasticsearch domains and provisioned Redshift clusters in the selected regions, and the CloudFront distributions of the account, whose region reads `global`. ElastiCache caches outside a replication group (Memcached, serverless and some single-node caches) and Redshift Serverless are not listed. The role needs `ec2:DescribeInstances`, `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `s3:ListAllMyBuckets`, `lambda:ListFunctions`, `eks:ListClusters`, `elasticfilesystem:DescribeFileSystems`, `elasticache:DescribeReplicationGroups`, `es:ListDomainNames`, `redshift:DescribeClusters` and `cloudfront:ListDistributions`. Allow `s3:GetBucketTagging`, `lambda:ListTags` and `eks:DescribeCluster` to read tags for those resources. EC2, RDS, EFS and Redshift return tags with the listing. ElastiCache, OpenSearch and CloudFront do not, and the connector does not request them, so those records always show the Owner tag as unavailable. The case-sensitive `Owner` tag never assigns a workspace member. The register shows the Owner tag. The full tag list is available only on the current asset record. Asset history records changes without copying tag values. Keep secrets out of tags.

In **Assets**, filter by source, cloud account, region and resource type. **Download CSV** in the page menu saves the filtered list, and selected rows take one owner or one scope entry together. Open **Details** for the account, resource ID, region, tags and first and last observation. Each workspace tracks a resource by account, region and ARN. When the connector observes a resource with a legacy ID, it upgrades that ID to the ARN in place. Collection preserves member decisions and history.

A complete listing marks a missing resource **Not seen** with the date. It stays there until it returns or a member retires it. An incomplete listing or an excluded region leaves its assets unchanged. An optional tag read can fail while the resource listing succeeds. The record then shows tags as unavailable. Absence detection and run coverage still use the resource listing. Check the read permissions and run collection again. The asset listing, connector health and individual test results are separate.

A server, function, Kubernetes cluster, database, file system, bucket or CloudFront distribution that should not be tested, such as a trial one, can be [left out with a reason](../tests.md#leave-one-resource-out) on its asset record.

## Permissions

The default role shipped in [`deploy/aws/open-compliance-read-only-role.yaml`](../../deploy/aws/open-compliance-read-only-role.yaml) and [`deploy/aws/create-read-only-role.sh`](../../deploy/aws/create-read-only-role.sh) holds the AWS managed `SecurityAudit` policy plus one narrow read-only inline policy (`OpenComplianceBackupRestoreReadOnly`) granting `backup:ListRestoreJobs` and `account:GetAlternateContact`.

- **Covered by AWS managed `SecurityAudit` (134 required actions):** `account:GetAlternateContact`, `iam:ListRoles`, `organizations:DescribeOrganization`, `autoscaling:DescribeLaunchConfigurations`, `bedrock-agentcore:ListAgentRuntimes`, `bedrock-agentcore:GetAgentRuntime`, `bedrock-agentcore:ListGateways`, `bedrock-agentcore:GetGateway`, `bedrock-agentcore:ListBrowsers`, `bedrock-agentcore:GetBrowser`, `bedrock-agentcore:ListCodeInterpreters`, `bedrock-agentcore:GetCodeInterpreter`, `codebuild:ListProjects`, `codebuild:BatchGetProjects`, `dms:DescribeReplicationInstances`, `elasticmapreduce:ListClusters`, `elasticmapreduce:DescribeCluster`, `elasticmapreduce:ListInstances`, `elasticmapreduce:GetBlockPublicAccessConfiguration`, `kafka:ListClustersV2`, `sagemaker:ListNotebookInstances`, `sagemaker:DescribeNotebookInstance`, `s3:GetAccountPublicAccessBlock`, `s3:ListAllMyBuckets`, `s3:GetBucketObjectLockConfiguration`, `s3:GetBucketVersioning`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetBucketPolicy`, `s3:GetBucketAcl`, `ec2:DescribeRegions`, `ec2:DescribeInstances`, `ec2:GetEbsEncryptionByDefault`, `ec2:DescribeSecurityGroupRules`, `ec2:GetManagedPrefixListEntries`, `ec2:DescribeManagedPrefixLists`, `ec2:DescribeNetworkInterfaces`, `ec2:DescribeVpcs`, `ec2:DescribeFlowLogs`, `ec2:DescribeVolumes`, `ec2:DescribeSnapshots`, `ec2:GetSnapshotBlockPublicAccessState`, `ec2:DescribeImages`, `ec2:GetImageBlockPublicAccessState`, `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeTargetGroups`, `elasticloadbalancing:DescribeTargetHealth`, `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `rds:DescribeDBSnapshots`, `rds:DescribeDBSnapshotAttributes`, `rds:DescribeDBClusterSnapshots`, `rds:DescribeDBClusterSnapshotAttributes`, `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors`, `iam:GenerateCredentialReport`, `iam:GetCredentialReport`, `iam:GetAccountSummary`, `iam:GetAccountPasswordPolicy`, `iam:GetAccountAuthorizationDetails`, `guardduty:ListDetectors`, `guardduty:GetDetector`, `guardduty:ListCoverage`, `guardduty:ListFindings`, `guardduty:GetFindings`, `access-analyzer:ListAnalyzers`, `config:DescribeConfigurationRecorders`, `config:DescribeConfigurationRecorderStatus`, `config:DescribeDeliveryChannels`, `securityhub:DescribeHub`, `securityhub:GetEnabledStandards`, `securityhub:BatchGetSecurityControls`, `securityhub:GetFindings`, `inspector2:BatchGetAccountStatus`, `inspector2:ListFindings`, `inspector2:ListCoverage`, `inspector2:GetConfiguration`, `sqs:ListQueues`, `sqs:GetQueueAttributes`, `sns:ListTopics`, `sns:GetTopicAttributes`, `kms:ListKeys`, `kms:DescribeKey`, `kms:GetKeyPolicy`, `kms:GetKeyRotationStatus`, `lambda:ListFunctions`, `lambda:GetPolicy`, `lambda:ListFunctionUrlConfigs`, `ecr:DescribeRepositories`, `ecr:GetRepositoryPolicy`, `ssm:ListDocuments`, `ssm:DescribeDocumentPermission`, `ssm:GetServiceSetting`, `ssm:DescribeInstanceInformation`, `ssm:ListInventoryEntries`, `ssm:ListComplianceItems`, `ssm:ListAssociations`, `ssm:DescribeAssociation`, `logs:DescribeLogGroups`, `logs:DescribeMetricFilters`, `logs:DescribeSubscriptionFilters`, `cloudwatch:DescribeAlarms`, `acm:ListCertificates`, `cloudfront:ListDistributions`, `elasticfilesystem:DescribeFileSystems`, `elasticache:DescribeReplicationGroups`, `es:ListDomainNames`, `es:DescribeDomain`, `redshift:DescribeClusters`, `dax:DescribeClusters`, `backup:ListBackupVaults`, `backup:DescribeBackupVault`, `backup:GetBackupVaultAccessPolicy`, `backup:ListRecoveryPointsByBackupVault`, `backup:ListBackupPlans`, `backup:GetBackupPlan`, `backup:ListBackupSelections`, `backup:GetBackupSelection`, `backup:ListProtectedResources`, `backup:ListBackupJobs`, `redshift-serverless:ListWorkgroups`, `sso:ListInstances`, `sso:DescribeInstance`, `sso:ListPermissionSets`, `sso:DescribePermissionSet`, `sso:ListManagedPoliciesInPermissionSet`, `sso:GetInlinePolicyForPermissionSet`, `sso:ListCustomerManagedPolicyReferencesInPermissionSet`, `sso:ListAccountsForProvisionedPermissionSet`, `sso:ListAccountAssignments`, `identitystore:ListUsers`, `identitystore:ListGroups`, and `identitystore:ListGroupMemberships`.
- **Covered by inline policy `OpenComplianceBackupRestoreReadOnly` (1 required action):** `backup:ListRestoreJobs`, which `SecurityAudit` does not grant and which `aws-backup-restore-testing` uses to verify completed restore jobs. The policy also names `account:GetAlternateContact`, for the security contact test.
- **Optional, covered by `SecurityAudit`:** `organizations:ListAccounts`, which only [Find accounts](#find-the-accounts-of-an-organization) uses. No test needs it.
- **Opt-in log inspection permissions (excluded from the default role):** `ssm:GetParameter` and `logs:FilterLogEvents` can read SSM parameter values and CloudWatch log event bodies, so the shipped CloudFormation template and setup script intentionally omit them. **Verify connection** probes `ssm:GetParameter` on the workspace's configured `cw_app_control_parameter` only when that setting is set on `aws-cloudwatch-app-control-event-logging`'s **Settings** page, and probes `logs:FilterLogEvents` on each configured CloudWatch log group named in that parameter's CloudWatch Agent configuration only when both `cw_app_control_parameter` and `cw_app_control_event_window_hours` are set and the parameter can be read. While a setting or target log group is not configured yet, that probe is not run and **Verify connection** reports the permission as not checked yet rather than missing. When an opt-in setting is configured without its permission, only `aws-cloudwatch-app-control-event-logging` records insufficient evidence; connector health stays healthy rather than degraded. To opt in, attach the scoped inline policy below.

No write permissions and no credential or secret reads are required. AWS-owned keys (the default) require no `kms:Decrypt` permission; customer managed KMS keys (CMKs) — which AWS requires for multi-Region IAM Identity Center — require KMS key policy access and, for cross-account or delegated administrator roles, scoped `kms:Decrypt` (see **AWS IAM Identity Center** below). Amazon Inspector is an optional paid service: when Inspector is not enabled in the account, all four Inspector probes treat the inactive service consistently without failing verification. A service control policy or permissions boundary can still deny a required action; **Verify connection** names every action that is refused. [SecurityAudit policy](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html)

### Optional scoped policy for ISM-1660 application control logging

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
- [Actions, resources, and condition keys for AWS Systems Manager](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ssm.html) (`ssm:GetParameter` resource ARN format)
- [Actions, resources, and condition keys for Amazon CloudWatch Logs](https://docs.aws.amazon.com/service-authorization/latest/reference/list_logs.html) (`logs:FilterLogEvents` resource ARN format)
- [CloudWatch agent configuration file details](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-Agent-Configuration-File-Details.html)
- [AWS CLI iam put-role-policy reference](https://docs.aws.amazon.com/cli/latest/reference/iam/put-role-policy.html)

### AWS IAM Identity Center

The AWS connector runs three IAM Identity Center access-governance checks through the same read-only AWS role:

- `aws-identity-center-privileged-access-approved@3` (**AWS IAM Identity Center privileged access approved**)
- `aws-identity-center-leavers-deactivated@1` (**AWS IAM Identity Center accounts disabled or removed for leavers**)
- `aws-identity-center-session-duration@1` (**AWS IAM Identity Center permission set session duration**)

**Account and Region scope.** Deploy the read-only role in the **AWS Organizations management account** or a **delegated administrator account** where AWS IAM Identity Center is enabled. Open Compliance discovers IAM Identity Center across selected Regions (`OPEN_COMPLIANCE_AWS_REGIONS` or all enabled Regions), reads permission sets and account assignments from each instance's authoritative `PrimaryRegion`, and deduplicates replicated Regions against that primary Region with no extra AWS charge. If you restrict `OPEN_COMPLIANCE_AWS_REGIONS`, include each instance's `PrimaryRegion` or the three checks fail closed with a coverage gap. Account Instances (`PermissionSetsEnabled: false`) do not support AWS account permission-set assignments: `aws-identity-center-privileged-access-approved@3` and `aws-identity-center-session-duration@1` evaluate as `insufficient_evidence` with complete coverage while overall AWS connector health remains verified, and **Verify connection** reports the 7 permission-set actions as not checked yet rather than missing. In accounts where no active IAM Identity Center instance exists, **Verify connection** probes `sso:ListInstances` and reports the remaining 11 parameterized Identity Center actions as not checked yet.

**Instance visibility.** The checks evaluate every listed instance, including an organization instance visible to a delegated administrator and owned by the management account. An empty IAM role path in the administrator account does not change that evaluation.

Only when every selected Region returns a complete, empty instance list can the checks report `not_applicable` for absence of Identity Center access. One of these conditions must also hold:

- [DescribeOrganization](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeOrganization.html) returns `AWSOrganizationsNotInUseException`.
- The organization management account ID differs from the connected account ID and [ListRoles](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListRoles.html) returns zero roles across all pages under `/aws-reserved/sso.amazonaws.com/`. This includes regional subpaths.
- The organization management account ID differs from the connected account ID, AWS lists no instance for the account in any Region, and another connected account read the organization's instance in full in the same run. See [Member accounts of one organization](#several-accounts-in-one-workspace).

Unless that last condition holds, a role in the reserved path leaves the result at `insufficient_evidence`. With no visible instance, a management account or a denied or incomplete read always leaves the result at `insufficient_evidence`. IAM user access is assessed separately.

**Required permissions (14 read-only actions).** AWS managed `SecurityAudit` already includes all 14 actions below, so existing `OpenComplianceReadOnly` roles using AWS-owned keys (the default for single-Region instances) require no redeployment and no KMS permissions. No write permissions and no credential or secret reads are required.

**Customer managed KMS keys (CMKs) and multi-Region instances.** AWS requires a customer managed KMS key (CMK) for multi-Region IAM Identity Center instances ([Encryption at rest](https://docs.aws.amazon.com/singlesignon/latest/userguide/encryption-at-rest.html)). If your instance is encrypted with a CMK, allow the read-only role in the KMS key policy and, for cross-account or delegated administrator roles, attach a scoped identity-based `kms:Decrypt` grant constrained with `kms:ViaService` to `sso.<region>.amazonaws.com` and `identitystore.<region>.amazonaws.com` ([Customer managed keys](https://docs.aws.amazon.com/singlesignon/latest/userguide/identity-center-customer-managed-keys.html), [Baseline KMS key policy](https://docs.aws.amazon.com/singlesignon/latest/userguide/baseline-KMS-key-policy.html)).

| Action | Why it is needed | Checks |
| --- | --- | --- |
| `organizations:DescribeOrganization` | Distinguishes standalone, management and member accounts | All three Identity Center checks |
| `iam:ListRoles` | Checks the reserved IAM Identity Center role path in member accounts without a visible instance | All three Identity Center checks |
| `sso:ListInstances` | Discovers IAM Identity Center instances, each instance's `PrimaryRegion` / `Regions[]` replication metadata, and its `IdentityStoreId` across Regions | `aws-identity-center-privileged-access-approved@3`, `aws-identity-center-leavers-deactivated@1`, `aws-identity-center-session-duration@1` |
| `sso:DescribeInstance` | Reads `PermissionSetsEnabled` so Account Instances are recognized without failing on permission-set reads | `aws-identity-center-privileged-access-approved@3`, `aws-identity-center-session-duration@1` |
| `sso:ListPermissionSets` | Lists every permission set ARN provisioned in each active Organization Instance's primary Region | `aws-identity-center-privileged-access-approved@3`, `aws-identity-center-session-duration@1` |
| `sso:DescribePermissionSet` | Reads each permission set's name and ISO-8601 `SessionDuration` | `aws-identity-center-privileged-access-approved@3`, `aws-identity-center-session-duration@1` |
| `sso:ListManagedPoliciesInPermissionSet` | Reads which AWS managed policies a permission set has, such as `AdministratorAccess` or `PowerUserAccess` with `IAMFullAccess` | `aws-identity-center-privileged-access-approved@3` |
| `sso:GetInlinePolicyForPermissionSet` | Reads each permission set's inline policy, which is weighed with its AWS managed policies for full administrator access (`*` on `*`, or all but a few actions or resources with IAM left open) | `aws-identity-center-privileged-access-approved@3` |
| `sso:ListCustomerManagedPolicyReferencesInPermissionSet` | Detects customer-managed policy references that cannot be inspected across member accounts from a single-account role so assigned permission sets fail closed | `aws-identity-center-privileged-access-approved@3` |
| `sso:ListAccountsForProvisionedPermissionSet` | Lists every AWS account where a privileged or uninspectable permission set is provisioned | `aws-identity-center-privileged-access-approved@3` |
| `sso:ListAccountAssignments` | Lists the user and group principals assigned to each privileged or uninspectable permission set in each provisioned account | `aws-identity-center-privileged-access-approved@3` |
| `identitystore:ListUsers` | Resolves assigned user principals (`UserId`, `UserName`, `Emails`) and reads workforce `UserStatus` (`ENABLED` / `DISABLED`) for HR leaver reconciliation | `aws-identity-center-privileged-access-approved@3`, `aws-identity-center-leavers-deactivated@1` |
| `identitystore:ListGroups` | Resolves group display names referenced by privileged permission-set assignments | `aws-identity-center-privileged-access-approved@3` |
| `identitystore:ListGroupMemberships` | Expands every group assigned a privileged permission set into its individual workforce user members | `aws-identity-center-privileged-access-approved@3` |

If your organization attaches a custom read-only policy instead of AWS managed `SecurityAudit`, grant the minimal 14-action statement below alongside the other AWS actions you run:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadIamIdentityCenterAccessGovernance",
      "Effect": "Allow",
      "Action": [
        "organizations:DescribeOrganization",
        "iam:ListRoles",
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

## Create the role

Generate a random external ID once and keep it with the deployment settings. It is not a secret, but it must be unique to this installation:

```sh
external_id=$(openssl rand -hex 32)
```

**CloudFormation (recommended).** The template [`deploy/aws/open-compliance-read-only-role.yaml`](../../deploy/aws/open-compliance-read-only-role.yaml) creates the role with `SecurityAudit` and the narrow `OpenComplianceBackupRestoreReadOnly` inline policy (`backup:ListRestoreJobs` and `account:GetAlternateContact`). Its parameters are the trusted principal ARN and the external ID; its outputs are the role ARN, the external ID and the account ID.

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

**AWS CLI.** [`deploy/aws/create-read-only-role.sh`](../../deploy/aws/create-read-only-role.sh) creates the same role with `aws iam create-role`, `aws iam attach-role-policy` (`SecurityAudit`), and `aws iam put-role-policy` (`OpenComplianceBackupRestoreReadOnly`), and prints its ARN:

```sh
deploy/aws/create-read-only-role.sh arn:aws:iam::111122223333:root "$external_id"
```

The trusted principal is the identity Open Compliance runs as. For a server in another account, use that account's role or user ARN. For a server reading its own account, trust the account itself (`arn:aws:iam::<account-id>:root`): then any identity of the account whose own policies allow `sts:AssumeRole` on the role can assume it, still only with the external ID.

## Several accounts in one workspace

The account in the AWS settings is the connection's own account. A workspace can add up to 20 more beside it, each with its own read-only role. Nothing changes for a workspace that reads one account.

For each account to add:

1. Create the read-only role in that account as in [Create the role](#create-the-role). The trusted principal is the identity Open Compliance runs as, the same one the first role trusts: the IAM user of the saved access key, or the server's own role.
2. Let that identity call `sts:AssumeRole` on the new role.
3. On the AWS page, under **Accounts**, choose **Add account** and enter a name, the role ARN, the external ID and, if only some Regions count, the Regions. The account ID comes from the role ARN. An account is saved only when its role can be assumed.

If the accounts belong to one AWS organization, you can pick several from a list instead: see [Find the accounts of an organization](#find-the-accounts-of-an-organization).

Open Compliance stores no new credential for an added account. The external ID is not a secret; it is still never shown again, exported or logged, and it is deleted with the account.

How results stay honest across accounts:

- One run reads every account at the same time, within the same 180-second lease, and records each test once per account. The check names its account, for example **Production (AWS account 222233334444)**.
- A test passes only when it passed in every connected account, or did not apply there. One failing account fails it. An account that could not be read, or has not been read yet, makes it insufficient evidence and is shown by name. The AWS page lists every account with the state of its last read.
- The connection is **Connected** only when every account was read in full. One account that refuses its role makes the connection need attention; it never hides behind the others.
- A custom test on AWS data judges the resources of every account together. It is insufficient evidence while one account was not read whole, and names that account.
- An access review of AWS lists the IAM users of every account, and does not start when one account cannot be read.
- An added account is read at the next poll, even while the schedule is off. Removing an account also reads the others again, because a result of theirs may have rested on it.

**Remove account** in an account's row menu stops reading it. Its recorded evidence and history stay, its last results no longer count, its systems in **Assets** read **Not seen**, and an open task on one of its results can be closed without proof. The connection's own account is changed only in the AWS settings. Removing the whole AWS connection in the app removes the added accounts the same way: setting AWS up again reads only the account in its settings until you add the others again.

[Test settings](#per-workspace-test-settings) and the password standard apply to every account of the workspace. A setting that names something in one account, such as `s3_backup_buckets`, is looked for in each of them. The [Prowler import](../connector-setup.md#import-a-prowler-report) still takes the reports of one account.

Member accounts of one organization: people often reach a member account through the IAM Identity Center of its organization, and that account lists no instance of its own. Connect the management account or a delegated administrator too. The three Identity Center tests then do not apply to the member account in a run where all of this holds:

- AWS answered that the member account has no instance, in the selected Regions and in every other Region ([`ListInstances`](https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_ListInstances.html) with `RegionScope` set to `ALL_REGIONS`). An instance of its own in a Region that is not selected keeps the tests at insufficient evidence.
- Another connected account read the instance that the organization's management account owns, with every permission set, assignment, user and group the tests judge.
- `organizations:DescribeOrganization` gave both accounts the same organization ID. Names and settings are never used for this.

In every other case the member account stays at insufficient evidence. This follows AWS's documentation and was not tried on a real organization yet: if AWS shows the member account the organization's own instance, that account is judged by what it can read, as before. The account that read the instance is judged as before, so an unapproved administrator or an active leaver there still fails the test.

### Find the accounts of an organization

When the connection's own account belongs to an AWS organization, an administrator can add several accounts at once. Nothing is added on its own, also not an account that joins the organization later.

AWS answers this list only to the organization's management account or a [delegated administrator](https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListAccounts.html), so the connection's own account must be one of the two. The connection needs the read permission `organizations:ListAccounts`. `SecurityAudit` [includes it](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html), so the role from [Create the role](#create-the-role) needs no change. With a policy of your own, add that one action if you want the list. It is optional: without it every test runs as before, and you can still add accounts one by one.

1. Create the read-only role in each account, with the same name, trusted principal and external ID everywhere. A StackSet does this [in all accounts at once](#create-the-role-in-every-account-with-a-stackset).
2. Let the identity the connection runs as call `sts:AssumeRole` on these roles, for example on `arn:aws:iam::*:role/OpenComplianceReadOnly`.
3. On the AWS page, choose **Find accounts**. The list shows the ID and name of each account and whether it is already added. An account that is not active in the organization cannot be added.
4. Tick the accounts to read and enter the name of the role, such as `OpenComplianceReadOnly`. If the role has a path, put it before the name, such as `audit/OpenComplianceReadOnly`.
5. Leave the external ID empty to use the connection's own. A connection that reads with an access key alone has none, so enter the one in the roles' trust policies.
6. Add them. Open Compliance opens each role first and saves only the accounts whose role opened. The others are named with the reason, and you can try them again.

The limit stays at 20 added accounts. Checks call an account by its name in the organization, followed by its ID when another account has that name.

| What you see | What to do |
| --- | --- |
| AWS refused the list | Connect the management account or a delegated administrator, and check that the connection's policy allows `organizations:ListAccounts`. AWS gives the same answer in both cases. |
| The account belongs to no organization | Add accounts one by one with **Add account**. |
| AWS refused the role of an account | Check that the role exists there under this name, trusts the identity the connection runs as and has the same external ID, and that this identity may call `sts:AssumeRole` on it. |

### Create the role in every account with a StackSet

An AWS CloudFormation StackSet creates the same role in all accounts of the organization from [`deploy/aws/open-compliance-read-only-role.yaml`](../../deploy/aws/open-compliance-read-only-role.yaml). Run it from the management account, or from an account that is a delegated administrator for CloudFormation StackSets.

1. Open **CloudFormation** > **StackSets** > **Create StackSet**.
2. Choose **Service-managed permissions**. AWS asks an administrator of the management account to activate trusted access with AWS Organizations if it is off.
3. Choose **Template is ready** and upload the template.
4. Name the StackSet and fill the parameters. They are the same for every account:
   - **TrustedPrincipalArn**: the identity the connection runs as, the same one the first role trusts. This is the IAM user of the saved access key, or the server's own role. Do not enter each account's own ID.
   - **ExternalId**: the external ID of the connection's own role.
   - **RoleName**: keep `OpenComplianceReadOnly`, or use one other name everywhere.
5. Acknowledge that the template creates IAM resources.
6. Deploy to the organization, or to the organizational units you want to read. With automatic deployment on, an account that joins later gets the role too. You still add that account in Open Compliance yourself.
7. Choose exactly one Region. IAM roles are not regional, and the same role name in a second Region [can fail](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-iam-role.html).

A StackSet with service-managed permissions [does not deploy to the management account](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-associate-stackset-with-org.html). To read that account too, create its role with a normal stack as in [Create the role](#create-the-role).

## Local setup with an SSO or default profile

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

## Runs, schedule and results

Open **AWS account** in the evidence workspace as an operator. **Run now** starts a run of every test; the screen shows the run in progress and its results when it ends. One run reads the account at a time: while a run is in progress, scheduled or started with Run now, Run now says so and starts nothing. Connected in the app, the server reads right after the save and then every 24 hours. **Enable schedule** sets an interval of 1–168 hours; scheduled runs start at the next poll and repeat at that interval, in UTC, until the operator turns the schedule off. A run that cannot assume the role or cannot list Regions records every test as insufficient evidence; a run that reaches the end of its 180-second run lease records the tests not finished by then as insufficient evidence. The schedule carries on either way. While the connector is disconnected under **Connectors**, neither Run now nor the schedule reads the account. Each test records a connector check with the account, the Regions it read, its coverage and its observations. A Region that could not be read is named in the check and makes the result insufficient evidence, never a pass. Each check is exported and replayed offline like any connector check (see [Replay a connector check](google-workspace-setup.md#replay-a-connector-check)); a run that listed no Region records the account as the scope of every test. No check holds a credential or the external ID. GuardDuty and Security Hub are paid services: a Region where they are off is insufficient evidence, never a failure.

The root user, password policy, IAM user MFA and access key tests read the IAM credential report. IAM builds it on request and reuses one younger than four hours, so a run asks for it first, reads everything else, and then checks it, waiting between checks by the AWS SDKs' documented backoff, until IAM says it is complete or the run's 180-second lease ends. If the lease ends first, only those six tests record insufficient evidence; every other test keeps its result.

The administrator MFA test and the custom policy test read `GetAccountAuthorizationDetails` to its last page: every user, group and role with its attached and inline policies, and the default version of every managed policy. A user is an administrator when AWS managed `AdministratorAccess`, or any policy with a statement that allows every action (`*`) on every resource (`*` or `arn:aws:*`), is attached to the user or to one of its groups, or embedded in either. A statement that allows all but the actions (`NotAction`) or resources (`NotResource`) it names counts as well when IAM stays open, because its holder can use IAM to get the rest. AWS managed `PowerUserAccess` leaves IAM out and does not count; the same policy with a second statement that allows `iam:*` or `iam:AttachUserPolicy` does. The administrator MFA test weighs all policies of a user together, those of their groups included: `PowerUserAccess` with `IAMFullAccess` makes an administrator, and the result names both policies, while a `Deny` in one policy can close the IAM that another one leaves open. A policy that allows every action on every resource counts whatever is denied, even when a `Deny` takes everything away. Permissions boundaries are not read, so a user whom a boundary limits still counts. The custom policy test judges each policy by itself, so two custom policies that add up to full access only together, or on a role, are not failed there. A `Deny` without a condition closes IAM when it covers all of its resources. The result is insufficient evidence when the answer depends on a condition or on a part of the IAM resources, for example those of one account number in a `Deny` (`${aws:PrincipalAccount}` stands for the own account and closes it), or when only the actions for giving out permissions are closed (`iam:Put…Policy`, `iam:Attach…Policy`, `iam:CreatePolicyVersion`). It is insufficient evidence too when only actions that take over the permissions of somebody else are open (`iam:UpdateAssumeRolePolicy`, `iam:CreateAccessKey`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile`, `iam:AddUserToGroup`, `iam:SetDefaultPolicyVersion`), unless they are open for the own user alone (`user/${aws:username}`). Permissions on service-linked roles (`role/aws-service-role/…`) do not count, because only AWS can change those roles. `IAMFullAccess` or `iam:*` without a policy that allows nearly everything else is not counted as administrator rights, although its holder could get them. ARNs in `NotResource` and `Deny` are read as those of the standard AWS partition: in an AWS China or GovCloud account, leaving out that account's own IAM is insufficient evidence, and leaving out `arn:aws:iam::*`, which matches nothing there, passes. `iam:PassRole` on every role, another way to full access, is not found. A policy document that cannot be parsed, or an administrator the credential report does not list yet, leaves the result insufficient evidence unless another user or policy already fails; IAM regenerates the report at most once every four hours. The custom policy test reads customer managed policies that are attached to someone and every inline policy; AWS managed `AdministratorAccess` is counted by the administrator MFA test, not failed here.

The two port tests read every security group rule of each selected Region once. A security group fails when its inbound rules admit the whole internet on a watched port over TCP, UDP or every protocol, a port range that contains the port included ([what counts as the whole internet](#open-to-the-whole-internet)). The remote administration test watches ports 22 and 3389 (Security Hub CSPM EC2.53 and EC2.54) and names the network interfaces and instances that use each open group; the high-risk test watches the 24 ports of Security Hub CSPM EC2.19. Security Hub does not let anyone change either list, so neither is a setting. The volume test reads only volumes in use. The snapshot test fails on a snapshot of the account that every AWS account may restore, and on snapshot block public access that blocks only new sharing or is off; the AMI test fails on a public AMI of the account, disabled and deprecated ones included, and on AMI block public access that is off.

The RDS tests read the RDS API of each selected Region, for every engine it lists, Aurora, DocumentDB and Neptune included, and read each listing to its last page, once per Region for all the RDS tests of a run. The public access test reads `PubliclyAccessible` of every DB instance (`rds:DescribeDBInstances`, Security Hub CSPM RDS.2). The encryption test reads every DB instance and DB cluster (`rds:DescribeDBClusters` as well, RDS.3 and RDS.27), and the snapshot encryption test reads the account's automated and manual DB snapshots and DB cluster snapshots (`rds:DescribeDBSnapshots` and `rds:DescribeDBClusterSnapshots`, RDS.4). Both read `StorageEncryptionType` first: `sse-kms` and `sse-rds` (an AWS owned key) are encrypted and `none` is not, because a resource encrypted with an AWS owned key reports `StorageEncrypted` false; without the type, the flag decides: `Encrypted` on a DB snapshot, `StorageEncrypted` on the others. A DB instance of an Aurora, DocumentDB or Neptune cluster is judged by its DB cluster, because AWS says the cluster manages the encryption of its instances; one whose cluster is not among the DB clusters read is insufficient evidence. When the cluster listing fails, or leaves the encryption of a cluster unsaid, the evidence names `rds:DescribeDBClusters` and not `rds:DescribeDBInstances`, and the instances of those clusters are not judged a second time. The public snapshot test reads the account's manual DB snapshots and DB cluster snapshots and the restore attribute of each (`rds:DescribeDBSnapshotAttributes` and `rds:DescribeDBClusterSnapshotAttributes`, RDS.1): a snapshot every AWS account may restore (`all`) fails, one shared with named accounts does not. Automated snapshots cannot be shared, and snapshots other accounts share with this one are not read. An instance whose public access RDS does not report, an encryption state RDS does not report or document, or a restore attribute that could not be read is insufficient evidence that names the call and the resource. **Verify connection** probes each RDS action with a resource name that does not exist, so a probe reads nothing, and counts the permission as granted only when RDS answers that the resource was not found: a denial, `NotAuthorized` included, or any other error shows it as not granted.

### Open to the whole internet

The three tests on open ports (`aws-ec2-no-admin-ports-open@2`, `aws-ec2-no-high-risk-ports-open@2` and `aws-redshift-port-not-open-to-internet@2`) ask whether everyone can reach a port, not whether one rule says `0.0.0.0/0`:

- **Ranges are judged together.** `0.0.0.0/1` and `128.0.0.0/1` on the same port let everyone in, and so do `2000::/5` and `2800::/5`. IPv4 and IPv6 are judged apart, and so are TCP and UDP. A set of ranges is the whole internet when it holds every public address: `2000::/3` alone does, and so does a set that leaves out only private or reserved ranges, such as `10.0.0.0/8`. The result names the rules that do it.
- **Prefix lists are read.** When a rule's source is a prefix list, every entry of it counts (`ec2:GetManagedPrefixListEntries`, and `ec2:DescribeManagedPrefixLists` for a list of more than 100 entries; `SecurityAudit` includes both), whether the list is your own or one another account shares with you.
- **AWS's own lists get no special treatment.** The lists AWS keeps for services such as S3, CloudFront or EC2 Instance Connect are read and judged by their entries too. They pass because they hold only the addresses of that service, not because of their name.
- **What cannot be read is never a pass.** When the entries of a list cannot be read, the result is insufficient evidence and names the list and the rule. Another rule that is open still fails.

Two things are not judged. Ranges that leave out a public range pass, however large they are: `0.0.0.0/1` alone, half of all addresses, is one. The EC2 tests look at one security group at a time, so ranges split over two groups of the same server are not added up; the Redshift test does add up all groups of a cluster.

Results recorded by version 1 of these tests stay as they are and still verify offline.

### Database backups and access keys

The backup test (`aws-rds-backups-enabled`) reads the backup retention period in the same listings of DB instances and DB clusters, so it needs no other permission. A database fails when automated backups are off or kept for fewer days than **Minimum backup retention**. A DB instance of a cluster is judged by its cluster, which holds the backups. DB instances that are read replicas are left out and counted. A database whose retention RDS does not state, or whose cluster is not among those listed, is insufficient evidence. Backups made only by AWS Backup do not count here: use the AWS Backup tests for those, or accept the database as an exception.

The access key test (`aws-iam-access-keys-rotated`) reads both access keys of every IAM user in the credential report, root left out, because root access keys have their own test. An active key fails when it was created or last replaced more than **Maximum access key age** days ago. A key that is turned off is not judged. A key whose state or date the report does not state is insufficient evidence. The report names at most two keys of a user, which is what IAM allows. If AWS shows further keys only in the report's `additional_credentials_info` column, this test does not judge them. An exception for a key holds until that key is replaced. The key Open Compliance itself uses, when it signs in with one, is judged like any other. The report can be up to four hours old, so a key you just replaced may still show.

When there is no database, or no active key, the result is not applicable.

### Key rotation, flow logs, certificates and CloudFront

The key rotation test (`aws-kms-key-rotation-enabled`, Security Hub CSPM KMS.4) reads `GetKeyRotationStatus` of every enabled customer managed key AWS can rotate automatically. It leaves out and counts the keys AWS cannot rotate that way: asymmetric and HMAC keys, imported key material and custom key stores. Those you rotate yourself. A key policy that does not let the role read the status leaves the key at insufficient evidence.

The flow log test (`aws-vpc-flow-logs-enabled`, EC2.6) reads every VPC the account owns. A VPC passes with one flow log of its own that is active, records rejected or all traffic and whose last delivery succeeded. A flow log of a single subnet or network interface does not count. A VPC without a network interface, such as an unused default VPC, is left out and counted, and so is one another account shares.

The certificate test (`aws-acm-certificates-not-expiring`, ACM.1) reads every certificate an AWS resource uses or that may be exported, imported ones included. It fails on one that has expired, expires within **Minimum days before expiry** or was revoked. CloudFront takes its certificates from `us-east-1`, so select that Region to include them. The result says so when it is not selected. Certificates an ACME client requests are not read.

The two CloudFront tests read every enabled distribution once per account, whatever Regions are selected. The HTTPS test (`aws-cloudfront-https-only`, CloudFront.3) fails on a cache behavior that allows plain HTTP. The firewall test (`aws-cloudfront-waf-enabled`, CloudFront.6) asks for an AWS WAF web ACL and does not read its rules. A distribution that serves several tenants is insufficient evidence there, because each tenant may turn the web ACL off. If a distribution needs no firewall, such as a site of static files, [leave it out with a reason](../tests.md#leave-one-resource-out); that leaves it out of the HTTPS test too. To keep the HTTPS test, record an exception for the firewall test instead.

A key, VPC or certificate cannot be left out on its asset record, because these are not in Assets. Record an exception for the one the result names.

### IMDSv2 on EC2 and HTTPS on S3

Neither test needs a permission the connector did not already ask for: they read `ec2:DescribeInstances`, `s3:ListAllMyBuckets` and `s3:GetBucketPolicy`.

The instance metadata test (`aws-ec2-imdsv2-required`, Security Hub CSPM EC2.8) reads the metadata options of every EC2 instance in each selected Region. An instance passes when it requires a session token (IMDSv2) or has its metadata service off. A stopped instance is judged too, because its setting is in force as soon as it starts. A change to a stopped instance can stay pending until it starts, and the test is undecided for as long. Before you require IMDSv2, check that the software on the instance no longer uses IMDSv1, or it loses its AWS credentials. AWS reports such use in the `MetadataNoToken` metric of the instance.

The bucket test (`aws-s3-buckets-https-only`, S3.5) reads the policy of every general purpose bucket, whatever Regions are selected. A bucket passes when its policy denies every S3 action to everyone over plain HTTP (`aws:SecureTransport` is `false`), on the bucket and on all its objects. One statement or several may do that. A policy that covers only some actions, objects or callers fails. A policy that limits plain HTTP in another form, such as `NotResource`, another condition operator, or only a minimum `s3:TlsVersion` with an `IfExists` operator, is insufficient evidence that names the bucket. A bucket that serves a website from its S3 website address works only over HTTP: put CloudFront in front of it, or [leave it out with a reason](../tests.md#leave-one-resource-out).

### Inspector findings in the vulnerability register

Under **Vulnerabilities** on the AWS page, turn on **Add Amazon Inspector findings**. From the next run on, the package and code findings of Amazon Inspector in every connected account and selected Region enter [Vulnerabilities](../vulnerabilities.md), with an owner and a due date. It is off until you turn it on, and it needs no permission beyond those the tests already use: `inspector2:BatchGetAccountStatus`, `inspector2:ListFindings` and `inspector2:ListCoverage`.

- One finding is one vulnerability on one server, image or function. A finding that Snyk or another scanner also reports stays a record of its own.
- A finding that a suppression rule hides in Inspector enters too, and says so. Suppressing it later does not close it.
- A finding without a severity (untriaged) is counted on the AWS page and enters once Inspector rates it. Informational findings and open network paths do not enter.
- When **Close missing findings on complete scan** is on in the deadline policy, a finding that Inspector no longer reports closes as fixed, but only on a resource that Inspector lists as successfully scanned or as terminated, or on a server that EC2 lists as terminated. Each run reads both lists twice, and a finding that either reading holds stays open. Nothing closes in an account of which something could not be read, for a kind of scan that is off, for a resource that waits for its first scan (as after Inspector was turned off and on), was scanned only in part or is no longer scanned, or for a finding on a code repository.
- Inspector stops listing a deleted image, function or server after a while, and does not say why. If no run saw it listed as terminated, its findings stay open. Their record and history then say that Amazon Inspector no longer lists them: mark them fixed if the resource is gone.
- The due date counts from the day Inspector first observed the finding. An old finding can therefore be overdue on the day it enters.
- A server left out of the AWS tests still sends its findings to the register.
- When the connected account administers Inspector for an organization, only its own findings enter. Connect a member account to add that account's.
- Turning the setting off, removing an account or deselecting a Region leaves the findings in the register as they are.

### Other AWS tests

The DocumentDB tests read the same RDS actions, so they need no other permission. The encryption test asks `rds:DescribeDBClusters` for clusters of the engine `docdb` and reads their encryption the same way (Security Hub CSPM DocumentDB.1). The snapshot test keeps the engine `docdb` snapshots of the account's manual DB cluster snapshots and judges the restore attribute of each (DocumentDB.3); the DocumentDB references say `DescribeDBClusterSnapshots` does not support filters, so it sends none. A cluster or snapshot of another engine is dropped, and one whose engine RDS does not report is insufficient evidence that names it. Elastic clusters, which have their own API, are not read.

The Neptune tests read the same way, with the engine `neptune` (Security Hub CSPM Neptune.1 and Neptune.3), and need no other permission either.

The resource policy tests read, in each selected Region, the access policy of every SQS queue and SNS topic, the key policy of every customer managed KMS key (AWS managed keys are left out), the resource-based policy of every Lambda function, and the repository policy of every private ECR repository. A statement that allows everyone (`"Principal": "*"` or `"AWS": "*"`) fails unless one of its conditions limits it, with fixed values, to an organization, account, principal, source ARN, VPC, VPC endpoint, user ID or a source IP range no broader than /8 (IPv4) or /32 (IPv6), the cases [S3 counts as not public](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html#access-control-block-public-access-policy-status). Deny statements are not counted. A wildcard or a policy variable in the value of an otherwise limiting condition, such as `aws:SourceAccount` set to `*`, limits nothing. For KMS keys and Lambda functions the statement is open to everyone and fails, as Security Hub CSPM KMS.5 and Lambda.1 treat it; for SQS queues, SNS topics and ECR repositories the resource is insufficient evidence that names the condition key, as SQS.3 and SNS.4 do. A negated, `IfExists` or set operator, a condition with no values, `NotPrincipal` or a condition key the test does not know also never counts as limiting access: the resource is insufficient evidence that names the condition key. A policy read that fails, or a policy that cannot be parsed, is a gap that names the call and the resource. Evidence names each resource by its name, and a key by its key ID, never by a URL, an ARN or the account ID. When a result lists more resources than a recorded result can hold, it first keeps the first read of each call that could not be read in each Region, so that the result names every such call, then each Region's most important finding of each kind; then the failures, the resources the test could not judge and the reads that left gaps follow in that order, with the Regions taking turns. A finding too large to fit is left out, and the ones after it that fit are still kept. A Region that leaves findings out ends with the number it left out, and a Region that lists none of its findings says how many it has. The default SNS topic policy, which limits everyone to the owner's account with `aws:SourceOwner`, passes. In a key policy, [`kms:CallerAccount`](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html#conditions-kms-caller-account) with a fixed account also limits a statement to that account. In a function policy, `lambda:FunctionUrlAuthType` and `lambda:InvokedViaFunctionUrl` never limit a statement, and a statement that lets Amazon S3 invoke the function fails unless `aws:SourceAccount` names the bucket owner with a fixed value (Security Hub CSPM Lambda.1); when its `aws:SourceAccount` condition uses a negated, `IfExists` or set operator, or has no values, the test cannot judge it and the function is insufficient evidence that names the key. The function URL test fails on every URL of a function or alias whose auth type is `NONE`.

The Systems Manager document test reads, in each selected Region, who each document the account owns is shared with, and the block public sharing setting `/ssm/documents/console/public-sharing-permission`. It judges the union of the accounts the two lists of `DescribeDocumentPermission`, `AccountIds` and `AccountSharingInfoList`, name. It fails on a document shared with every AWS account (`all`), and on a setting other than `Disable`; turning the block on does not unshare a document that is already public. A document whose sharing cannot be read, such as one shared through AWS RAM or one whose lists hold an entry that names no account, and a Region with no such setting are insufficient evidence that names the call and the document. Evidence never names the accounts a document is shared with.

The data at rest tests read, in each selected Region, every resource of their service that the account owns, each listing to its last page, and judge the encryption the service reports for each. A resource whose encryption the service did not report, or reported with a value its API reference does not document, is insufficient evidence that names the call and the resource, never a pass. The EFS test reads `Encrypted` of every file system `DescribeFileSystems` lists (Security Hub CSPM EFS.1 and EFS.8); EFS sets the page size, 100 file systems, itself. The ElastiCache test reads every Valkey and Redis OSS replication group `DescribeReplicationGroups` lists, 100 a page, the largest the reference allows (ElastiCache.4). It reads `StorageEncryptionType` first, because the ElastiCache reference names it the effective state and says encryption at rest can be on while `AtRestEncryptionEnabled` is false: `sse-elasticache` and `sse-kms` are encrypted and `none` is not. Without the type, only `AtRestEncryptionEnabled` true settles a group; false alone is insufficient evidence. The OpenSearch test lists every OpenSearch and Elasticsearch domain with `ListDomainNames`, which answers them all at once, and reads `EncryptionAtRestOptions.Enabled` of each with `DescribeDomain` (Opensearch.1 and ES.1); a domain `DescribeDomain` did not answer for is insufficient evidence that names it. The Redshift test reads `Encrypted` of every provisioned cluster `DescribeClusters` lists, 100 a page, the largest the reference allows (Redshift.10); Redshift Serverless is not read. The DAX test reads every cluster `DescribeClusters` lists, 100 a page, the largest the reference allows, and judges two settings on each (DynamoDB.3 and DynamoDB.7): `SSEDescription.Status` must be `ENABLED`, and `ClusterEndpointEncryptionType` must be `TLS`. A documented state other than those fails; a missing or undocumented value is insufficient evidence that names the cluster and the field. The AWS Backup test lists every backup vault with `ListBackupVaults` and then every recovery point of each vault with `ListRecoveryPointsByBackupVault`, both 1,000 a page, the largest the reference allows, and reads `IsEncrypted` of each (Backup.1). This is the one data at rest test where a value the service did not report is not insufficient evidence: the AWS Backup SDK reads a missing `IsEncrypted` as false, so that recovery point fails. A recovery point is named by the last part of its ARN, its resource type and its vault, never by an ARN that holds the account ID; a vault whose recovery points could not be read is insufficient evidence that names it.

The Redshift exposure tests judge the same `DescribeClusters` read as the Redshift encryption test, so each Region's clusters are listed once. One reads `PubliclyAccessible` of each cluster (Redshift.1). The other reads the cluster's port and VPC security groups and checks them against the Region's `DescribeSecurityGroupRules` read that the EC2 port tests use, and against the entries of any prefix list a rule names, so it needs the same permissions as those tests (Redshift.15): inbound rules that admit [the whole internet](#open-to-the-whole-internet) on the port, for TCP or for every protocol, fail and are named with their group. The rules of all groups of a cluster are judged together. Clients reach a cluster over TCP, so a UDP rule does not open its port. A cluster without its port or without a security group, or with a security group Redshift listed without its ID, is insufficient evidence that names it. The Redshift Serverless test reads `publiclyAccessible` of every workgroup `ListWorkgroups` lists, 100 a page, the largest the reference allows (RedshiftServerless.3).

The three AWS IAM Identity Center tests share one read per run across the selected Regions, reading each active instance from its authoritative `PrimaryRegion`, deduplicating replicated Regions against that primary Region, and recognizing Account Instances (`PermissionSetsEnabled: false`) without degrading connector health. `aws-identity-center-privileged-access-approved@3` checks every permission set with AWS managed `AdministratorAccess`, or whose AWS managed policies and inline policy together give full administrator access (weighed as described above for the policies of one user). What an AWS managed policy says is read from the account's own list, which holds the policies that somebody in the account has; `PowerUserAccess`, `AIDevOpsAgentActionsPolicy`, `AWSCODAPermissionsBoundary`, `AWSMcpServiceActionsFullAccess` and `IAMFullAccess` are known without it. They, and `AdministratorAccess`, are the AWS managed policies that allow everything, all but a few things or all of IAM, as of December 2026. Any other policy missing from the list is taken for one that gives no full access by itself but may open IAM, so it leaves the permission set unjudged beside one that allows all but a few things. If AWS adds another policy that allows nearly everything, a permission set that has it passes until somebody in the account has it too. The permissions boundary of a permission set is not read either. The test expands both direct user assignments and assigned group memberships across every provisioned account, and compares unique principals against `approved_admin_principals`; assigned permission sets referencing uninspectable cross-account customer-managed policies, permission sets whose policies cannot be judged and that somebody holds who is not approved, unresolved principals, unknown principal types, Account Instances, or an unset list evaluate as insufficient evidence while confirmed unapproved administrators fail. `aws-identity-center-leavers-deactivated@1` reconciles deduplicated Identity Store users against the latest complete HR people roster using `leaver_grace_days`; enabled users without an email address, users whose `UserStatus` AWS omits or leaves undocumented, an empty or email-less directory, or a missing/incomplete/conflicting HR roster evaluate as insufficient evidence (never passing), while a complete roster with zero leavers or only within-grace leavers evaluates as not applicable. `aws-identity-center-session-duration@1` parses each permission set's ISO-8601 `SessionDuration` against `max_session_duration_hours` (`1` to `12` hours); missing or unparseable durations and Account Instances fail closed as insufficient evidence and any permission set exceeding the configured limit fails.

The thirteen additional critical exposure and credential tests use permissions already covered by AWS managed `SecurityAudit` (no extra role policy is needed). `aws-s3-buckets-not-public@1` combines account-level and bucket-level Block Public Access with each bucket's `GetBucketPolicyStatus` (`IsPublic`) and `GetBucketAcl` (`AllUsers` and `AuthenticatedUsers`, ignoring `LogDelivery`), failing every effectively public bucket with its name, Region, and reasons (policy, ACL, and bucket-level Block Public Access off); intentionally public buckets are handled through standard check exceptions with a documented reason rather than a separate allow-list. `aws-autoscaling-launchconfig-no-public-ip@1` fails launch configurations with `AssociatePublicIpAddress` true and records insufficient evidence when it is omitted (subnet default applies). The four Amazon Bedrock AgentCore tests verify `networkMode=VPC` on in-scope runtimes (skipping capacity-provider runtimes), `CUSTOM_JWT` or `AWS_IAM` on gateways (failing `NONE` and recording `AUTHENTICATE_ONLY` as insufficient evidence for review), `VPC` on custom browsers, and `VPC` on custom code interpreters (failing `PUBLIC` and `SANDBOX`). `aws-codebuild-no-plaintext-aws-credentials@1` batches up to 100 projects per `BatchGetProjects` call, inspects only variable names and types (never values), fails `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY` with type `PLAINTEXT` or omitted, and reports `projectsNotFound` as insufficient evidence. `aws-dms-replication-instance-not-public@1` checks `PubliclyAccessible` on DMS replication instances; `aws-emr-primary-node-no-public-ip@1` inspects non-terminated primary (`MASTER`) nodes of `RUNNING` and `WAITING` EMR clusters using `DescribeCluster`'s `InstanceCollectionType`; `aws-emr-block-public-access@1` requires `BlockPublicSecurityGroupRules=true` with no permitted port other than 22; `aws-opensearch-in-vpc@1` shares the single OpenSearch `ListDomainNames` and `DescribeDomain` read with `aws-opensearch-encrypted-at-rest@1` and fails domains lacking `VPCOptions`; `aws-msk-not-public@1` checks `PublicAccess.Type=DISABLED` on provisioned MSK clusters (skipping serverless clusters); and `aws-sagemaker-notebook-no-direct-internet@1` checks `DirectInternetAccess=Disabled` on every SageMaker notebook instance.

## The tests and their starter controls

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
| IAM access keys replaced on time | Authentication standard, Non-human identity and service account governance |
| MFA for IAM administrators | Two-step verification for administrators, Privileged access restricted |
| No custom policy grants full administrator access | Privileged access restricted, Access control rules |
| No remote administration port open to the internet | Network security |
| No high-risk port open to the internet | Network security |
| Attached EBS volumes encrypted | Encryption in transit and at rest |
| No public EBS snapshots | Data masking and leakage prevention |
| No public AMIs | Data masking and leakage prevention |
| No publicly accessible RDS instance | Network security, Data masking and leakage prevention |
| RDS instances and clusters encrypted at rest | Encryption in transit and at rest |
| RDS databases have automated backups | Backups and restore tests |
| KMS keys rotate automatically | Encryption in transit and at rest |
| VPCs have flow logs | Logging and monitoring |
| ACM certificates in use are not about to expire | Encryption in transit and at rest, Domain, DNS and certificate management |
| CloudFront distributions require HTTPS | Encryption in transit and at rest, Network security |
| EC2 instances require IMDSv2 | Configuration and operating procedures |
| S3 buckets require HTTPS | Encryption in transit and at rest |
| CloudFront distributions have a web application firewall | API abuse and DDoS protection |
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

## Check it works

1. Add the settings above, start the app and sign in as an operator of the workspace. **Setup check** shows the AWS account as reachable.
2. Open **AWS account** and choose **Verify connection**. It assumes the role, confirms the account, lists the Regions a run reads and probes every permission. Every permission should show as granted.
3. Choose **Run now**. When the run ends, each test shows its latest result: passed, failed, insufficient evidence or not applicable, with the Regions that could not be read.
4. Open a result to read its check with its observations, or find the checks under **Evidence** and in **Tests**, where each AWS test lists the controls and framework requirements it supports.
5. Set a schedule so the tests keep running.
