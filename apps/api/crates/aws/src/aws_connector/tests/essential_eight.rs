//! Contract and fixture tests for the 13 AWS Essential Eight tests (IAN-387):
//! pass, fail, insufficient-evidence, error-classification, parameter-validation, and
//! deploy-template verification.

use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
};

use chrono::{Duration as ChronoDuration, TimeZone, Utc};

use super::{
    ACCOUNT, Authorization, BackupJob, BackupPlan, BackupSelection, BackupVaultDetails, CallError,
    CoverageReason, CoverageState, EU, Ec2Instance, Fake, InspectorAccountStatus,
    InspectorConfiguration, InspectorCoveredResource, InspectorFinding, LogGroup, ManagedInstance,
    Outcome, PasswordStandard, ProtectedResource, RestoreJob, RuleIdentity, S3Bucket,
    S3ObjectLockRead, SecurityHubRuntimeFinding, SsmAssociation, SsmComplianceItem, StandardStatus,
    US, collect, details, failing, healthy, inline, lease, page, principal, regions, replayed,
    rules, settled, settled_with,
};
use crate::{
    aws_connector::{
        Config, ConfigError,
        essential_eight_settings::{self, EssentialEightSettings},
        replay_judges, replayable_v1_rules, rule_parameters,
        source::{
            BackupPlanRule, LogEventsPage, RecoveryPoint, S3ObjectLock, SecurityHubControlStatus,
        },
    },
    connector_contract::portable,
    test_settings::Value as SettingValue,
};

const VAULT: &str = "Default";
const BACKUP_PLAN_ID: &str = "plan-e8-primary";
const BACKUP_SELECTION_ID: &str = "sel-e8-all";
const PROTECTED_EBS_ARN: &str = "arn:aws:ec2:us-east-1:111122223333:volume/vol-0123456789abcdef0";
const PROTECTED_EBS_ARN_EU: &str =
    "arn:aws:ec2:eu-west-1:111122223333:volume/vol-0123456789abcdef1";
const WIN_INSTANCE_ID: &str = "i-0win123456789abcd";
const LINUX_INSTANCE_ID: &str = "i-0lnx123456789abcd";
const APP_CONTROL_COMPLIANCE: &str = "Custom:AppControl";
const APP_CONTROL_ASSOC: &str = "Custom-AuditAppControl";
const CW_AGENT_PARAM: &str = "/open-compliance/cw-agent-app-control";
const CW_LOG_GROUP: &str = "/aws/essential-eight/app-control";
const BACKUP_BUCKET: &str = "northwind-immutable-backups";
const KMS_KEY_ARN: &str =
    "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-1234567890ab";

const VALID_CW_AGENT_JSON: &str = r#"{
  "logs": {
    "logs_collected": {
      "windows_events": {
        "collect_list": [
          {
            "event_name": "Microsoft-Windows-CodeIntegrity/Operational",
            "event_levels": ["INFORMATION", "WARNING", "ERROR"],
            "log_group_name": "/aws/essential-eight/app-control"
          }
        ]
      }
    }
  }
}"#;

fn fixed_now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

/// Complete workspace test settings used by the healthy-account tests.
/// `ssm_os_eol` stays unset so `aws-ssm-os-version-and-eol` evaluates from the shipped catalog.
pub(super) fn healthy_settings() -> EssentialEightSettings {
    let admin_arn = format!("arn:aws:iam::{ACCOUNT}:user/priya");
    EssentialEightSettings::defaults()
        .with_backup_admin_principals(&[&admin_arn])
        .with_app_control_compliance_type(APP_CONTROL_COMPLIANCE)
        .with_app_control_association(APP_CONTROL_ASSOC)
        .with_plan_min_retention_days(30)
        .with_backup_max_job_age_days(7)
        .with_vault_lock_min_retention_days(30)
        .with_restore_test_interval_days(30)
        .with_backup_resilience_mode("cross-region")
        .with_backup_require_cmk(true)
        .with_cw_app_control_parameter(CW_AGENT_PARAM)
        .with_cw_app_control_event_window_hours(24)
        .with_s3_backup_buckets(&[BACKUP_BUCKET])
        .with_s3_object_lock_min_retention_days(30)
        .with_cloudtrail_log_admin_principals(&[&admin_arn])
        .with_cloudtrail_min_retention_days(90)
        .with_cw_security_log_group_prefixes(&[super::CLOUDTRAIL_LOG_GROUP])
        .with_cw_log_group_min_retention_days(90)
        .with_cw_log_group_allow_never_expire(false)
        .with_cw_log_admin_principals(&[&admin_arn])
        .with_server_log_groups(&[super::SERVER_LOG_GROUP])
        .with_siem_destination_arns(&[
            "arn:aws:firehose:us-east-1:111122223333:deliverystream/central-siem*",
            "arn:aws:firehose:eu-west-1:111122223333:deliverystream/central-siem*",
        ])
        .with_triage_min_severity("medium")
        .with_critical_triage_sla_hours(4)
        .with_high_triage_sla_hours(24)
        .with_medium_triage_sla_hours(72)
}

async fn evaluated_with(
    fake: &Fake,
    rule: RuleIdentity,
    settings: &EssentialEightSettings,
) -> (collect::Evaluation, chrono::DateTime<Utc>) {
    let (evaluations, finished_at) = collect::run_all(
        fake,
        &regions(),
        &PasswordStandard::default(),
        settings,
        &super::identity_center::healthy_settings(),
        &super::identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    let eval = evaluations
        .into_iter()
        .find(|(identity, _)| identity.id == rule.id)
        .unwrap()
        .1;
    (eval, finished_at)
}

fn entry(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn copy_destination_for(region: &str) -> String {
    let dest_region = if region == US { EU } else { US };
    format!("arn:aws:backup:{dest_region}:{ACCOUNT}:backup-vault:{VAULT}")
}

fn protected_arn_for(region: &str) -> String {
    if region == US {
        PROTECTED_EBS_ARN.to_owned()
    } else {
        PROTECTED_EBS_ARN_EU.to_owned()
    }
}

fn enabled_runtime_controls() -> Vec<SecurityHubControlStatus> {
    ["Lambda.2", "EKS.2", "EKS.9"]
        .into_iter()
        .map(|id| SecurityHubControlStatus {
            control_id: id.to_owned(),
            status: Some("ENABLED".to_owned()),
            update_status: Some("READY".to_owned()),
        })
        .collect()
}

/// Account-level Essential Eight fixtures for a healthy account.
pub(super) fn healthy_account(fake: &mut Fake) {
    fake.s3_buckets.insert(
        None,
        page(vec![S3Bucket {
            name: BACKUP_BUCKET.to_owned(),
            region: Some(US.to_owned()),
        }]),
    );
    fake.s3_object_lock.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3ObjectLockRead::Configured(S3ObjectLock {
            enabled: Some("Enabled".to_owned()),
            mode: Some("COMPLIANCE".to_owned()),
            days: Some(90),
            years: None,
        })),
    );
}

/// Per-Region Essential Eight fixtures where all 13 rules pass under [`healthy_settings`].
pub(super) fn healthy_region(fake: &mut Fake, region: &str) {
    let now = fixed_now();
    let r = region.to_owned();

    // EC2 instances (one public Linux, one internal Windows) + empty load balancer listings.
    fake.ec2_instances.insert(
        (r.clone(), None),
        page(vec![
            Ec2Instance {
                id: LINUX_INSTANCE_ID.to_owned(),
                running: true,
                public_ip: true,
                private_ips: vec!["10.0.1.10".to_owned()],
                is_windows: false,
            },
            Ec2Instance {
                id: WIN_INSTANCE_ID.to_owned(),
                running: true,
                public_ip: false,
                private_ips: vec!["10.0.1.20".to_owned()],
                is_windows: true,
            },
        ]),
    );
    fake.elb_v2_load_balancers
        .insert((r.clone(), None), page(Vec::new()));
    fake.classic_load_balancers
        .insert((r.clone(), None), page(Vec::new()));

    // Amazon Inspector v2 enabled with findings within SLA & active recent coverage.
    fake.inspector_account_status.insert(
        r.clone(),
        Ok(InspectorAccountStatus {
            account_status: Some("ENABLED".to_owned()),
            ec2_status: Some("ENABLED".to_owned()),
            ecr_status: Some("ENABLED".to_owned()),
            lambda_status: Some("ENABLED".to_owned()),
            lambda_code_status: Some("ENABLED".to_owned()),
        }),
    );
    fake.inspector_findings.insert(
        (r.clone(), None),
        page(vec![InspectorFinding {
            id: "finding-within-sla".to_owned(),
            status: Some("ACTIVE".to_owned()),
            finding_type: Some("PACKAGE_VULNERABILITY".to_owned()),
            severity: Some("HIGH".to_owned()),
            exploit_available: Some("NO".to_owned()),
            fix_available: Some("YES".to_owned()),
            first_observed_at: Some(now - ChronoDuration::days(5)),
            vendor_created_at: Some(now - ChronoDuration::days(6)),
            vendor_severity: Some("HIGH".to_owned()),
            vulnerability_id: Some("CVE-2026-0001".to_owned()),
            resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
            resource_id: Some(LINUX_INSTANCE_ID.to_owned()),
        }]),
    );
    fake.inspector_configuration.insert(
        r.clone(),
        Ok(InspectorConfiguration {
            ecr_rescan_duration: Some("LIFETIME".to_owned()),
            ec2_scan_mode: Some("EC2_HYBRID".to_owned()),
            ec2_scan_mode_status: Some("SUCCESS".to_owned()),
        }),
    );
    fake.inspector_coverage.insert(
        (r.clone(), None),
        page(vec![
            InspectorCoveredResource {
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("ACTIVE".to_owned()),
                status_reason: Some("SUCCESSFUL".to_owned()),
                last_scanned_at: Some(now - ChronoDuration::hours(6)),
            },
            InspectorCoveredResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("ACTIVE".to_owned()),
                status_reason: Some("SUCCESSFUL".to_owned()),
                last_scanned_at: Some(now - ChronoDuration::days(3)),
            },
            InspectorCoveredResource {
                resource_id: "repo/api:v1".to_owned(),
                resource_type: Some("AWS_ECR_CONTAINER_IMAGE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("ACTIVE".to_owned()),
                status_reason: Some("SUCCESSFUL".to_owned()),
                last_scanned_at: Some(now - ChronoDuration::hours(4)),
            },
        ]),
    );

    // AWS Backup vault ("Default" matches storage::healthy_region), plan, selection, jobs, restore.
    fake.backup_vault_details.insert(
        (r.clone(), VAULT.to_owned()),
        Ok(BackupVaultDetails {
            name: VAULT.to_owned(),
            vault_type: Some("BACKUP_VAULT".to_owned()),
            vault_state: Some("AVAILABLE".to_owned()),
            locked: Some(true),
            lock_date: Some(now - ChronoDuration::days(15)),
            min_retention_days: Some(30),
            encryption_key_arn: Some(KMS_KEY_ARN.to_owned()),
            encryption_key_type: Some("CUSTOMER_MANAGED_KMS_KEY".to_owned()),
        }),
    );
    fake.backup_vault_access_policy
        .insert((r.clone(), VAULT.to_owned()), Ok(None));
    fake.backup_plan_ids
        .insert((r.clone(), None), page(vec![BACKUP_PLAN_ID.to_owned()]));
    fake.backup_plans.insert(
        (r.clone(), BACKUP_PLAN_ID.to_owned()),
        Ok(BackupPlan {
            id: BACKUP_PLAN_ID.to_owned(),
            name: "e8-daily-backups".to_owned(),
            rules: vec![BackupPlanRule {
                name: "daily-cross-region".to_owned(),
                target_vault: VAULT.to_owned(),
                delete_after_days: Some(90),
                copy_destinations: vec![copy_destination_for(region)],
            }],
        }),
    );
    fake.backup_selection_ids.insert(
        (r.clone(), BACKUP_PLAN_ID.to_owned(), None),
        page(vec![BACKUP_SELECTION_ID.to_owned()]),
    );
    fake.backup_selections.insert(
        (
            r.clone(),
            BACKUP_PLAN_ID.to_owned(),
            BACKUP_SELECTION_ID.to_owned(),
        ),
        Ok(BackupSelection {
            id: BACKUP_SELECTION_ID.to_owned(),
            resources: vec!["*".to_owned()],
            not_resources: Vec::new(),
            uses_tags_or_conditions: false,
        }),
    );
    let protected_arn = protected_arn_for(region);
    fake.protected_resources.insert(
        (r.clone(), None),
        page(vec![ProtectedResource {
            arn: protected_arn.clone(),
            resource_type: Some("EBS".to_owned()),
            last_backup_time: Some(now - ChronoDuration::days(1)),
        }]),
    );
    fake.backup_jobs.insert(
        (r.clone(), None),
        page(vec![BackupJob {
            resource_arn: protected_arn,
            state: Some("COMPLETED".to_owned()),
            completion_date: Some(now - ChronoDuration::days(1)),
            creation_date: Some(now - ChronoDuration::days(1) - ChronoDuration::hours(1)),
        }]),
    );
    fake.restore_jobs.insert(
        (r.clone(), None),
        page(vec![RestoreJob {
            id: "restore-job-01".to_owned(),
            resource_type: Some("EBS".to_owned()),
            status: Some("COMPLETED".to_owned()),
            validation_status: Some("SUCCESSFUL".to_owned()),
            creation_date: Some(now - ChronoDuration::days(5)),
            completion_date: Some(now - ChronoDuration::days(5) + ChronoDuration::minutes(30)),
        }]),
    );

    // SSM managed instances, inventory, compliance, associations, and CloudWatch Agent parameter.
    fake.managed_instances.insert(
        (r.clone(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("Amazon Linux".to_owned()),
                platform_version: Some("2023".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2022 Standard".to_owned()),
                platform_version: Some("10.0.20348".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
        ]),
    );
    fake.inventory_entries.insert(
        (
            r.clone(),
            WIN_INSTANCE_ID.to_owned(),
            "AWS:WindowsRole".to_owned(),
            None,
        ),
        page(vec![
            entry(&[("Name", "PowerShell-V2"), ("Installed", "False")]),
            entry(&[("Name", "NET-Framework-Core"), ("Installed", "False")]),
        ]),
    );
    fake.inventory_entries.insert(
        (
            r.clone(),
            WIN_INSTANCE_ID.to_owned(),
            "AWS:Application".to_owned(),
            None,
        ),
        page(vec![entry(&[("Name", "Microsoft Edge")])]),
    );
    fake.compliance_items.insert(
        (r.clone(), APP_CONTROL_COMPLIANCE.to_owned(), None),
        page(vec![
            SsmComplianceItem {
                compliance_type: APP_CONTROL_COMPLIANCE.to_owned(),
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                id: None,
                status: Some("COMPLIANT".to_owned()),
            },
            SsmComplianceItem {
                compliance_type: APP_CONTROL_COMPLIANCE.to_owned(),
                resource_id: WIN_INSTANCE_ID.to_owned(),
                id: None,
                status: Some("COMPLIANT".to_owned()),
            },
        ]),
    );
    fake.ssm_associations.insert(
        (r.clone(), None),
        page(vec![
            SsmAssociation {
                id: "assoc-app-control".to_owned(),
                name: APP_CONTROL_ASSOC.to_owned(),
                overview_status: Some("Success".to_owned()),
            },
            SsmAssociation {
                id: "assoc-cw-agent".to_owned(),
                name: "AmazonCloudWatch-ManageAgent".to_owned(),
                overview_status: Some("Success".to_owned()),
            },
        ]),
    );
    fake.describe_ssm_association.insert(
        (r.clone(), "assoc-app-control".to_owned()),
        Ok(SsmAssociation {
            id: "assoc-app-control".to_owned(),
            name: APP_CONTROL_ASSOC.to_owned(),
            overview_status: Some("Success".to_owned()),
        }),
    );
    fake.ssm_parameters.insert(
        (r.clone(), CW_AGENT_PARAM.to_owned()),
        Ok(Some(VALID_CW_AGENT_JSON.to_owned())),
    );
    fake.log_groups.insert(
        (r.clone(), None),
        page(vec![
            LogGroup {
                name: CW_LOG_GROUP.to_owned(),
                arn: Some(format!(
                    "arn:aws:logs:{r}:{ACCOUNT}:log-group:{CW_LOG_GROUP}:*"
                )),
                retention_days: Some(90),
                deletion_protection_enabled: Some(true),
                kms_key_id: Some(KMS_KEY_ARN.to_owned()),
            },
            LogGroup {
                name: super::CLOUDTRAIL_LOG_GROUP.to_owned(),
                arn: Some(format!(
                    "arn:aws:logs:{r}:{ACCOUNT}:log-group:{}:*",
                    super::CLOUDTRAIL_LOG_GROUP
                )),
                retention_days: Some(90),
                deletion_protection_enabled: Some(true),
                kms_key_id: Some(KMS_KEY_ARN.to_owned()),
            },
            LogGroup {
                name: super::SERVER_LOG_GROUP.to_owned(),
                arn: Some(format!(
                    "arn:aws:logs:{r}:{ACCOUNT}:log-group:{}:*",
                    super::SERVER_LOG_GROUP
                )),
                retention_days: Some(90),
                deletion_protection_enabled: Some(true),
                kms_key_id: Some(KMS_KEY_ARN.to_owned()),
            },
        ]),
    );
    fake.has_log_events.insert(
        (r.clone(), CW_LOG_GROUP.to_owned(), None),
        Ok(LogEventsPage {
            has_events: true,
            next: None,
        }),
    );

    // Security Hub runtime controls enabled and Lambda.2 PASSED.
    fake.security_hub_runtime_controls
        .insert(r.clone(), Ok(enabled_runtime_controls()));
    fake.security_hub_runtime_findings.insert(
        (r, None),
        page(vec![SecurityHubRuntimeFinding {
            control_id: "Lambda.2".to_owned(),
            compliance_status: Some("PASSED".to_owned()),
            workflow_status: Some("NEW".to_owned()),
            record_state: Some("ACTIVE".to_owned()),
            resource_id: Some("orders-handler".to_owned()),
        }]),
    );
}

/// Mutates the healthy account so every one of the 13 Essential Eight rules fails cleanly.
pub(super) fn failing_account(fake: &mut Fake) {
    let now = fixed_now();

    // #1: Critical finding older than 48 hours.
    fake.inspector_findings.insert(
        (US.to_owned(), None),
        page(vec![InspectorFinding {
            id: "finding-critical-stale".to_owned(),
            status: Some("ACTIVE".to_owned()),
            finding_type: Some("PACKAGE_VULNERABILITY".to_owned()),
            severity: Some("CRITICAL".to_owned()),
            exploit_available: Some("NO".to_owned()),
            fix_available: Some("YES".to_owned()),
            first_observed_at: Some(now - ChronoDuration::hours(49)),
            vendor_created_at: None,
            vendor_severity: Some("CRITICAL".to_owned()),
            vulnerability_id: Some("CVE-2026-9999".to_owned()),
            resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
            resource_id: Some(LINUX_INSTANCE_ID.to_owned()),
        }]),
    );

    // #2: tests.rs::failing() adds unapproved role `ops` with EVERYTHING (`*`), and US vault has
    // Governance-only lock below so both #2 and #9 fail.
    // #3: ECR scanning set to SCAN_ON_PUSH.
    fake.inspector_configuration.insert(
        US.to_owned(),
        Ok(InspectorConfiguration {
            ecr_rescan_duration: Some("SCAN_ON_PUSH".to_owned()),
            ec2_scan_mode: Some("EC2_HYBRID".to_owned()),
            ec2_scan_mode_status: Some("SUCCESS".to_owned()),
        }),
    );

    // #4: PowerShell 2.0 installed on Windows server.
    fake.inventory_entries.insert(
        (
            US.to_owned(),
            WIN_INSTANCE_ID.to_owned(),
            "AWS:WindowsRole".to_owned(),
            None,
        ),
        page(vec![entry(&[
            ("Name", "PowerShell-V2"),
            ("Installed", "True"),
        ])]),
    );

    // #5: Application control compliance reports NON_COMPLIANT.
    fake.compliance_items.insert(
        (US.to_owned(), APP_CONTROL_COMPLIANCE.to_owned(), None),
        page(vec![
            SsmComplianceItem {
                compliance_type: APP_CONTROL_COMPLIANCE.to_owned(),
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                id: None,
                status: Some("COMPLIANT".to_owned()),
            },
            SsmComplianceItem {
                compliance_type: APP_CONTROL_COMPLIANCE.to_owned(),
                resource_id: WIN_INSTANCE_ID.to_owned(),
                id: None,
                status: Some("NON_COMPLIANT".to_owned()),
            },
        ]),
    );

    // #6: Windows server runs unsupported Server 2012 R2.
    fake.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("Amazon Linux".to_owned()),
                platform_version: Some("2023".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2012 R2 Standard".to_owned()),
                platform_version: Some("6.3.9600".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
        ]),
    );

    // #7 & #10: Backup plan rule retention below 30d and no cross-Region copy.
    fake.backup_plans.insert(
        (US.to_owned(), BACKUP_PLAN_ID.to_owned()),
        Ok(BackupPlan {
            id: BACKUP_PLAN_ID.to_owned(),
            name: "e8-daily-backups".to_owned(),
            rules: vec![BackupPlanRule {
                name: "short-local-only".to_owned(),
                target_vault: VAULT.to_owned(),
                delete_after_days: Some(7),
                copy_destinations: Vec::new(),
            }],
        }),
    );

    // #8: Restore validation failed.
    fake.restore_jobs.insert(
        (US.to_owned(), None),
        page(vec![RestoreJob {
            id: "restore-job-failed".to_owned(),
            resource_type: Some("EBS".to_owned()),
            status: Some("COMPLETED".to_owned()),
            validation_status: Some("FAILED".to_owned()),
            creation_date: Some(now - ChronoDuration::days(2)),
            completion_date: Some(now - ChronoDuration::days(2) + ChronoDuration::minutes(10)),
        }]),
    );

    // #9: Vault locked only in Governance mode (no LockDate).
    fake.backup_vault_details.insert(
        (US.to_owned(), VAULT.to_owned()),
        Ok(BackupVaultDetails {
            name: VAULT.to_owned(),
            vault_type: Some("BACKUP_VAULT".to_owned()),
            vault_state: Some("AVAILABLE".to_owned()),
            locked: Some(true),
            lock_date: None,
            min_retention_days: Some(30),
            encryption_key_arn: Some(KMS_KEY_ARN.to_owned()),
            encryption_key_type: Some("CUSTOMER_MANAGED_KMS_KEY".to_owned()),
        }),
    );

    // #11: Zero application control events in CloudWatch log group.
    fake.has_log_events.insert(
        (US.to_owned(), CW_LOG_GROUP.to_owned(), None),
        Ok(LogEventsPage {
            has_events: false,
            next: None,
        }),
    );

    // #12: S3 bucket uses GOVERNANCE Object Lock instead of COMPLIANCE.
    fake.s3_object_lock.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3ObjectLockRead::Configured(S3ObjectLock {
            enabled: Some("Enabled".to_owned()),
            mode: Some("GOVERNANCE".to_owned()),
            days: Some(90),
            years: None,
        })),
    );

    // #13: Security Hub Lambda.2 FAILED.
    fake.security_hub_runtime_findings.insert(
        (US.to_owned(), None),
        page(vec![SecurityHubRuntimeFinding {
            control_id: "Lambda.2".to_owned(),
            compliance_status: Some("FAILED".to_owned()),
            workflow_status: Some("NEW".to_owned()),
            record_state: Some("ACTIVE".to_owned()),
            resource_id: Some("legacy-python38-fn".to_owned()),
        }]),
    );
}

pub(super) fn denied_account(fake: &mut Fake) {
    fake.s3_buckets.insert(None, Err(CallError::Denied));
}

pub(super) fn denied_region(fake: &mut Fake, region: &str) {
    let r = region.to_owned();
    fake.ec2_instances
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.inspector_account_status
        .insert(r.clone(), Err(CallError::Denied));
    fake.inspector_findings
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.inspector_coverage
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.inspector_configuration
        .insert(r.clone(), Err(CallError::Denied));
    fake.backup_plan_ids
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.protected_resources
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.backup_jobs
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.restore_jobs
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.managed_instances
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.compliance_items.insert(
        (r.clone(), APP_CONTROL_COMPLIANCE.to_owned(), None),
        Err(CallError::Denied),
    );
    fake.ssm_associations
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.ssm_parameters.insert(
        (r.clone(), CW_AGENT_PARAM.to_owned()),
        Err(CallError::Denied),
    );
    fake.log_groups
        .insert((r.clone(), None), Err(CallError::Denied));
    fake.has_log_events.insert(
        (r.clone(), CW_LOG_GROUP.to_owned(), None),
        Err(CallError::Denied),
    );
    fake.security_hub_runtime_controls
        .insert(r.clone(), Err(CallError::Denied));
    fake.security_hub_runtime_findings
        .insert((r, None), Err(CallError::Denied));
}

// ---------------------------------------------------------------------------
// Cross-cutting tests: unset parameters, config validation, deploy templates
// ---------------------------------------------------------------------------

#[tokio::test]
async fn default_parameters_leave_org_specific_rules_insufficient_and_pass_non_param_rules() {
    let fake = healthy();
    let defaults = EssentialEightSettings::defaults();

    // Non-parameterized E8 rules plus `aws-ssm-os-version-and-eol` and
    // `aws-ssm-os-release-currency` (which read the shipped lifecycle catalog when overrides are
    // unset) pass under default settings.
    for rule in [
        rules::INSPECTOR_VULNERABILITY_SLA,
        rules::INSPECTOR_SCANNING_COVERAGE,
        rules::SSM_WINDOWS_FEATURE_INVENTORY,
        rules::SSM_OS_VERSION_AND_EOL,
        rules::SSM_OS_RELEASE_CURRENCY,
        rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    ] {
        assert_eq!(
            settled_with(&fake, rule, &defaults).await,
            (Outcome::Passed, CoverageState::Complete, Vec::new()),
            "rule {} should pass under default settings",
            rule.id
        );
    }

    // All eight other parameterized AWS E8 rules require workspace test settings and must report
    // InsufficientEvidence naming the unset parameter key(s) and this test's Settings page.
    let expected_missing: &[(RuleIdentity, &[&str])] = &[
        (
            rules::BACKUP_VAULT_ACCESS_CONTROLS,
            &["backup_admin_principals"],
        ),
        (
            rules::SSM_APP_CONTROL_COMPLIANCE,
            &["app_control_compliance_type", "app_control_association"],
        ),
        (
            rules::BACKUP_PLAN_COVERAGE_AND_JOBS,
            &["backup_min_retention_days", "backup_max_job_age_days"],
        ),
        (
            rules::BACKUP_RESTORE_TESTING,
            &["restore_test_interval_days"],
        ),
        (
            rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
            &["backup_min_retention_days"],
        ),
        (
            rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            &["backup_resilience_mode", "backup_require_cmk"],
        ),
        (
            rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
            &[
                "cw_app_control_parameter",
                "cw_app_control_event_window_hours",
            ],
        ),
        (rules::S3_OBJECT_LOCK_COMPLIANCE, &["s3_backup_buckets"]),
    ];
    for &(rule, param_keys) in expected_missing {
        let (eval, _finished_at) = evaluated_with(&fake, rule, &defaults).await;
        assert_eq!(
            settled_with(&fake, rule, &defaults).await.0,
            Outcome::InsufficientEvidence,
            "parameterized rule {} must return InsufficientEvidence when unset",
            rule.id
        );
        let text = details(&eval);
        assert!(
            text.contains("Settings"),
            "{} unset detail must point to Settings page: {text}",
            rule.id
        );
        for key in param_keys {
            assert!(
                text.contains(key),
                "{} unset detail must name parameter {key}: {text}",
                rule.id
            );
        }
    }
}

#[test]
fn parameter_validators_enforce_provider_bounds_and_reject_invalid_inputs() {
    // Every AWS Essential Eight parameter must have default: None (no invented defaults).
    for group in &rules::PARAMETERS {
        for param in group.parameters {
            assert!(
                param.default.is_none(),
                "{}.{} must have default: None",
                group.rule_id,
                param.key
            );
        }
    }

    // backup_admin_principals
    assert!(
        essential_eight_settings::BACKUP_ADMIN_PRINCIPALS.accepts(&SettingValue::Names {
            names: vec![format!("arn:aws:iam::{ACCOUNT}:user/priya")],
        })
    );
    assert!(
        !essential_eight_settings::BACKUP_ADMIN_PRINCIPALS.accepts(&SettingValue::Names {
            names: vec!["   ".to_owned()],
        })
    );
    assert!(
        !essential_eight_settings::BACKUP_ADMIN_PRINCIPALS.accepts(&SettingValue::Names {
            names: vec!["role with spaces".to_owned()],
        })
    );
    assert!(
        !essential_eight_settings::BACKUP_ADMIN_PRINCIPALS.accepts(&SettingValue::Names {
            names: vec!["a".repeat(2049)],
        })
    );

    // app_control_compliance_type
    for good in ["Custom:AppControl", "Association", "Custom:_WDAC_1", "-A"] {
        assert!(
            essential_eight_settings::APP_CONTROL_COMPLIANCE_TYPE.accepts(&SettingValue::Label {
                label: good.to_owned(),
            }),
            "expected compliance type {good} to be accepted"
        );
    }
    for bad in [
        "",
        "   ",
        "A",
        "Custom:A",
        "custom:AppControl",
        "Custom:App-Control",
        &"A".repeat(101),
    ] {
        assert!(
            !essential_eight_settings::APP_CONTROL_COMPLIANCE_TYPE.accepts(&SettingValue::Label {
                label: bad.to_owned(),
            }),
            "expected compliance type {bad:?} to be rejected"
        );
    }

    // app_control_association
    for good in ["Custom-AuditAppControl", "abc", "Doc.v1_prod"] {
        assert!(
            essential_eight_settings::APP_CONTROL_ASSOCIATION.accepts(&SettingValue::Label {
                label: good.to_owned(),
            }),
            "expected document name {good} to be accepted"
        );
    }
    for bad in [
        "ab",
        "   ",
        "arn:aws:ssm:us-east-1:111122223333:document/Custom-Audit",
        "bad/slash",
        &"a".repeat(129),
    ] {
        assert!(
            !essential_eight_settings::APP_CONTROL_ASSOCIATION.accepts(&SettingValue::Label {
                label: bad.to_owned(),
            }),
            "expected document name {bad:?} to be rejected"
        );
    }

    // support_date_overrides
    assert!(
        essential_eight_settings::SUPPORT_DATE_OVERRIDES.accepts(&SettingValue::Names {
            names: vec![
                "Ubuntu:20.04=2030-04-30".to_owned(),
                "Amazon Linux:2023=2029-06-30".to_owned(),
            ],
        })
    );
    for bad in [
        "Ubuntu 20.04=2030-04-30",
        "Ubuntu:=2030-04-30",
        ":20.04=2030-04-30",
        "Ubuntu:20.04=2026-02-30",
        "Ubuntu:20.04 = 2030-04-30",
        "Ubuntu:20.04:extra=2030-04-30",
    ] {
        assert!(
            !essential_eight_settings::SUPPORT_DATE_OVERRIDES.accepts(&SettingValue::Names {
                names: vec![bad.to_owned()],
            }),
            "expected override {bad:?} to be rejected"
        );
    }
    assert!(
        !essential_eight_settings::SUPPORT_DATE_OVERRIDES.accepts(&SettingValue::Names {
            names: vec![
                "Ubuntu:20.04=2030-04-30".to_owned(),
                "ubuntu:20.04=2031-04-30".to_owned(),
            ],
        }),
        "case-insensitive duplicate override keys must be rejected"
    );

    // release_currency_overrides (349-13)
    assert!(
        essential_eight_settings::RELEASE_CURRENCY_OVERRIDES.accepts(&SettingValue::Names {
            names: vec![
                "Ubuntu:22.04=previous".to_owned(),
                "Amazon Linux:2023=Latest".to_owned(),
            ],
        })
    );
    for bad in [
        "Ubuntu 22.04=older",
        "Ubuntu:=older",
        ":22.04=older",
        "Ubuntu:22.04=current",
        "Ubuntu:22.04 = older",
        "Ubuntu:22.04:extra=older",
    ] {
        assert!(
            !essential_eight_settings::RELEASE_CURRENCY_OVERRIDES.accepts(&SettingValue::Names {
                names: vec![bad.to_owned()],
            }),
            "expected currency override {bad:?} to be rejected"
        );
    }
    assert!(
        !essential_eight_settings::RELEASE_CURRENCY_OVERRIDES.accepts(&SettingValue::Names {
            names: vec![
                "Ubuntu:22.04=previous".to_owned(),
                "ubuntu:22.04=older".to_owned(),
            ],
        }),
        "case-insensitive duplicate currency override keys must be rejected"
    );

    // backup_min_retention_days (plan + vault lock) & s3_object_lock_min_retention_days: 1..=36500
    for param in [
        essential_eight_settings::PLAN_BACKUP_MIN_RETENTION_DAYS,
        essential_eight_settings::VAULT_LOCK_BACKUP_MIN_RETENTION_DAYS,
        essential_eight_settings::S3_OBJECT_LOCK_MIN_RETENTION_DAYS,
    ] {
        assert!(param.accepts(&SettingValue::Days { days: 1 }));
        assert!(param.accepts(&SettingValue::Days { days: 36_500 }));
        assert!(!param.accepts(&SettingValue::Days { days: 0 }));
        assert!(!param.accepts(&SettingValue::Days { days: 36_501 }));
    }

    // backup_max_job_age_days: 1..=30
    assert!(
        essential_eight_settings::BACKUP_MAX_JOB_AGE_DAYS.accepts(&SettingValue::Days { days: 1 })
    );
    assert!(
        essential_eight_settings::BACKUP_MAX_JOB_AGE_DAYS.accepts(&SettingValue::Days { days: 30 })
    );
    assert!(
        !essential_eight_settings::BACKUP_MAX_JOB_AGE_DAYS.accepts(&SettingValue::Days { days: 0 })
    );
    assert!(
        !essential_eight_settings::BACKUP_MAX_JOB_AGE_DAYS
            .accepts(&SettingValue::Days { days: 31 })
    );

    // restore_test_interval_days: >= 1 (no invented ceiling)
    assert!(
        essential_eight_settings::RESTORE_TEST_INTERVAL_DAYS
            .accepts(&SettingValue::Days { days: 1 })
    );
    assert!(
        essential_eight_settings::RESTORE_TEST_INTERVAL_DAYS
            .accepts(&SettingValue::Days { days: u16::MAX })
    );
    assert!(
        !essential_eight_settings::RESTORE_TEST_INTERVAL_DAYS
            .accepts(&SettingValue::Days { days: 0 })
    );

    // backup_resilience_mode: canonical hyphenated modes only (reject underscores)
    for good in [
        "cross-region",
        "CROSS-ACCOUNT",
        "Air-Gapped",
        "cross-region-or-account",
    ] {
        assert!(
            essential_eight_settings::BACKUP_RESILIENCE_MODE.accepts(&SettingValue::Label {
                label: good.to_owned(),
            }),
            "expected resilience mode {good} to be accepted"
        );
    }
    for bad in [
        "cross_region",
        "cross_account",
        "air_gapped",
        "cross_region_or_account",
        "same-region",
        " ",
    ] {
        assert!(
            !essential_eight_settings::BACKUP_RESILIENCE_MODE.accepts(&SettingValue::Label {
                label: bad.to_owned(),
            }),
            "expected resilience mode {bad:?} to be rejected"
        );
    }

    // backup_require_cmk: strict true/false
    for good in ["true", "FALSE", "True", "false"] {
        assert!(
            essential_eight_settings::BACKUP_REQUIRE_CMK.accepts(&SettingValue::Label {
                label: good.to_owned(),
            })
        );
    }
    for bad in ["maybe", "yes", "no", "1", "0", ""] {
        assert!(
            !essential_eight_settings::BACKUP_REQUIRE_CMK.accepts(&SettingValue::Label {
                label: bad.to_owned(),
            }),
            "expected bool label {bad:?} to be rejected"
        );
    }

    // cw_app_control_parameter: SSM parameter name or ARN (ARN scoped to its own Region)
    let cw_param_desc = essential_eight_settings::CW_APP_CONTROL_PARAMETER
        .description
        .to_ascii_lowercase();
    assert!(
        cw_param_desc.contains("region") && cw_param_desc.contains("plain"),
        "cw_app_control_parameter description must clarify ARN Region scope and plain names: {cw_param_desc}"
    );
    for good in [
        "/open-compliance/cw-agent-app-control",
        "AmazonCloudWatch-linux",
        "arn:aws:ssm:us-east-1:111122223333:parameter/open-compliance/cw-agent",
        "arn:aws-us-gov:ssm:us-gov-west-1:111122223333:parameter/cw-agent",
        "/l1/l2/l3/l4/l5/l6/l7/l8/l9/l10/l11/l12/l13/l14/l15",
    ] {
        assert!(
            essential_eight_settings::CW_APP_CONTROL_PARAMETER.accepts(&SettingValue::Label {
                label: good.to_owned(),
            }),
            "expected SSM parameter {good} to be accepted"
        );
    }
    for bad in [
        "",
        "   ",
        "aws-agent",
        "SSM-agent",
        "/aws/service/agent",
        "/ssm/agent",
        "a/b",
        "/a//b",
        "/a/b/",
        "/",
        "/l1/l2/l3/l4/l5/l6/l7/l8/l9/l10/l11/l12/l13/l14/l15/l16",
        "arn:aws:ssm:us-east-1:111122223333:parameter/aws/bad",
        "arn:aws:ssm:us-east-1:111122223333:parameter/ssm/bad",
        "arn:aws:ssm:us-east-1:123:parameter/good",
        "arn:aws:ssm:us-east-1:111122223333:parameter/",
    ] {
        assert!(
            !essential_eight_settings::CW_APP_CONTROL_PARAMETER.accepts(&SettingValue::Label {
                label: bad.to_owned(),
            }),
            "expected SSM parameter {bad:?} to be rejected"
        );
    }

    // cw_app_control_event_window_hours: positive whole hours (no leading zeros)
    for good in ["1", "24", "168"] {
        assert!(
            essential_eight_settings::CW_APP_CONTROL_EVENT_WINDOW_HOURS.accepts(
                &SettingValue::Label {
                    label: good.to_owned(),
                }
            )
        );
    }
    for bad in ["0", "-1", "01", "24h", "abc", ""] {
        assert!(
            !essential_eight_settings::CW_APP_CONTROL_EVENT_WINDOW_HOURS.accepts(
                &SettingValue::Label {
                    label: bad.to_owned(),
                }
            ),
            "expected hours label {bad:?} to be rejected"
        );
    }

    // s3_backup_buckets: S3 bucket naming rules (lowercase-only, ignore_case: false)
    let upper_bucket = SettingValue::Names {
        names: vec!["Bad-Bucket".to_owned()],
    };
    let normalized = essential_eight_settings::S3_BACKUP_BUCKETS.normalized(upper_bucket);
    assert!(
        !essential_eight_settings::S3_BACKUP_BUCKETS.accepts(&normalized),
        "uppercase bucket names must not be silently lowercased before validation"
    );
    assert!(
        essential_eight_settings::S3_BACKUP_BUCKETS.accepts(&SettingValue::Names {
            names: vec!["northwind-immutable-backups".to_owned(), "a.b-1".to_owned()],
        })
    );
    for bad in [
        "ab",
        "Bad-Bucket",
        "bad..bucket",
        "192.168.1.1",
        "-bad-bucket",
        "bad-bucket-",
        "bad_bucket",
        &"a".repeat(64),
    ] {
        assert!(
            !essential_eight_settings::S3_BACKUP_BUCKETS.accepts(&SettingValue::Names {
                names: vec![bad.to_owned()],
            }),
            "expected bucket name {bad:?} to be rejected"
        );
    }
}

#[test]
fn deploy_role_template_and_cli_script_include_backup_restore_reads_and_keep_opt_in_actions_out() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../..")
        .canonicalize()
        .expect("workspace root");
    let yaml_path = repo_root.join("deploy/aws/open-compliance-read-only-role.yaml");
    let script_path = repo_root.join("deploy/aws/create-read-only-role.sh");
    let yaml = std::fs::read_to_string(&yaml_path).expect("read CloudFormation template");
    let script = std::fs::read_to_string(&script_path).expect("read CLI setup script");

    for (label, content) in [("template", &yaml), ("script", &script)] {
        assert!(
            content.contains("SecurityAudit"),
            "{label} must attach SecurityAudit"
        );
        assert!(
            content.contains("backup:ListRestoreJobs"),
            "{label} must include backup:ListRestoreJobs"
        );
        for removed in [
            "backup:ListRestoreTestingPlans",
            "backup:ListRestoreTestingSelections",
        ] {
            assert!(
                !content.contains(removed),
                "{label} must drop unused action {removed} (Decision 7)"
            );
        }
        for opt_in in ["logs:FilterLogEvents", "ssm:GetParameter"] {
            assert!(
                !content.contains(opt_in),
                "{label} must keep opt-in action {opt_in} out of the default role (Decision #3)"
            );
        }
    }
}

#[test]
fn removed_essential_eight_env_vars_are_ignored_while_baseline_password_policy_env_vars_remain() {
    let base = || {
        HashMap::from([
            ("OPEN_COMPLIANCE_AWS_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", ACCOUNT),
            (
                "OPEN_COMPLIANCE_AWS_ROLE_ARN",
                "arn:aws:iam::111122223333:role/OpenComplianceReadOnly",
            ),
            ("OPEN_COMPLIANCE_AWS_EXTERNAL_ID", "3f0c9a7e5b2d4c18"),
        ])
    };
    let load = |map: &HashMap<&'static str, &'static str>| {
        Config::from_settings(|key| map.get(key).map(|v| (*v).to_owned()), false, true)
    };

    // Setting all 14 removed AWS Essential Eight env vars — even with formerly-rejected values —
    // must be ignored cleanly by Config::from_settings now that test settings live in Postgres.
    let mut with_removed = base();
    for (key, value) in [
        ("OPEN_COMPLIANCE_AWS_BACKUP_ADMIN_PRINCIPALS", "   "),
        ("OPEN_COMPLIANCE_AWS_APP_CONTROL_COMPLIANCE_TYPE", "   "),
        ("OPEN_COMPLIANCE_AWS_APP_CONTROL_ASSOCIATION", "   "),
        ("OPEN_COMPLIANCE_AWS_SUPPORTED_OS_VERSIONS", ":"),
        (
            "OPEN_COMPLIANCE_AWS_UNSUPPORTED_OS_VERSIONS",
            "ubuntu 20.04",
        ),
        ("OPEN_COMPLIANCE_AWS_BACKUP_MIN_RETENTION_DAYS", "0"),
        ("OPEN_COMPLIANCE_AWS_BACKUP_MAX_JOB_AGE_DAYS", "31"),
        ("OPEN_COMPLIANCE_AWS_RESTORE_TEST_INTERVAL_DAYS", "abc"),
        ("OPEN_COMPLIANCE_AWS_BACKUP_RESILIENCE_MODE", "same_region"),
        ("OPEN_COMPLIANCE_AWS_BACKUP_REQUIRE_CMK", "maybe"),
        ("OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_PARAMETER", "   "),
        ("OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_EVENT_WINDOW_HOURS", "0"),
        ("OPEN_COMPLIANCE_AWS_S3_BACKUP_BUCKETS", " , , "),
        ("OPEN_COMPLIANCE_AWS_S3_OBJECT_LOCK_MIN_RETENTION_DAYS", "0"),
    ] {
        with_removed.insert(key, value);
    }
    assert!(
        load(&with_removed).unwrap().is_some(),
        "removed Essential Eight env vars must no longer be parsed or fail startup"
    );

    // Non-E8 baseline password policy env vars remain active and validated.
    for (key, bad_value) in [
        ("OPEN_COMPLIANCE_AWS_PASSWORD_MINIMUM_LENGTH", "0"),
        ("OPEN_COMPLIANCE_AWS_PASSWORD_REUSE_PREVENTION", "0"),
        ("OPEN_COMPLIANCE_AWS_PASSWORD_MAX_AGE_DAYS", "0"),
    ] {
        let mut invalid = base();
        invalid.insert(key, bad_value);
        assert_eq!(
            load(&invalid).unwrap_err(),
            ConfigError::Invalid(key),
            "{key}={bad_value}"
        );
    }
}

#[test]
fn catalog_exports_match_essential_eight_rule_ids_and_all_array() {
    assert_eq!(rules::ALL.len(), 78);
    let v1_only = [
        rules::CATALOG_INSPECTOR_VULNERABILITY_SLA,
        rules::CATALOG_SSM_WINDOWS_FEATURE_INVENTORY,
        rules::CATALOG_SSM_OS_RELEASE_CURRENCY,
        rules::CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
        rules::CATALOG_ACCOUNT_SECURITY_CONTACT,
        rules::CATALOG_CLOUDTRAIL_LOG_PROTECTION,
        rules::CATALOG_CLOUDWATCH_LOG_GROUP_PROTECTION,
        rules::CATALOG_CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS,
        rules::CATALOG_GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
        rules::CATALOG_SECURITY_FINDINGS_TIMELY_TRIAGE,
    ];
    let parameterized = [
        rules::CATALOG_BACKUP_VAULT_ACCESS_CONTROLS,
        rules::CATALOG_INSPECTOR_SCANNING_COVERAGE,
        rules::CATALOG_SSM_APP_CONTROL_COMPLIANCE,
        rules::CATALOG_SSM_OS_VERSION_AND_EOL,
        rules::CATALOG_BACKUP_PLAN_COVERAGE_AND_JOBS,
        rules::CATALOG_BACKUP_RESTORE_TESTING,
        rules::CATALOG_BACKUP_VAULT_LOCK_IMMUTABILITY,
        rules::CATALOG_BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        rules::CATALOG_CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
        rules::CATALOG_S3_OBJECT_LOCK_COMPLIANCE,
    ];
    for exported in v1_only {
        assert!(
            rules::ALL.iter().any(|r| r.id == exported.rule.id),
            "{} must be registered in rules::ALL",
            exported.rule.id
        );
        assert!(exported.rule.version.ends_with("@1"));
        assert_eq!(exported.versions.len(), 1);
        assert!(!exported.how_to_fix.is_empty());
    }
    for exported in parameterized {
        assert!(
            rules::ALL.iter().any(|r| r.id == exported.rule.id),
            "{} must be registered in rules::ALL",
            exported.rule.id
        );
        assert!(
            exported.rule.version.ends_with("@2"),
            "{} must be @2",
            exported.rule.id
        );
        assert_eq!(
            exported.versions.len(),
            2,
            "{} must carry @2 and @1 versions",
            exported.rule.id
        );
        assert!(exported.versions[0].version.ends_with("@2"));
        assert!(exported.versions[1].version.ends_with("@1"));
        assert!(!exported.how_to_fix.is_empty());
        assert!(
            !exported.how_to_fix.contains("OPEN_COMPLIANCE_AWS_"),
            "{} how_to_fix must not reference removed env vars",
            exported.rule.id
        );
        for (field, text) in [
            ("checks", exported.versions[0].checks),
            ("passes_when", exported.versions[0].passes_when),
            ("fails_when", exported.versions[0].fails_when),
            ("insufficient_when", exported.versions[0].insufficient_when),
        ] {
            assert!(
                !text.contains("OPEN_COMPLIANCE_AWS_"),
                "{} @2 {field} must not reference removed env vars",
                exported.rule.id
            );
        }
    }

    assert_eq!(replayable_v1_rules().len(), 10);
    assert_eq!(rule_parameters().len(), 16);
    assert_eq!(replay_judges().len(), 16);
    for exported in parameterized {
        assert!(
            replayable_v1_rules()
                .iter()
                .any(|v1| v1.id == exported.rule.id && v1.version.ends_with("@1")),
            "missing @1 replayable identity for {}",
            exported.rule.id
        );
        assert!(
            rule_parameters()
                .iter()
                .any(|params| params.rule_id == exported.rule.id),
            "missing RuleParameters for {}",
            exported.rule.id
        );
        assert!(
            replay_judges()
                .iter()
                .any(|judge| judge.rule_id == exported.rule.id
                    && judge.rule_version == exported.rule.version),
            "missing Judge for {}@2",
            exported.rule.id
        );
    }

    let parameterized_v1 = [
        rules::CATALOG_SSM_OS_RELEASE_CURRENCY,
        rules::CATALOG_ACCOUNT_SECURITY_CONTACT,
        rules::CATALOG_CLOUDTRAIL_LOG_PROTECTION,
        rules::CATALOG_CLOUDWATCH_LOG_GROUP_PROTECTION,
        rules::CATALOG_CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS,
        rules::CATALOG_SECURITY_FINDINGS_TIMELY_TRIAGE,
    ];
    assert_eq!(
        parameterized.len() + parameterized_v1.len(),
        rule_parameters().len()
    );
    assert_eq!(
        parameterized.len() + parameterized_v1.len(),
        replay_judges().len()
    );
    for exported in parameterized_v1 {
        assert!(
            rule_parameters()
                .iter()
                .any(|params| params.rule_id == exported.rule.id),
            "missing RuleParameters for {}",
            exported.rule.id
        );
        assert!(
            replay_judges()
                .iter()
                .any(|judge| judge.rule_id == exported.rule.id
                    && judge.rule_version == exported.rule.version),
            "missing Judge for {}",
            exported.rule.version
        );
    }
}

// ---------------------------------------------------------------------------
// #1 aws-inspector-vulnerability-sla
// ---------------------------------------------------------------------------

#[tokio::test]
async fn inspector_sla_enforces_48h_14d_30d_windows_and_handles_paid_service_disabled() {
    let now = fixed_now();

    // Exact SLA boundaries pass: 48h critical, 14d public EC2/ECR/Lambda, 30d internal EC2,
    // plus fixAvailable=NO / NETWORK_REACHABILITY / SUPPRESSED ignored.
    let mut fake = healthy();
    fake.inspector_findings.insert(
        (US.to_owned(), None),
        page(vec![
            InspectorFinding {
                id: "crit-exact-48h".to_owned(),
                status: Some("ACTIVE".to_owned()),
                finding_type: Some("PACKAGE_VULNERABILITY".to_owned()),
                severity: Some("CRITICAL".to_owned()),
                exploit_available: Some("YES".to_owned()),
                fix_available: Some("YES".to_owned()),
                first_observed_at: Some(now - ChronoDuration::hours(48)),
                vendor_created_at: None,
                vendor_severity: None,
                vulnerability_id: Some("CVE-2026-1001".to_owned()),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                resource_id: Some(WIN_INSTANCE_ID.to_owned()),
            },
            InspectorFinding {
                id: "pub-exact-14d".to_owned(),
                status: Some("ACTIVE".to_owned()),
                finding_type: Some("CODE_VULNERABILITY".to_owned()),
                severity: Some("MEDIUM".to_owned()),
                exploit_available: Some("NO".to_owned()),
                fix_available: Some("PARTIAL".to_owned()),
                first_observed_at: Some(now - ChronoDuration::days(14)),
                vendor_created_at: None,
                vendor_severity: None,
                vulnerability_id: None,
                resource_type: Some("AWS_LAMBDA_FUNCTION".to_owned()),
                resource_id: Some("api-fn".to_owned()),
            },
            InspectorFinding {
                id: "int-exact-30d".to_owned(),
                status: Some("ACTIVE".to_owned()),
                finding_type: Some("PACKAGE_VULNERABILITY".to_owned()),
                severity: Some("HIGH".to_owned()),
                exploit_available: Some("NO".to_owned()),
                fix_available: Some("YES".to_owned()),
                first_observed_at: Some(now - ChronoDuration::days(30)),
                vendor_created_at: None,
                vendor_severity: None,
                vulnerability_id: None,
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                resource_id: Some(WIN_INSTANCE_ID.to_owned()),
            },
            InspectorFinding {
                id: "unfixable-old".to_owned(),
                status: Some("ACTIVE".to_owned()),
                finding_type: Some("PACKAGE_VULNERABILITY".to_owned()),
                severity: Some("CRITICAL".to_owned()),
                exploit_available: Some("YES".to_owned()),
                fix_available: Some("NO".to_owned()),
                first_observed_at: Some(now - ChronoDuration::days(120)),
                vendor_created_at: None,
                vendor_severity: None,
                vulnerability_id: None,
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                resource_id: Some(LINUX_INSTANCE_ID.to_owned()),
            },
            InspectorFinding {
                id: "reachability-ignored".to_owned(),
                status: Some("ACTIVE".to_owned()),
                finding_type: Some("NETWORK_REACHABILITY".to_owned()),
                severity: Some("CRITICAL".to_owned()),
                exploit_available: None,
                fix_available: None,
                first_observed_at: None,
                vendor_created_at: None,
                vendor_severity: None,
                vulnerability_id: None,
                resource_type: None,
                resource_id: None,
            },
        ]),
    );
    assert_eq!(
        settled(&fake, rules::INSPECTOR_VULNERABILITY_SLA).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Exploited non-critical finding > 48h fails.
    let mut exploited = healthy();
    exploited.inspector_findings.insert(
        (US.to_owned(), None),
        page(vec![InspectorFinding {
            id: "exploited-49h".to_owned(),
            status: Some("ACTIVE".to_owned()),
            finding_type: Some("PACKAGE_VULNERABILITY".to_owned()),
            severity: Some("MEDIUM".to_owned()),
            exploit_available: Some("YES".to_owned()),
            fix_available: Some("YES".to_owned()),
            first_observed_at: Some(now - ChronoDuration::hours(49)),
            vendor_created_at: None,
            vendor_severity: None,
            vulnerability_id: None,
            resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
            resource_id: Some(WIN_INSTANCE_ID.to_owned()),
        }]),
    );
    assert_eq!(
        settled(&exploited, rules::INSPECTOR_VULNERABILITY_SLA)
            .await
            .0,
        Outcome::Failed
    );

    // Non-critical public EC2 > 14d fails; non-critical internal EC2 > 30d fails.
    let mut pub_stale = healthy();
    pub_stale.inspector_findings.insert(
        (US.to_owned(), None),
        page(vec![InspectorFinding {
            id: "pub-15d".to_owned(),
            status: Some("ACTIVE".to_owned()),
            finding_type: Some("PACKAGE_VULNERABILITY".to_owned()),
            severity: Some("LOW".to_owned()),
            exploit_available: Some("NO".to_owned()),
            fix_available: Some("YES".to_owned()),
            first_observed_at: Some(now - ChronoDuration::days(15)),
            vendor_created_at: None,
            vendor_severity: None,
            vulnerability_id: None,
            resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
            resource_id: Some(LINUX_INSTANCE_ID.to_owned()),
        }]),
    );
    assert_eq!(
        settled(&pub_stale, rules::INSPECTOR_VULNERABILITY_SLA)
            .await
            .0,
        Outcome::Failed
    );

    let mut int_stale = healthy();
    int_stale.inspector_findings.insert(
        (US.to_owned(), None),
        page(vec![InspectorFinding {
            id: "int-31d".to_owned(),
            status: Some("ACTIVE".to_owned()),
            finding_type: Some("PACKAGE_VULNERABILITY".to_owned()),
            severity: Some("LOW".to_owned()),
            exploit_available: Some("NO".to_owned()),
            fix_available: Some("YES".to_owned()),
            first_observed_at: Some(now - ChronoDuration::days(31)),
            vendor_created_at: None,
            vendor_severity: None,
            vulnerability_id: None,
            resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
            resource_id: Some(WIN_INSTANCE_ID.to_owned()),
        }]),
    );
    assert_eq!(
        settled(&int_stale, rules::INSPECTOR_VULNERABILITY_SLA)
            .await
            .0,
        Outcome::Failed
    );

    // Inspector disabled (paid service) -> InsufficientEvidence (not Failed!).
    let mut disabled = healthy();
    disabled.inspector_account_status.insert(
        US.to_owned(),
        Ok(InspectorAccountStatus {
            account_status: Some("DISABLED".to_owned()),
            ec2_status: Some("DISABLED".to_owned()),
            ecr_status: Some("DISABLED".to_owned()),
            lambda_status: Some("DISABLED".to_owned()),
            lambda_code_status: Some("DISABLED".to_owned()),
        }),
    );
    assert_eq!(
        settled(&disabled, rules::INSPECTOR_VULNERABILITY_SLA).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );

    // UNTRIAGED severity or future observation timestamp -> InsufficientEvidence.
    let mut untriaged = healthy();
    untriaged.inspector_findings.insert(
        (US.to_owned(), None),
        page(vec![InspectorFinding {
            id: "untriaged-1".to_owned(),
            status: Some("ACTIVE".to_owned()),
            finding_type: Some("PACKAGE_VULNERABILITY".to_owned()),
            severity: Some("UNTRIAGED".to_owned()),
            exploit_available: Some("NO".to_owned()),
            fix_available: Some("YES".to_owned()),
            first_observed_at: Some(now - ChronoDuration::hours(1)),
            vendor_created_at: None,
            vendor_severity: None,
            vulnerability_id: None,
            resource_type: Some("AWS_ECR_CONTAINER_IMAGE".to_owned()),
            resource_id: Some("repo/api:v1".to_owned()),
        }]),
    );
    assert_eq!(
        settled(&untriaged, rules::INSPECTOR_VULNERABILITY_SLA)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    let mut future_ts = healthy();
    future_ts.inspector_findings.insert(
        (US.to_owned(), None),
        page(vec![InspectorFinding {
            id: "future-1".to_owned(),
            status: Some("ACTIVE".to_owned()),
            finding_type: Some("PACKAGE_VULNERABILITY".to_owned()),
            severity: Some("CRITICAL".to_owned()),
            exploit_available: Some("NO".to_owned()),
            fix_available: Some("YES".to_owned()),
            first_observed_at: Some(now + ChronoDuration::hours(2)),
            vendor_created_at: None,
            vendor_severity: None,
            vulnerability_id: None,
            resource_type: Some("AWS_ECR_CONTAINER_IMAGE".to_owned()),
            resource_id: Some("repo/api:v1".to_owned()),
        }]),
    );
    assert_eq!(
        settled(&future_ts, rules::INSPECTOR_VULNERABILITY_SLA)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    // Throttled ListFindings -> RateLimit gap.
    let mut throttled = healthy();
    throttled
        .inspector_findings
        .insert((US.to_owned(), None), Err(CallError::Throttled));
    assert_eq!(
        settled(&throttled, rules::INSPECTOR_VULNERABILITY_SLA).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );
}

// ---------------------------------------------------------------------------
// #2 aws-backup-vault-access-controls
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_vault_access_controls_checks_iam_effective_access_and_vault_denies() {
    // Non-approved IAM role has backup:* -> fails without explicit vault Deny.
    let mut fake = healthy();
    let backup_all_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"backup:*","Resource":"*"}]}"#;
    if let Some(Ok(p)) = fake.authorization.get_mut(&None) {
        p.items.push(Authorization::Role(principal(
            "developer",
            &[],
            vec![inline("backup-access", backup_all_policy)],
        )));
    }
    assert_eq!(
        settled(&fake, rules::BACKUP_VAULT_ACCESS_CONTROLS).await.0,
        Outcome::Failed
    );

    // Adding explicit vault Deny for all read/restore & modify/delete except approved admin passes.
    let deny_all = format!(
        r#"{{
          "Version": "2012-10-17",
          "Statement": [{{
            "Effect": "Deny",
            "Principal": "*",
            "Action": "backup:*",
            "Resource": "*",
            "Condition": {{
              "ArnNotEquals": {{
                "aws:PrincipalArn": "arn:aws:iam::{ACCOUNT}:user/priya"
              }}
            }}
          }}]
        }}"#
    );
    for region in [EU, US] {
        fake.backup_vault_access_policy.insert(
            (region.to_owned(), VAULT.to_owned()),
            Ok(Some(deny_all.clone())),
        );
    }
    assert_eq!(
        settled(&fake, rules::BACKUP_VAULT_ACCESS_CONTROLS).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Public vault access policy fails immediately.
    let mut public_vault = healthy();
    public_vault.backup_vault_access_policy.insert(
        (US.to_owned(), VAULT.to_owned()),
        Ok(Some(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"backup:StartRestoreJob","Resource":"*"}]}"#
                .to_owned(),
        )),
    );
    assert_eq!(
        settled(&public_vault, rules::BACKUP_VAULT_ACCESS_CONTROLS)
            .await
            .0,
        Outcome::Failed
    );

    // Zero vaults across all Regions -> InsufficientEvidence.
    let mut no_vaults = healthy();
    for region in [EU, US] {
        no_vaults
            .backup_vaults
            .insert((region.to_owned(), None), page(Vec::new()));
    }
    assert_eq!(
        settled(&no_vaults, rules::BACKUP_VAULT_ACCESS_CONTROLS)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    // Denied IAM authorization -> MissingPermission gap.
    let mut iam_denied = healthy();
    iam_denied.authorization = HashMap::from([(None, Err(CallError::Denied))]);
    assert_eq!(
        settled(&iam_denied, rules::BACKUP_VAULT_ACCESS_CONTROLS).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    // Cross-account ARN in approved list must NOT approve a same-named role in this account.
    let mut cross_acct_arn = healthy();
    if let Some(Ok(p)) = cross_acct_arn.authorization.get_mut(&None) {
        p.items.push(Authorization::Role(principal(
            "backup-admin",
            &[],
            vec![inline("backup-access", backup_all_policy)],
        )));
    }
    let priya_arn = format!("arn:aws:iam::{ACCOUNT}:user/priya");
    let wrong_account_settings = healthy_settings()
        .with_backup_admin_principals(&[&priya_arn, "arn:aws:iam::999988887777:role/backup-admin"]);
    assert_eq!(
        settled_with(
            &cross_acct_arn,
            rules::BACKUP_VAULT_ACCESS_CONTROLS,
            &wrong_account_settings
        )
        .await
        .0,
        Outcome::Failed
    );
    let gov_admin_arn = format!("arn:aws-us-gov:iam::{ACCOUNT}:role/service-role/backup-admin");
    let same_account_settings =
        healthy_settings().with_backup_admin_principals(&[&priya_arn, &gov_admin_arn]);
    assert_eq!(
        settled_with(
            &cross_acct_arn,
            rules::BACKUP_VAULT_ACCESS_CONTROLS,
            &same_account_settings
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
}

// ---------------------------------------------------------------------------
// #3 aws-inspector-scanning-coverage
// ---------------------------------------------------------------------------

#[tokio::test]
async fn inspector_scanning_coverage_checks_cadence_ecr_rescan_and_ec2_coverage() {
    let now = fixed_now();

    // Stale public EC2 scan (>24h) fails; stale internal EC2 scan (>14d) fails.
    let mut stale_public = healthy();
    stale_public.inspector_coverage.insert(
        (US.to_owned(), None),
        page(vec![
            InspectorCoveredResource {
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("ACTIVE".to_owned()),
                status_reason: Some("SUCCESSFUL".to_owned()),
                last_scanned_at: Some(now - ChronoDuration::hours(25)),
            },
            InspectorCoveredResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("ACTIVE".to_owned()),
                status_reason: Some("SUCCESSFUL".to_owned()),
                last_scanned_at: Some(now - ChronoDuration::days(1)),
            },
        ]),
    );
    assert_eq!(
        settled(&stale_public, rules::INSPECTOR_SCANNING_COVERAGE)
            .await
            .0,
        Outcome::Failed
    );

    let mut stale_internal = healthy();
    stale_internal.inspector_coverage.insert(
        (US.to_owned(), None),
        page(vec![
            InspectorCoveredResource {
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("ACTIVE".to_owned()),
                status_reason: Some("SUCCESSFUL".to_owned()),
                last_scanned_at: Some(now - ChronoDuration::hours(2)),
            },
            InspectorCoveredResource {
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("ACTIVE".to_owned()),
                status_reason: Some("SUCCESSFUL".to_owned()),
                last_scanned_at: Some(now - ChronoDuration::days(15)),
            },
        ]),
    );
    assert_eq!(
        settled(&stale_internal, rules::INSPECTOR_SCANNING_COVERAGE)
            .await
            .0,
        Outcome::Failed
    );

    // Uncovered running EC2 fails.
    let mut uncovered = healthy();
    uncovered
        .inspector_coverage
        .insert((US.to_owned(), None), page(Vec::new()));
    assert_eq!(
        settled(&uncovered, rules::INSPECTOR_SCANNING_COVERAGE)
            .await
            .0,
        Outcome::Failed
    );

    // Inspector disabled (paid service) -> InsufficientEvidence.
    let mut disabled = healthy();
    disabled.inspector_account_status.insert(
        EU.to_owned(),
        Ok(InspectorAccountStatus {
            account_status: Some("DISABLED".to_owned()),
            ec2_status: None,
            ecr_status: None,
            lambda_status: None,
            lambda_code_status: None,
        }),
    );
    assert_eq!(
        settled(&disabled, rules::INSPECTOR_SCANNING_COVERAGE).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );

    // Undocumented ECR rescanDuration value -> InsufficientEvidence (never silently Passed).
    let mut unknown_rescan = healthy();
    unknown_rescan.inspector_configuration.insert(
        US.to_owned(),
        Ok(InspectorConfiguration {
            ecr_rescan_duration: Some("FUTURE_UNKNOWN_MODE".to_owned()),
            ec2_scan_mode: Some("EC2_HYBRID".to_owned()),
            ec2_scan_mode_status: Some("SUCCESS".to_owned()),
        }),
    );
    assert_eq!(
        settled(&unknown_rescan, rules::INSPECTOR_SCANNING_COVERAGE)
            .await
            .0,
        Outcome::InsufficientEvidence
    );
}

// ---------------------------------------------------------------------------
// #4 aws-ssm-windows-feature-inventory
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ssm_windows_feature_inventory_detects_ps2_ie11_dotnet35_and_unenrolled_hosts() {
    // .NET Framework 3.5 installed fails (ISM-1655).
    let mut dotnet = healthy();
    dotnet.inventory_entries.insert(
        (
            US.to_owned(),
            WIN_INSTANCE_ID.to_owned(),
            "AWS:WindowsRole".to_owned(),
            None,
        ),
        page(vec![entry(&[("Name", "NetFx3"), ("Installed", "True")])]),
    );
    assert_eq!(
        settled(&dotnet, rules::SSM_WINDOWS_FEATURE_INVENTORY)
            .await
            .0,
        Outcome::Failed
    );

    // Internet Explorer 11 in AWS:Application fails (ISM-1654).
    let mut ie11 = healthy();
    ie11.inventory_entries.insert(
        (
            US.to_owned(),
            WIN_INSTANCE_ID.to_owned(),
            "AWS:Application".to_owned(),
            None,
        ),
        page(vec![entry(&[("Name", "Internet Explorer 11")])]),
    );
    assert_eq!(
        settled(&ie11, rules::SSM_WINDOWS_FEATURE_INVENTORY).await.0,
        Outcome::Failed
    );

    // Running Windows EC2 not enrolled in SSM -> InsufficientEvidence.
    let mut unenrolled = healthy();
    unenrolled.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![ManagedInstance {
            id: LINUX_INSTANCE_ID.to_owned(),
            platform_type: Some("Linux".to_owned()),
            platform_name: Some("Amazon Linux".to_owned()),
            platform_version: Some("2023".to_owned()),
            ping_status: Some("Online".to_owned()),
        }]),
    );
    assert_eq!(
        settled(&unenrolled, rules::SSM_WINDOWS_FEATURE_INVENTORY)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    // Empty inventory on online Windows host -> InsufficientEvidence.
    let mut empty_inv = healthy();
    empty_inv.inventory_entries.insert(
        (
            US.to_owned(),
            WIN_INSTANCE_ID.to_owned(),
            "AWS:WindowsRole".to_owned(),
            None,
        ),
        page(Vec::new()),
    );
    empty_inv.inventory_entries.insert(
        (
            US.to_owned(),
            WIN_INSTANCE_ID.to_owned(),
            "AWS:Application".to_owned(),
            None,
        ),
        page(Vec::new()),
    );
    assert_eq!(
        settled(&empty_inv, rules::SSM_WINDOWS_FEATURE_INVENTORY)
            .await
            .0,
        Outcome::InsufficientEvidence
    );
}

// ---------------------------------------------------------------------------
// #5 aws-ssm-app-control-compliance
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ssm_app_control_compliance_verifies_association_and_per_server_items() {
    // Missing compliance item for one online server fails.
    let mut missing_item = healthy();
    missing_item.compliance_items.insert(
        (US.to_owned(), APP_CONTROL_COMPLIANCE.to_owned(), None),
        page(vec![SsmComplianceItem {
            compliance_type: APP_CONTROL_COMPLIANCE.to_owned(),
            resource_id: LINUX_INSTANCE_ID.to_owned(),
            id: None,
            status: Some("COMPLIANT".to_owned()),
        }]),
    );
    assert_eq!(
        settled(&missing_item, rules::SSM_APP_CONTROL_COMPLIANCE)
            .await
            .0,
        Outcome::Failed
    );

    // Failed association overview fails.
    let mut failed_assoc = healthy();
    failed_assoc.describe_ssm_association.insert(
        (US.to_owned(), "assoc-app-control".to_owned()),
        Ok(SsmAssociation {
            id: "assoc-app-control".to_owned(),
            name: APP_CONTROL_ASSOC.to_owned(),
            overview_status: Some("Failed".to_owned()),
        }),
    );
    assert_eq!(
        settled(&failed_assoc, rules::SSM_APP_CONTROL_COMPLIANCE)
            .await
            .0,
        Outcome::Failed
    );

    // ConnectionLost instance -> InsufficientEvidence.
    let mut offline = healthy();
    offline.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("Amazon Linux".to_owned()),
                platform_version: Some("2023".to_owned()),
                ping_status: Some("ConnectionLost".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2022 Standard".to_owned()),
                platform_version: Some("10.0.20348".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
        ]),
    );
    assert_eq!(
        settled(&offline, rules::SSM_APP_CONTROL_COMPLIANCE).await.0,
        Outcome::InsufficientEvidence
    );
}

// ---------------------------------------------------------------------------
// #6 aws-ssm-os-version-and-eol
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ssm_os_version_and_eol_uses_lifecycle_catalog_overrides_and_provenance() {
    // Unmapped OS absent from the shipped lifecycle catalog -> InsufficientEvidence (never Pass).
    let mut unknown_os = healthy();
    unknown_os.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("CustomLinux".to_owned()),
                platform_version: Some("1.0".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2022 Standard".to_owned()),
                platform_version: Some("10.0.20348".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
        ]),
    );
    let (unknown_eval, _) = evaluated_with(
        &unknown_os,
        rules::SSM_OS_VERSION_AND_EOL,
        &healthy_settings(),
    )
    .await;
    assert_eq!(unknown_eval.outcome, Outcome::InsufficientEvidence);
    let unknown_text = details(&unknown_eval);
    assert!(
        unknown_text.contains("support_date_overrides") && unknown_text.contains("Settings"),
        "unmapped OS must point to support_date_overrides on Settings page: {unknown_text}"
    );

    // Extra whitespace / mixed case normalizes cleanly and passes via shipped lifecycle catalog.
    let mut messy_case = healthy();
    messy_case.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("  AMAZON   Linux ".to_owned()),
                platform_version: Some(" 2023 ".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2022 Standard".to_owned()),
                platform_version: Some("10.0.20348".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
        ]),
    );
    let (messy_eval, _) = evaluated_with(
        &messy_case,
        rules::SSM_OS_VERSION_AND_EOL,
        &healthy_settings(),
    )
    .await;
    assert_eq!(messy_eval.outcome, Outcome::Passed);
    let messy_text = details(&messy_eval);
    assert!(
        messy_text.contains("lifecycle catalog")
            && messy_text.contains("aws-ssm-amazon-linux-2023"),
        "passing observation must include catalog provenance: {messy_text}"
    );

    // Date-boundary test on shipped Ubuntu 22.04 entry (EOS 2027-05-31):
    // run_date < eos -> Passed, run_date == eos -> Passed, run_date > eos -> Failed.
    let mut ubuntu_2204 = healthy();
    ubuntu_2204.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("Ubuntu".to_owned()),
                platform_version: Some("22.04".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2022 Standard".to_owned()),
                platform_version: Some("10.0.20348".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
        ]),
    );
    for (year, month, day, expected) in [
        (2027, 5, 30, Outcome::Passed),
        (2027, 5, 31, Outcome::Passed),
        (2027, 6, 1, Outcome::Failed),
    ] {
        ubuntu_2204.now_utc = Utc.with_ymd_and_hms(year, month, day, 12, 0, 0).unwrap();
        let (eval, finished_at) = evaluated_with(
            &ubuntu_2204,
            rules::SSM_OS_VERSION_AND_EOL,
            &healthy_settings(),
        )
        .await;
        assert_eq!(
            eval.outcome, expected,
            "Ubuntu 22.04 on {year}-{month:02}-{day:02}"
        );
        let text = details(&eval);
        assert!(
            text.contains("aws-ssm-ubuntu-22-04"),
            "observation must record catalog entry provenance: {text}"
        );
        let check = collect::result(
            ACCOUNT,
            &regions(),
            rules::SSM_OS_VERSION_AND_EOL,
            eval,
            ubuntu_2204.now_utc,
            finished_at,
        );
        let verified = replayed(
            serde_json::to_value(&check).unwrap(),
            rules::SSM_OS_VERSION_AND_EOL.check_prefix,
        )
        .unwrap();
        assert_eq!(verified.outcome, expected);
    }

    // Workspace override extending an EOL OS (Ubuntu 20.04, shipped EOS 2025-05-29).
    let mut ubuntu_2004 = healthy();
    ubuntu_2004.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("Ubuntu".to_owned()),
                platform_version: Some("20.04".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2022 Standard".to_owned()),
                platform_version: Some("10.0.20348".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
        ]),
    );
    assert_eq!(
        settled(&ubuntu_2004, rules::SSM_OS_VERSION_AND_EOL).await.0,
        Outcome::Failed
    );
    let extended = healthy_settings().with_support_date_overrides(&["Ubuntu:20.04=2028-01-01"]);
    let (ext_eval, ext_finished) =
        evaluated_with(&ubuntu_2004, rules::SSM_OS_VERSION_AND_EOL, &extended).await;
    assert_eq!(ext_eval.outcome, Outcome::Passed);
    let ext_text = details(&ext_eval);
    assert!(
        ext_text.contains("workspace override") && ext_text.contains("support_date_overrides"),
        "override provenance must be recorded: {ext_text}"
    );
    let ext_check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SSM_OS_VERSION_AND_EOL,
        ext_eval,
        ubuntu_2004.now_utc,
        ext_finished,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&ext_check).unwrap(),
            rules::SSM_OS_VERSION_AND_EOL.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Passed
    );

    // Workspace override tightening a supported OS (Amazon Linux 2023, shipped EOS 2029-06-30).
    let tightened =
        healthy_settings().with_support_date_overrides(&["Amazon Linux:2023=2026-01-01"]);
    let (tight_eval, tight_finished) =
        evaluated_with(&healthy(), rules::SSM_OS_VERSION_AND_EOL, &tightened).await;
    assert_eq!(tight_eval.outcome, Outcome::Failed);
    let tight_text = details(&tight_eval);
    assert!(
        tight_text.contains("workspace override") && tight_text.contains("support_date_overrides"),
        "tightened override provenance must be recorded: {tight_text}"
    );
    let tight_check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SSM_OS_VERSION_AND_EOL,
        tight_eval,
        fixed_now(),
        tight_finished,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&tight_check).unwrap(),
            rules::SSM_OS_VERSION_AND_EOL.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Failed
    );

    // Platform with no published end-of-support date (macOS 15) -> InsufficientEvidence (never
    // Passed); alongside an EOL server -> Failed; with a workspace override -> Passed.
    let mut macos_host = healthy();
    macos_host.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("MacOS".to_owned()),
                platform_name: Some("macOS".to_owned()),
                platform_version: Some("15.2".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2022 Standard".to_owned()),
                platform_version: Some("10.0.20348".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
        ]),
    );
    let (mac_eval, mac_finished) = evaluated_with(
        &macos_host,
        rules::SSM_OS_VERSION_AND_EOL,
        &healthy_settings(),
    )
    .await;
    assert_eq!(mac_eval.outcome, Outcome::InsufficientEvidence);
    let mac_text = details(&mac_eval);
    assert!(
        mac_text.contains("aws-ssm-macos-15")
            && mac_text.contains("support_date_overrides")
            && mac_text.contains("Settings"),
        "no-published-end-date observation must cite catalog entry and override setting: {mac_text}"
    );
    let mac_check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SSM_OS_VERSION_AND_EOL,
        mac_eval,
        macos_host.now_utc,
        mac_finished,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&mac_check).unwrap(),
            rules::SSM_OS_VERSION_AND_EOL.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::InsufficientEvidence
    );

    // macOS 15 + workspace override -> Passed.
    let mac_override = healthy_settings().with_support_date_overrides(&["macOS:15=2028-01-01"]);
    assert_eq!(
        settled_with(&macos_host, rules::SSM_OS_VERSION_AND_EOL, &mac_override).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // macOS 15 alongside an EOL Ubuntu 20.04 server -> Failed (fail precedes insufficient).
    macos_host.managed_instances.insert(
        (EU.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("Ubuntu".to_owned()),
                platform_version: Some("20.04".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2022 Standard".to_owned()),
                platform_version: Some("10.0.20348".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
        ]),
    );
    assert_eq!(
        settled(&macos_host, rules::SSM_OS_VERSION_AND_EOL).await.0,
        Outcome::Failed
    );
}

#[tokio::test]
async fn ssm_os_release_currency_judges_ism_1407_apart_from_ism_1501() {
    // 1. N-2 vendor-supported OS (Ubuntu 22.04 EOS 2027-05-31, Windows Server 2019 EOS 2029-01-09)
    //    PASSES ISM-1501 (aws-ssm-os-version-and-eol@2) while FAILING ISM-1407
    //    (aws-ssm-os-release-currency@1) on 2026-12-08.
    let mut n_minus_2 = healthy();
    n_minus_2.now_utc = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    n_minus_2.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("Ubuntu".to_owned()),
                platform_version: Some("22.04".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2019 Datacenter".to_owned()),
                platform_version: Some("10.0.17763".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
        ]),
    );
    let defaults = EssentialEightSettings::defaults();
    let (eol_eval, eol_finished) =
        evaluated_with(&n_minus_2, rules::SSM_OS_VERSION_AND_EOL, &defaults).await;
    assert_eq!(eol_eval.outcome, Outcome::Passed);
    let eol_check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SSM_OS_VERSION_AND_EOL,
        eol_eval,
        n_minus_2.now_utc,
        eol_finished,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&eol_check).unwrap(),
            rules::SSM_OS_VERSION_AND_EOL.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Passed
    );

    let (curr_eval, curr_finished) =
        evaluated_with(&n_minus_2, rules::SSM_OS_RELEASE_CURRENCY, &defaults).await;
    assert_eq!(curr_eval.outcome, Outcome::Failed);
    let curr_text = details(&curr_eval);
    assert!(
        curr_text.contains("aws-ssm-ubuntu-22-04")
            && curr_text.contains("older")
            && curr_text.contains("N / N-1"),
        "ISM-1407 failure must explain catalog provenance and N / N-1 status: {curr_text}"
    );
    let curr_check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SSM_OS_RELEASE_CURRENCY,
        curr_eval,
        n_minus_2.now_utc,
        curr_finished,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&curr_check).unwrap(),
            rules::SSM_OS_RELEASE_CURRENCY.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Failed
    );

    // 2. Workspace release_currency_overrides override the catalog and replay cleanly.
    let overridden = defaults.clone().with_release_currency_overrides(&[
        "Ubuntu:22.04=previous",
        "Microsoft Windows Server 2019 Datacenter:10.0.17763=previous",
    ]);
    let (ovr_eval, ovr_finished) =
        evaluated_with(&n_minus_2, rules::SSM_OS_RELEASE_CURRENCY, &overridden).await;
    assert_eq!(ovr_eval.outcome, Outcome::Passed);
    assert!(
        details(&ovr_eval).contains("release_currency_overrides"),
        "override provenance must be recorded"
    );
    let ovr_check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SSM_OS_RELEASE_CURRENCY,
        ovr_eval,
        n_minus_2.now_utc,
        ovr_finished,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&ovr_check).unwrap(),
            rules::SSM_OS_RELEASE_CURRENCY.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Passed
    );
    // Tampering release_currency_overrides back to older on a Passed bundle must fail replay.
    let mut tampered_ovr = serde_json::to_value(&ovr_check).unwrap();
    tampered_ovr["settings"][0]["value"]["names"] = serde_json::json!([
        "Ubuntu:22.04=older",
        "Microsoft Windows Server 2019 Datacenter:10.0.17763=previous"
    ]);
    assert!(
        replayed(tampered_ovr, rules::SSM_OS_RELEASE_CURRENCY.check_prefix).is_err(),
        "tampering release_currency_overrides on a Passed bundle must fail replay"
    );

    // 3. Rolling OS without discrete N / N-1 release tracks (Bottlerocket) -> InsufficientEvidence.
    let mut rolling = healthy();
    rolling.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("Bottlerocket OS".to_owned()),
                platform_version: Some("1.25.0".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2022 Standard".to_owned()),
                platform_version: Some("10.0.20348".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
        ]),
    );
    let (roll_eval, _) = evaluated_with(&rolling, rules::SSM_OS_RELEASE_CURRENCY, &defaults).await;
    assert_eq!(roll_eval.outcome, Outcome::InsufficientEvidence);
    assert!(details(&roll_eval).contains("release_currency_overrides"));

    // 4. Tightening override on healthy N / N-1 fleet fails ISM-1407 without affecting ISM-1501,
    //    while explicit State::None (confirmed empty overrides) uses the shipped catalog and passes.
    let no_ovr = defaults.clone().with_no_release_currency_overrides();
    let (none_eval, none_finished) =
        evaluated_with(&healthy(), rules::SSM_OS_RELEASE_CURRENCY, &no_ovr).await;
    assert_eq!(none_eval.outcome, Outcome::Passed);
    let none_check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SSM_OS_RELEASE_CURRENCY,
        none_eval,
        healthy().now_utc,
        none_finished,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&none_check).unwrap(),
            rules::SSM_OS_RELEASE_CURRENCY.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Passed
    );

    let tightened = defaults.with_release_currency_overrides(&["Amazon Linux:2023=older"]);
    let (tight_eval, _) =
        evaluated_with(&healthy(), rules::SSM_OS_RELEASE_CURRENCY, &tightened).await;
    assert_eq!(tight_eval.outcome, Outcome::Failed);
}

// ---------------------------------------------------------------------------
// #7 aws-backup-plan-coverage-and-jobs
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_plan_coverage_and_jobs_checks_retention_selections_and_job_recency() {
    let now = fixed_now();

    // Indefinite retention (None / -1) passes.
    let mut indefinite = healthy();
    indefinite.backup_plans.insert(
        (US.to_owned(), BACKUP_PLAN_ID.to_owned()),
        Ok(BackupPlan {
            id: BACKUP_PLAN_ID.to_owned(),
            name: "indefinite-plan".to_owned(),
            rules: vec![BackupPlanRule {
                name: "forever".to_owned(),
                target_vault: VAULT.to_owned(),
                delete_after_days: None,
                copy_destinations: vec![copy_destination_for(US)],
            }],
        }),
    );
    assert_eq!(
        settled(&indefinite, rules::BACKUP_PLAN_COVERAGE_AND_JOBS).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Latest finished job FAILED -> Failed.
    let mut failed_job = healthy();
    failed_job.backup_jobs.insert(
        (US.to_owned(), None),
        page(vec![BackupJob {
            resource_arn: PROTECTED_EBS_ARN.to_owned(),
            state: Some("FAILED".to_owned()),
            completion_date: Some(now - ChronoDuration::hours(3)),
            creation_date: Some(now - ChronoDuration::hours(4)),
        }]),
    );
    assert_eq!(
        settled(&failed_job, rules::BACKUP_PLAN_COVERAGE_AND_JOBS)
            .await
            .0,
        Outcome::Failed
    );

    // Latest COMPLETED job older than configured max age (7d) -> Failed.
    let mut stale_job = healthy();
    stale_job.backup_jobs.insert(
        (US.to_owned(), None),
        page(vec![BackupJob {
            resource_arn: PROTECTED_EBS_ARN.to_owned(),
            state: Some("COMPLETED".to_owned()),
            completion_date: Some(now - ChronoDuration::days(8)),
            creation_date: Some(now - ChronoDuration::days(8)),
        }]),
    );
    assert_eq!(
        settled(&stale_job, rules::BACKUP_PLAN_COVERAGE_AND_JOBS)
            .await
            .0,
        Outcome::Failed
    );

    // Tag-based selection without explicit ARN match -> InsufficientEvidence.
    let mut tag_sel = healthy();
    tag_sel.backup_selections.insert(
        (
            US.to_owned(),
            BACKUP_PLAN_ID.to_owned(),
            BACKUP_SELECTION_ID.to_owned(),
        ),
        Ok(BackupSelection {
            id: BACKUP_SELECTION_ID.to_owned(),
            resources: Vec::new(),
            not_resources: Vec::new(),
            uses_tags_or_conditions: true,
        }),
    );
    assert_eq!(
        settled(&tag_sel, rules::BACKUP_PLAN_COVERAGE_AND_JOBS)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    // Active plans with zero protected resources across all Regions -> InsufficientEvidence.
    let mut no_protected = healthy();
    for region in [EU, US] {
        no_protected
            .protected_resources
            .insert((region.to_owned(), None), page(Vec::new()));
    }
    assert_eq!(
        settled(&no_protected, rules::BACKUP_PLAN_COVERAGE_AND_JOBS)
            .await
            .0,
        Outcome::InsufficientEvidence
    );
}

// ---------------------------------------------------------------------------
// #8 aws-backup-restore-testing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_restore_testing_checks_interval_validation_and_in_progress_states() {
    let now = fixed_now();

    // Restore job older than interval leaves protected type untested -> Failed.
    let mut stale = healthy();
    stale.restore_jobs.insert(
        (US.to_owned(), None),
        page(vec![RestoreJob {
            id: "old-restore".to_owned(),
            resource_type: Some("EBS".to_owned()),
            status: Some("COMPLETED".to_owned()),
            validation_status: Some("SUCCESSFUL".to_owned()),
            creation_date: Some(now - ChronoDuration::days(35)),
            completion_date: Some(now - ChronoDuration::days(35)),
        }]),
    );
    assert_eq!(
        settled(&stale, rules::BACKUP_RESTORE_TESTING).await.0,
        Outcome::Failed
    );

    // Only a RUNNING / VALIDATING restore job within interval -> InsufficientEvidence.
    let mut running = healthy();
    running.restore_jobs.insert(
        (US.to_owned(), None),
        page(vec![RestoreJob {
            id: "active-restore".to_owned(),
            resource_type: Some("EBS".to_owned()),
            status: Some("RUNNING".to_owned()),
            validation_status: Some("VALIDATING".to_owned()),
            creation_date: Some(now - ChronoDuration::hours(2)),
            completion_date: None,
        }]),
    );
    assert_eq!(
        settled(&running, rules::BACKUP_RESTORE_TESTING).await.0,
        Outcome::InsufficientEvidence
    );

    // Zero protected resources across all Regions -> InsufficientEvidence.
    let mut no_protected = healthy();
    for region in [EU, US] {
        no_protected
            .protected_resources
            .insert((region.to_owned(), None), page(Vec::new()));
    }
    assert_eq!(
        settled(&no_protected, rules::BACKUP_RESTORE_TESTING)
            .await
            .0,
        Outcome::InsufficientEvidence
    );
}

// ---------------------------------------------------------------------------
// #9 aws-backup-vault-lock-immutability
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_vault_lock_immutability_enforces_compliance_expiry_and_air_gapped_vaults() {
    let now = fixed_now();

    // AVAILABLE logically air-gapped vault returns InsufficientEvidence when
    // backup_min_retention_days is unset, and passes once configured.
    let mut air_gapped = healthy();
    air_gapped.backup_vault_details.insert(
        (US.to_owned(), VAULT.to_owned()),
        Ok(BackupVaultDetails {
            name: VAULT.to_owned(),
            vault_type: Some("LOGICALLY_AIR_GAPPED_BACKUP_VAULT".to_owned()),
            vault_state: Some("AVAILABLE".to_owned()),
            locked: None,
            lock_date: None,
            min_retention_days: Some(30),
            encryption_key_arn: Some(KMS_KEY_ARN.to_owned()),
            encryption_key_type: Some("CUSTOMER_MANAGED_KMS_KEY".to_owned()),
        }),
    );
    let (unset_lock_eval, _) = evaluated_with(
        &air_gapped,
        rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
        &EssentialEightSettings::defaults(),
    )
    .await;
    assert_eq!(unset_lock_eval.outcome, Outcome::InsufficientEvidence);
    let unset_lock_text = details(&unset_lock_eval);
    assert!(
        unset_lock_text.contains("backup_min_retention_days")
            && unset_lock_text.contains("Settings"),
        "unset vault lock retention must name parameter and Settings page: {unset_lock_text}"
    );
    assert_eq!(
        settled(&air_gapped, rules::BACKUP_VAULT_LOCK_IMMUTABILITY).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Compliance lock still inside changeable grace period (lock_date > now) -> Failed even when
    // backup_min_retention_days is unset.
    let mut grace = healthy();
    grace.backup_vault_details.insert(
        (US.to_owned(), VAULT.to_owned()),
        Ok(BackupVaultDetails {
            name: VAULT.to_owned(),
            vault_type: Some("BACKUP_VAULT".to_owned()),
            vault_state: Some("AVAILABLE".to_owned()),
            locked: Some(true),
            lock_date: Some(now + ChronoDuration::days(2)),
            min_retention_days: Some(30),
            encryption_key_arn: Some(KMS_KEY_ARN.to_owned()),
            encryption_key_type: Some("CUSTOMER_MANAGED_KMS_KEY".to_owned()),
        }),
    );
    assert_eq!(
        settled(&grace, rules::BACKUP_VAULT_LOCK_IMMUTABILITY)
            .await
            .0,
        Outcome::Failed
    );
    assert_eq!(
        settled_with(
            &grace,
            rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
            &EssentialEightSettings::defaults()
        )
        .await
        .0,
        Outcome::Failed
    );

    // Unlocked vault -> Failed even when backup_min_retention_days is unset.
    let mut unlocked = healthy();
    unlocked.backup_vault_details.insert(
        (US.to_owned(), VAULT.to_owned()),
        Ok(BackupVaultDetails {
            name: VAULT.to_owned(),
            vault_type: Some("BACKUP_VAULT".to_owned()),
            vault_state: Some("AVAILABLE".to_owned()),
            locked: Some(false),
            lock_date: None,
            min_retention_days: None,
            encryption_key_arn: Some(KMS_KEY_ARN.to_owned()),
            encryption_key_type: Some("CUSTOMER_MANAGED_KMS_KEY".to_owned()),
        }),
    );
    assert_eq!(
        settled(&unlocked, rules::BACKUP_VAULT_LOCK_IMMUTABILITY)
            .await
            .0,
        Outcome::Failed
    );
    assert_eq!(
        settled_with(
            &unlocked,
            rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
            &EssentialEightSettings::defaults()
        )
        .await
        .0,
        Outcome::Failed
    );

    // Zero backup vaults -> InsufficientEvidence.
    let mut empty = healthy();
    for region in [EU, US] {
        empty
            .backup_vaults
            .insert((region.to_owned(), None), page(Vec::new()));
    }
    assert_eq!(
        settled(&empty, rules::BACKUP_VAULT_LOCK_IMMUTABILITY)
            .await
            .0,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn backup_vault_lock_fails_compliance_vault_without_min_retention_and_replays() {
    let now = fixed_now();
    let mut no_min_vault = healthy();
    no_min_vault.backup_vault_details.insert(
        (US.to_owned(), VAULT.to_owned()),
        Ok(BackupVaultDetails {
            name: VAULT.to_owned(),
            vault_type: Some("BACKUP_VAULT".to_owned()),
            vault_state: Some("AVAILABLE".to_owned()),
            locked: Some(true),
            lock_date: Some(now - ChronoDuration::days(15)),
            min_retention_days: None,
            encryption_key_arn: Some(KMS_KEY_ARN.to_owned()),
            encryption_key_type: Some("CUSTOMER_MANAGED_KMS_KEY".to_owned()),
        }),
    );

    // When backup_min_retention_days is configured, a Compliance-mode vault lock with no
    // MinRetentionDays enforces no minimum and must FAIL (not InsufficientEvidence), and offline
    // replay must reproduce Failed while rejecting tampering to insufficient_evidence or passed.
    let configured = healthy_settings();
    let (fail_eval, fail_finished) = evaluated_with(
        &no_min_vault,
        rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
        &configured,
    )
    .await;
    assert_eq!(fail_eval.outcome, Outcome::Failed);
    let fail_text = details(&fail_eval).to_ascii_lowercase();
    assert!(
        fail_text.contains("no minimum retention"),
        "missing MinRetentionDays failure must state the vault lock enforces no minimum retention: {fail_text}"
    );
    let region_list = regions();
    let fail_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &region_list,
        rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
        fail_eval,
        no_min_vault.now_utc,
        fail_finished,
    );
    let fail_record = serde_json::to_value(&fail_check).unwrap();
    let fail_replayed = replayed(
        fail_record.clone(),
        rules::BACKUP_VAULT_LOCK_IMMUTABILITY.check_prefix,
    )
    .unwrap();
    assert_eq!(fail_replayed.outcome, Outcome::Failed);
    for forged in ["insufficient_evidence", "passed"] {
        let mut tampered = fail_record.clone();
        tampered["outcome"] = serde_json::json!(forged);
        assert!(
            replayed(tampered, rules::BACKUP_VAULT_LOCK_IMMUTABILITY.check_prefix).is_err(),
            "offline judge must reject tampering outcome to {forged}"
        );
    }

    // When backup_min_retention_days is unset, the same Compliance-mode vault returns
    // InsufficientEvidence naming backup_min_retention_days and the Settings page, and replays.
    let (unset_eval, unset_finished) = evaluated_with(
        &no_min_vault,
        rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
        &EssentialEightSettings::defaults(),
    )
    .await;
    assert_eq!(unset_eval.outcome, Outcome::InsufficientEvidence);
    let unset_text = details(&unset_eval);
    assert!(
        unset_text.contains("backup_min_retention_days") && unset_text.contains("Settings"),
        "unset backup_min_retention_days must name parameter and Settings page: {unset_text}"
    );
    let unset_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &region_list,
        rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
        unset_eval,
        no_min_vault.now_utc,
        unset_finished,
    );
    let unset_replayed = replayed(
        serde_json::to_value(&unset_check).unwrap(),
        rules::BACKUP_VAULT_LOCK_IMMUTABILITY.check_prefix,
    )
    .unwrap();
    assert_eq!(unset_replayed.outcome, Outcome::InsufficientEvidence);
}

// ---------------------------------------------------------------------------
// #10 aws-backup-vault-security-and-resilience
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_vault_security_and_resilience_checks_encryption_cmk_and_resilience_modes() {
    // Unencrypted recovery point fails EVEN WHEN backup_resilience_mode is unset!
    let mut unencrypted = healthy();
    unencrypted.recovery_points.insert(
        (US.to_owned(), VAULT.to_owned(), None),
        page(vec![RecoveryPoint {
            id: "rp-plain".to_owned(),
            resource_type: Some("EBS".to_owned()),
            encrypted: false,
        }]),
    );
    assert_eq!(
        settled_with(
            &unencrypted,
            rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            &EssentialEightSettings::defaults()
        )
        .await
        .0,
        Outcome::Failed
    );

    // Unset backup_require_cmk returns InsufficientEvidence even when backup_resilience_mode is
    // set, naming backup_require_cmk and Settings (no invented false default), and replays.
    let mode_only = EssentialEightSettings::defaults().with_backup_resilience_mode("cross-region");
    let healthy_fake = healthy();
    let (unset_cmk_eval, unset_cmk_finished) = evaluated_with(
        &healthy_fake,
        rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        &mode_only,
    )
    .await;
    assert_eq!(unset_cmk_eval.outcome, Outcome::InsufficientEvidence);
    let unset_cmk_text = details(&unset_cmk_eval);
    assert!(
        unset_cmk_text.contains("backup_require_cmk") && unset_cmk_text.contains("Settings"),
        "unset backup_require_cmk must name parameter and Settings page: {unset_cmk_text}"
    );
    let unset_cmk_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        unset_cmk_eval,
        healthy_fake.now_utc,
        unset_cmk_finished,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&unset_cmk_check).unwrap(),
            rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::InsufficientEvidence
    );

    // AWS-owned KMS key fails when backup_require_cmk == true and passes when explicitly false.
    let mut aws_key = healthy();
    aws_key.backup_vault_details.insert(
        (US.to_owned(), VAULT.to_owned()),
        Ok(BackupVaultDetails {
            name: VAULT.to_owned(),
            vault_type: Some("BACKUP_VAULT".to_owned()),
            vault_state: Some("AVAILABLE".to_owned()),
            locked: Some(true),
            lock_date: Some(fixed_now() - ChronoDuration::days(10)),
            min_retention_days: Some(30),
            encryption_key_arn: Some(KMS_KEY_ARN.to_owned()),
            encryption_key_type: Some("AWS_OWNED_KMS_KEY".to_owned()),
        }),
    );
    assert_eq!(
        settled(&aws_key, rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE)
            .await
            .0,
        Outcome::Failed
    );
    assert_eq!(
        settled_with(
            &aws_key,
            rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            &healthy_settings().with_backup_require_cmk(false)
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // CrossAccount mode fails on same-account cross-Region copy and passes on cross-account copy.
    let cross_acct_settings = healthy_settings().with_backup_resilience_mode("cross-account");
    let mut cross_acct = healthy();
    assert_eq!(
        settled_with(
            &cross_acct,
            rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            &cross_acct_settings
        )
        .await
        .0,
        Outcome::Failed
    );
    for region in [EU, US] {
        cross_acct.backup_plans.insert(
            (region.to_owned(), BACKUP_PLAN_ID.to_owned()),
            Ok(BackupPlan {
                id: BACKUP_PLAN_ID.to_owned(),
                name: "cross-account-plan".to_owned(),
                rules: vec![BackupPlanRule {
                    name: "copy-to-dr-account".to_owned(),
                    target_vault: VAULT.to_owned(),
                    delete_after_days: Some(90),
                    copy_destinations: vec![format!(
                        "arn:aws:backup:{region}:999988887777:backup-vault:dr-vault"
                    )],
                }],
            }),
        );
    }
    assert_eq!(
        settled_with(
            &cross_acct,
            rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            &cross_acct_settings
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Cross-Region air-gapped vault copy satisfies AirGapped mode (keyed by (region, vault)).
    let air_gapped_settings = healthy_settings().with_backup_resilience_mode("air-gapped");
    let mut air_copy = healthy();
    air_copy.backup_vaults.insert(
        (EU.to_owned(), None),
        page(vec![VAULT.to_owned(), "eu-airgap".to_owned()]),
    );
    air_copy.recovery_points.insert(
        (EU.to_owned(), "eu-airgap".to_owned(), None),
        page(Vec::new()),
    );
    air_copy.backup_vault_details.insert(
        (EU.to_owned(), "eu-airgap".to_owned()),
        Ok(BackupVaultDetails {
            name: "eu-airgap".to_owned(),
            vault_type: Some("LOGICALLY_AIR_GAPPED_BACKUP_VAULT".to_owned()),
            vault_state: Some("AVAILABLE".to_owned()),
            locked: None,
            lock_date: None,
            min_retention_days: Some(30),
            encryption_key_arn: Some(KMS_KEY_ARN.to_owned()),
            encryption_key_type: Some("CUSTOMER_MANAGED_KMS_KEY".to_owned()),
        }),
    );
    for region in [EU, US] {
        air_copy.backup_plans.insert(
            (region.to_owned(), BACKUP_PLAN_ID.to_owned()),
            Ok(BackupPlan {
                id: BACKUP_PLAN_ID.to_owned(),
                name: "airgap-plan".to_owned(),
                rules: vec![BackupPlanRule {
                    name: "copy-to-eu-airgap".to_owned(),
                    target_vault: VAULT.to_owned(),
                    delete_after_days: Some(90),
                    copy_destinations: vec![format!(
                        "arn:aws:backup:{EU}:{ACCOUNT}:backup-vault:eu-airgap"
                    )],
                }],
            }),
        );
    }
    assert_eq!(
        settled_with(
            &air_copy,
            rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            &air_gapped_settings
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Vaults exist but zero backup plans across all Regions -> InsufficientEvidence.
    let mut no_plans = healthy();
    for region in [EU, US] {
        no_plans
            .backup_plan_ids
            .insert((region.to_owned(), None), page(Vec::new()));
    }
    assert_eq!(
        settled(&no_plans, rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE)
            .await
            .0,
        Outcome::InsufficientEvidence
    );
}

// ---------------------------------------------------------------------------
// #11 aws-cloudwatch-app-control-event-logging
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cloudwatch_app_control_logging_checks_channels_retention_and_opt_in_permissions() {
    // Dropping INFORMATION (allowed) events fails ISM-1660.
    let mut blocked_only = healthy();
    blocked_only.ssm_parameters.insert(
        (US.to_owned(), CW_AGENT_PARAM.to_owned()),
        Ok(Some(
            r#"{
              "logs": {
                "logs_collected": {
                  "windows_events": {
                    "collect_list": [{
                      "event_name": "Microsoft-Windows-CodeIntegrity/Operational",
                      "event_levels": ["WARNING", "ERROR"],
                      "log_group_name": "/aws/essential-eight/app-control"
                    }]
                  }
                }
              }
            }"#
            .to_owned(),
        )),
    );
    assert_eq!(
        settled(&blocked_only, rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING)
            .await
            .0,
        Outcome::Failed
    );

    // Log group with no retention fails.
    let mut no_retention = healthy();
    no_retention.log_groups.insert(
        (US.to_owned(), None),
        page(vec![LogGroup {
            name: CW_LOG_GROUP.to_owned(),
            arn: Some(format!(
                "arn:aws:logs:{US}:{ACCOUNT}:log-group:{CW_LOG_GROUP}:*"
            )),
            retention_days: None,
            deletion_protection_enabled: Some(true),
            kms_key_id: Some(KMS_KEY_ARN.to_owned()),
        }]),
    );
    assert_eq!(
        settled(&no_retention, rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING)
            .await
            .0,
        Outcome::Failed
    );

    // Opt-in ssm:GetParameter denied -> InsufficientEvidence (MissingPermission).
    let mut no_ssm_param = healthy();
    no_ssm_param.ssm_parameters.insert(
        (US.to_owned(), CW_AGENT_PARAM.to_owned()),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled(&no_ssm_param, rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    // Opt-in logs:FilterLogEvents denied -> InsufficientEvidence (MissingPermission).
    let mut no_filter = healthy();
    no_filter.has_log_events.insert(
        (US.to_owned(), CW_LOG_GROUP.to_owned(), None),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled(&no_filter, rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    // Unset event recency window -> InsufficientEvidence naming the setting and Settings page,
    // while real failures (e.g., missing retention) still fail.
    let no_window_settings =
        EssentialEightSettings::defaults().with_cw_app_control_parameter(CW_AGENT_PARAM);
    let (no_window_eval, _) = evaluated_with(
        &healthy(),
        rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
        &no_window_settings,
    )
    .await;
    assert_eq!(no_window_eval.outcome, Outcome::InsufficientEvidence);
    let no_window_text = details(&no_window_eval);
    assert!(
        no_window_text.contains("cw_app_control_event_window_hours")
            && no_window_text.contains("Settings"),
        "unset event window must name parameter and Settings page: {no_window_text}"
    );
    assert_eq!(
        settled_with(
            &no_retention,
            rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
            &no_window_settings
        )
        .await
        .0,
        Outcome::Failed
    );
}

// ---------------------------------------------------------------------------
// #12 aws-s3-object-lock-compliance
// ---------------------------------------------------------------------------

#[tokio::test]
async fn s3_object_lock_compliance_checks_mode_retention_and_missing_bucket() {
    // Years-based COMPLIANCE retention returns InsufficientEvidence when
    // s3_object_lock_min_retention_days is unset, and passes once configured.
    let mut years_ok = healthy();
    years_ok.s3_object_lock.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3ObjectLockRead::Configured(S3ObjectLock {
            enabled: Some("Enabled".to_owned()),
            mode: Some("COMPLIANCE".to_owned()),
            days: None,
            years: Some(1),
        })),
    );
    let no_min_settings =
        EssentialEightSettings::defaults().with_s3_backup_buckets(&[BACKUP_BUCKET]);
    let (no_min_eval, no_min_finished) = evaluated_with(
        &years_ok,
        rules::S3_OBJECT_LOCK_COMPLIANCE,
        &no_min_settings,
    )
    .await;
    assert_eq!(no_min_eval.outcome, Outcome::InsufficientEvidence);
    let no_min_text = details(&no_min_eval);
    assert!(
        no_min_text.contains("s3_object_lock_min_retention_days")
            && no_min_text.contains("Settings"),
        "unset S3 min retention must name parameter and Settings page: {no_min_text}"
    );
    let no_min_check = collect::recorded(
        "northwind",
        ACCOUNT,
        &regions(),
        rules::S3_OBJECT_LOCK_COMPLIANCE,
        no_min_eval,
        years_ok.now_utc,
        no_min_finished,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&no_min_check).unwrap(),
            rules::S3_OBJECT_LOCK_COMPLIANCE.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        settled(&years_ok, rules::S3_OBJECT_LOCK_COMPLIANCE).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // NotConfigured -> Failed even when s3_object_lock_min_retention_days is unset.
    let mut not_configured = healthy();
    not_configured.s3_object_lock.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3ObjectLockRead::NotConfigured),
    );
    assert_eq!(
        settled(&not_configured, rules::S3_OBJECT_LOCK_COMPLIANCE)
            .await
            .0,
        Outcome::Failed
    );
    assert_eq!(
        settled_with(
            &not_configured,
            rules::S3_OBJECT_LOCK_COMPLIANCE,
            &no_min_settings
        )
        .await
        .0,
        Outcome::Failed
    );

    // Retention shorter than configured minimum -> Failed.
    let mut short_ret = healthy();
    short_ret.s3_object_lock.insert(
        BACKUP_BUCKET.to_owned(),
        Ok(S3ObjectLockRead::Configured(S3ObjectLock {
            enabled: Some("Enabled".to_owned()),
            mode: Some("COMPLIANCE".to_owned()),
            days: Some(14),
            years: None,
        })),
    );
    assert_eq!(
        settled(&short_ret, rules::S3_OBJECT_LOCK_COMPLIANCE)
            .await
            .0,
        Outcome::Failed
    );

    // Bucket absent from ListBuckets -> InsufficientEvidence.
    let mut missing_bucket = healthy();
    missing_bucket.s3_buckets.insert(None, page(Vec::new()));
    assert_eq!(
        settled(&missing_bucket, rules::S3_OBJECT_LOCK_COMPLIANCE)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    // Denied GetBucketObjectLockConfiguration -> MissingPermission.
    let mut denied_lock = healthy();
    denied_lock
        .s3_object_lock
        .insert(BACKUP_BUCKET.to_owned(), Err(CallError::Denied));
    assert_eq!(
        settled(&denied_lock, rules::S3_OBJECT_LOCK_COMPLIANCE).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
}

// ---------------------------------------------------------------------------
// #13 aws-unsupported-online-service-runtimes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unsupported_online_service_runtimes_evaluates_security_hub_controls() {
    // ARCHIVED or SUPPRESSED failed findings do not fail the check.
    let mut archived_suppressed = healthy();
    archived_suppressed.security_hub_runtime_findings.insert(
        (US.to_owned(), None),
        page(vec![
            SecurityHubRuntimeFinding {
                control_id: "EKS.2".to_owned(),
                compliance_status: Some("FAILED".to_owned()),
                workflow_status: Some("NEW".to_owned()),
                record_state: Some("ARCHIVED".to_owned()),
                resource_id: Some("old-cluster".to_owned()),
            },
            SecurityHubRuntimeFinding {
                control_id: "EKS.9".to_owned(),
                compliance_status: Some("FAILED".to_owned()),
                workflow_status: Some("SUPPRESSED".to_owned()),
                record_state: Some("ACTIVE".to_owned()),
                resource_id: Some("waived-cluster".to_owned()),
            },
        ]),
    );
    assert_eq!(
        settled(
            &archived_suppressed,
            rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Active EKS.9 FAILED -> Failed.
    let mut eks_failed = healthy();
    eks_failed.security_hub_runtime_findings.insert(
        (US.to_owned(), None),
        page(vec![SecurityHubRuntimeFinding {
            control_id: "EKS.9".to_owned(),
            compliance_status: Some("FAILED".to_owned()),
            workflow_status: Some("NEW".to_owned()),
            record_state: Some("ACTIVE".to_owned()),
            resource_id: Some("prod-eks".to_owned()),
        }]),
    );
    assert_eq!(
        settled(&eks_failed, rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES)
            .await
            .0,
        Outcome::Failed
    );

    // Security Hub disabled (paid service) -> InsufficientEvidence.
    let mut hub_off = healthy();
    hub_off.hub.insert(US.to_owned(), Ok(false));
    assert_eq!(
        settled(&hub_off, rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );

    // No ready standard -> InsufficientEvidence.
    let mut no_std = healthy();
    no_std
        .standards
        .insert((US.to_owned(), None), page(vec![StandardStatus::NotReady]));
    assert_eq!(
        settled(&no_std, rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );

    // Finding with NOT_AVAILABLE -> InsufficientEvidence.
    let mut not_avail = healthy();
    not_avail.security_hub_runtime_findings.insert(
        (US.to_owned(), None),
        page(vec![SecurityHubRuntimeFinding {
            control_id: "Lambda.2".to_owned(),
            compliance_status: Some("NOT_AVAILABLE".to_owned()),
            workflow_status: Some("NEW".to_owned()),
            record_state: Some("ACTIVE".to_owned()),
            resource_id: Some("pending-fn".to_owned()),
        }]),
    );
    assert_eq!(
        settled(&not_avail, rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES)
            .await
            .0,
        Outcome::InsufficientEvidence
    );
}

// ---------------------------------------------------------------------------
// P1 regression tests (281-3, 281-4) and P2/P3 tests (281-10, 281-12, 281-13)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p1_281_3_ssm_app_control_association_mode_does_not_pass_on_unrelated_association() {
    let mut fake = healthy();
    let settings =
        EssentialEightSettings::defaults().with_app_control_association("app-control-wdac");

    for region in [EU, US] {
        fake.ssm_associations.insert(
            (region.to_owned(), None),
            page(vec![
                SsmAssociation {
                    id: "assoc-wdac".to_owned(),
                    name: "app-control-wdac".to_owned(),
                    overview_status: Some("Success".to_owned()),
                },
                SsmAssociation {
                    id: "assoc-inventory".to_owned(),
                    name: "AWS-GatherSoftwareInventory".to_owned(),
                    overview_status: Some("Success".to_owned()),
                },
            ]),
        );
        fake.describe_ssm_association.insert(
            (region.to_owned(), "assoc-wdac".to_owned()),
            Ok(SsmAssociation {
                id: "assoc-wdac".to_owned(),
                name: "app-control-wdac".to_owned(),
                overview_status: Some("Success".to_owned()),
            }),
        );
    }
    fake.compliance_items.insert(
        (EU.to_owned(), "Association".to_owned(), None),
        page(vec![
            SsmComplianceItem {
                compliance_type: "Association".to_owned(),
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                id: Some("assoc-wdac".to_owned()),
                status: Some("COMPLIANT".to_owned()),
            },
            SsmComplianceItem {
                compliance_type: "Association".to_owned(),
                resource_id: WIN_INSTANCE_ID.to_owned(),
                id: Some("assoc-wdac".to_owned()),
                status: Some("COMPLIANT".to_owned()),
            },
        ]),
    );
    // In US, WIN_INSTANCE_ID only has a COMPLIANT Association item from an unrelated
    // association (AWS-GatherSoftwareInventory), not app-control-wdac.
    fake.compliance_items.insert(
        (US.to_owned(), "Association".to_owned(), None),
        page(vec![
            SsmComplianceItem {
                compliance_type: "Association".to_owned(),
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                id: Some("assoc-wdac".to_owned()),
                status: Some("COMPLIANT".to_owned()),
            },
            SsmComplianceItem {
                compliance_type: "Association".to_owned(),
                resource_id: WIN_INSTANCE_ID.to_owned(),
                id: Some("assoc-inventory".to_owned()),
                status: Some("COMPLIANT".to_owned()),
            },
        ]),
    );
    assert_eq!(
        settled_with(&fake, rules::SSM_APP_CONTROL_COMPLIANCE, &settings)
            .await
            .0,
        Outcome::Failed,
        "unrelated compliant Association item must not pass app-control-wdac (281-3)"
    );

    // An Association compliance item missing AssociationId yields InsufficientEvidence, never Pass.
    fake.compliance_items.insert(
        (US.to_owned(), "Association".to_owned(), None),
        page(vec![
            SsmComplianceItem {
                compliance_type: "Association".to_owned(),
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                id: Some("assoc-wdac".to_owned()),
                status: Some("COMPLIANT".to_owned()),
            },
            SsmComplianceItem {
                compliance_type: "Association".to_owned(),
                resource_id: WIN_INSTANCE_ID.to_owned(),
                id: None,
                status: Some("COMPLIANT".to_owned()),
            },
        ]),
    );
    assert_eq!(
        settled_with(&fake, rules::SSM_APP_CONTROL_COMPLIANCE, &settings)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    // Explicit compliance_type="Association" without app_control_association yields
    // InsufficientEvidence naming app_control_association and the Settings page.
    let assoc_type_only =
        EssentialEightSettings::defaults().with_app_control_compliance_type("Association");
    let (assoc_eval, _) =
        evaluated_with(&fake, rules::SSM_APP_CONTROL_COMPLIANCE, &assoc_type_only).await;
    assert_eq!(assoc_eval.outcome, Outcome::InsufficientEvidence);
    let assoc_text = details(&assoc_eval);
    assert!(
        assoc_text.contains("app_control_association") && assoc_text.contains("Settings"),
        "Association without app_control_association must name parameter and Settings page: {assoc_text}"
    );
}

#[tokio::test]
async fn p1_281_3_ssm_app_control_association_mode_ignores_unrelated_non_compliant_association() {
    let mut fake = healthy();
    let settings =
        EssentialEightSettings::defaults().with_app_control_association("app-control-wdac");

    for region in [EU, US] {
        fake.ssm_associations.insert(
            (region.to_owned(), None),
            page(vec![
                SsmAssociation {
                    id: "assoc-wdac".to_owned(),
                    name: "app-control-wdac".to_owned(),
                    overview_status: Some("Success".to_owned()),
                },
                SsmAssociation {
                    id: "assoc-agent-update".to_owned(),
                    name: "AWS-UpdateSSMAgent".to_owned(),
                    overview_status: Some("Failed".to_owned()),
                },
            ]),
        );
        fake.describe_ssm_association.insert(
            (region.to_owned(), "assoc-wdac".to_owned()),
            Ok(SsmAssociation {
                id: "assoc-wdac".to_owned(),
                name: "app-control-wdac".to_owned(),
                overview_status: Some("Success".to_owned()),
            }),
        );
    }
    fake.compliance_items.insert(
        (EU.to_owned(), "Association".to_owned(), None),
        page(vec![
            SsmComplianceItem {
                compliance_type: "Association".to_owned(),
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                id: Some("assoc-wdac".to_owned()),
                status: Some("COMPLIANT".to_owned()),
            },
            SsmComplianceItem {
                compliance_type: "Association".to_owned(),
                resource_id: WIN_INSTANCE_ID.to_owned(),
                id: Some("assoc-wdac".to_owned()),
                status: Some("COMPLIANT".to_owned()),
            },
        ]),
    );
    // In US, app-control-wdac is COMPLIANT on both servers while an unrelated association
    // (AWS-UpdateSSMAgent) reports NON_COMPLIANT on WIN_INSTANCE_ID.
    fake.compliance_items.insert(
        (US.to_owned(), "Association".to_owned(), None),
        page(vec![
            SsmComplianceItem {
                compliance_type: "Association".to_owned(),
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                id: Some("assoc-wdac".to_owned()),
                status: Some("COMPLIANT".to_owned()),
            },
            SsmComplianceItem {
                compliance_type: "Association".to_owned(),
                resource_id: WIN_INSTANCE_ID.to_owned(),
                id: Some("assoc-wdac".to_owned()),
                status: Some("COMPLIANT".to_owned()),
            },
            SsmComplianceItem {
                compliance_type: "Association".to_owned(),
                resource_id: WIN_INSTANCE_ID.to_owned(),
                id: Some("assoc-agent-update".to_owned()),
                status: Some("NON_COMPLIANT".to_owned()),
            },
        ]),
    );
    assert_eq!(
        settled_with(&fake, rules::SSM_APP_CONTROL_COMPLIANCE, &settings).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new()),
        "unrelated non-compliant Association item must not fail app-control-wdac (281-3)"
    );
}

#[tokio::test]
async fn p1_281_4_unsupported_online_service_runtimes_does_not_pass_without_control_enablement() {
    let mut fake = healthy();
    fake.hub.insert(US.to_owned(), Ok(true));
    // Region has a Ready standard (e.g. CIS AWS Foundations Benchmark) that does not enable
    // Lambda.2, EKS.2, or EKS.9, so GetFindings returns empty.
    fake.standards
        .insert((US.to_owned(), None), page(vec![StandardStatus::Ready]));
    fake.security_hub_runtime_controls
        .insert(US.to_owned(), Ok(Vec::new()));
    fake.security_hub_runtime_findings
        .insert((US.to_owned(), None), page(Vec::new()));

    assert_eq!(
        settled(&fake, rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        ),
        "must not pass on zero findings without proving Lambda.2, EKS.2, and EKS.9 are enabled (281-4)"
    );

    // FSBP enabled with EKS.9 disabled and zero findings -> still InsufficientEvidence.
    let mut partial = healthy();
    partial.security_hub_runtime_controls.insert(
        US.to_owned(),
        Ok(vec![
            SecurityHubControlStatus {
                control_id: "Lambda.2".to_owned(),
                status: Some("ENABLED".to_owned()),
                update_status: Some("READY".to_owned()),
            },
            SecurityHubControlStatus {
                control_id: "EKS.2".to_owned(),
                status: Some("ENABLED".to_owned()),
                update_status: Some("READY".to_owned()),
            },
            SecurityHubControlStatus {
                control_id: "EKS.9".to_owned(),
                status: Some("DISABLED".to_owned()),
                update_status: Some("READY".to_owned()),
            },
        ]),
    );
    partial
        .security_hub_runtime_findings
        .insert((US.to_owned(), None), page(Vec::new()));
    assert_eq!(
        settled(&partial, rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );

    // Real active FAILED finding still fails even if another runtime control is disabled.
    partial.security_hub_runtime_findings.insert(
        (US.to_owned(), None),
        page(vec![SecurityHubRuntimeFinding {
            control_id: "Lambda.2".to_owned(),
            compliance_status: Some("FAILED".to_owned()),
            workflow_status: Some("NEW".to_owned()),
            record_state: Some("ACTIVE".to_owned()),
            resource_id: Some("eol-python-fn".to_owned()),
        }]),
    );
    assert_eq!(
        settled(&partial, rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES)
            .await
            .0,
        Outcome::Failed
    );

    // All three controls enabled + zero active findings (no Lambda/EKS resources) passes.
    let mut all_enabled_empty = healthy();
    all_enabled_empty
        .security_hub_runtime_findings
        .insert((US.to_owned(), None), page(Vec::new()));
    assert_eq!(
        settled(
            &all_enabled_empty,
            rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Denied BatchGetSecurityControls -> MissingPermission gap.
    let mut denied_controls = healthy();
    denied_controls
        .security_hub_runtime_controls
        .insert(US.to_owned(), Err(CallError::Denied));
    assert_eq!(
        settled(&denied_controls, rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
}

#[tokio::test]
async fn p2_281_10_cloudwatch_filter_log_events_paginates_and_checks_manage_agent_status() {
    // First FilterLogEvents page returns empty events with nextToken; second page finds an event -> Passed.
    let mut paged = healthy();
    paged.has_log_events.insert(
        (US.to_owned(), CW_LOG_GROUP.to_owned(), None),
        Ok(LogEventsPage {
            has_events: false,
            next: Some("tok-2".to_owned()),
        }),
    );
    paged.has_log_events.insert(
        (
            US.to_owned(),
            CW_LOG_GROUP.to_owned(),
            Some("tok-2".to_owned()),
        ),
        Ok(LogEventsPage {
            has_events: true,
            next: Some("tok-3".to_owned()),
        }),
    );
    assert_eq!(
        settled(&paged, rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Repeated nextToken stops via loop guard -> InsufficientEvidence (SourceUnavailable).
    let mut looping = healthy();
    looping.has_log_events.insert(
        (US.to_owned(), CW_LOG_GROUP.to_owned(), None),
        Ok(LogEventsPage {
            has_events: false,
            next: Some("tok-loop".to_owned()),
        }),
    );
    looping.has_log_events.insert(
        (
            US.to_owned(),
            CW_LOG_GROUP.to_owned(),
            Some("tok-loop".to_owned()),
        ),
        Ok(LogEventsPage {
            has_events: false,
            next: Some("tok-loop".to_owned()),
        }),
    );
    assert_eq!(
        settled(&looping, rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );

    // AmazonCloudWatch-ManageAgent association stuck in Pending or missing status -> InsufficientEvidence.
    for status in [Some("Pending".to_owned()), None] {
        let mut pending = healthy();
        pending.ssm_associations.insert(
            (US.to_owned(), None),
            page(vec![
                SsmAssociation {
                    id: "assoc-app-control".to_owned(),
                    name: APP_CONTROL_ASSOC.to_owned(),
                    overview_status: Some("Success".to_owned()),
                },
                SsmAssociation {
                    id: "assoc-cw-agent".to_owned(),
                    name: "AmazonCloudWatch-ManageAgent".to_owned(),
                    overview_status: status,
                },
            ]),
        );
        assert_eq!(
            settled(&pending, rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Complete,
                Vec::new()
            )
        );
    }
}

#[tokio::test]
async fn p2_281_12_ssm_tests_exclude_stopped_ec2_instances_but_flag_offline_running_and_hybrid() {
    // Stopped Windows EC2 instance lingering in SSM with ConnectionLost (and EOL OS) is excluded
    // from all 3 SSM tests.
    let mut stopped_ec2 = healthy();
    stopped_ec2.ec2_instances.insert(
        (US.to_owned(), None),
        page(vec![
            Ec2Instance {
                id: LINUX_INSTANCE_ID.to_owned(),
                running: true,
                public_ip: true,
                private_ips: vec!["10.0.1.10".to_owned()],
                is_windows: false,
            },
            Ec2Instance {
                id: WIN_INSTANCE_ID.to_owned(),
                running: true,
                public_ip: false,
                private_ips: vec!["10.0.1.20".to_owned()],
                is_windows: true,
            },
            Ec2Instance {
                id: "i-0stoppedwin000001".to_owned(),
                running: false,
                public_ip: false,
                private_ips: vec!["10.0.1.30".to_owned()],
                is_windows: true,
            },
        ]),
    );
    stopped_ec2.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("Amazon Linux".to_owned()),
                platform_version: Some("2023".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2022 Standard".to_owned()),
                platform_version: Some("10.0.20348".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: "i-0stoppedwin000001".to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2012 R2 Standard".to_owned()),
                platform_version: Some("6.3.9600".to_owned()),
                ping_status: Some("ConnectionLost".to_owned()),
            },
        ]),
    );
    for rule in [
        rules::SSM_WINDOWS_FEATURE_INVENTORY,
        rules::SSM_APP_CONTROL_COMPLIANCE,
        rules::SSM_OS_VERSION_AND_EOL,
    ] {
        assert_eq!(
            settled(&stopped_ec2, rule).await,
            (Outcome::Passed, CoverageState::Complete, Vec::new()),
            "stopped EC2 instance must be excluded from {}",
            rule.id
        );
    }

    // Running EC2 instance with ConnectionLost is still flagged across all 3 SSM tests.
    let mut offline_running = healthy();
    offline_running.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("Amazon Linux".to_owned()),
                platform_version: Some("2023".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2022 Standard".to_owned()),
                platform_version: Some("10.0.20348".to_owned()),
                ping_status: Some("ConnectionLost".to_owned()),
            },
        ]),
    );
    for rule in [
        rules::SSM_WINDOWS_FEATURE_INVENTORY,
        rules::SSM_APP_CONTROL_COMPLIANCE,
        rules::SSM_OS_VERSION_AND_EOL,
    ] {
        assert_eq!(
            settled(&offline_running, rule).await.0,
            Outcome::InsufficientEvidence,
            "offline running EC2 instance must still be flagged in {}",
            rule.id
        );
    }

    // Offline non-EC2 hybrid (mi-*) node is still flagged across all 3 SSM tests.
    let mut offline_hybrid = healthy();
    offline_hybrid.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("Amazon Linux".to_owned()),
                platform_version: Some("2023".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: WIN_INSTANCE_ID.to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2022 Standard".to_owned()),
                platform_version: Some("10.0.20348".to_owned()),
                ping_status: Some("Online".to_owned()),
            },
            ManagedInstance {
                id: "mi-0123456789abcdef0".to_owned(),
                platform_type: Some("Windows".to_owned()),
                platform_name: Some("Microsoft Windows Server 2022 Standard".to_owned()),
                platform_version: Some("10.0.20348".to_owned()),
                ping_status: Some("ConnectionLost".to_owned()),
            },
        ]),
    );
    for rule in [
        rules::SSM_WINDOWS_FEATURE_INVENTORY,
        rules::SSM_APP_CONTROL_COMPLIANCE,
        rules::SSM_OS_VERSION_AND_EOL,
    ] {
        assert_eq!(
            settled(&offline_hybrid, rule).await.0,
            Outcome::InsufficientEvidence,
            "offline hybrid mi-* node must still be flagged in {}",
            rule.id
        );
    }
}

#[tokio::test]
async fn p2_281_13_inspector_scanning_coverage_accepts_days_3_and_days_7_ecr_rescan() {
    for duration in ["DAYS_3", "DAYS_7"] {
        let mut fake = healthy();
        fake.inspector_configuration.insert(
            US.to_owned(),
            Ok(InspectorConfiguration {
                ecr_rescan_duration: Some(duration.to_owned()),
                ec2_scan_mode: Some("EC2_HYBRID".to_owned()),
                ec2_scan_mode_status: Some("SUCCESS".to_owned()),
            }),
        );
        assert_eq!(
            settled(&fake, rules::INSPECTOR_SCANNING_COVERAGE).await,
            (Outcome::Passed, CoverageState::Complete, Vec::new()),
            "Inspector ECR rescanDuration={duration} must pass (281-13)"
        );
    }
}

// ---------------------------------------------------------------------------
// IAN-441 & IAN-442: State::None semantics, 9-judge offline replay & tampering
// ---------------------------------------------------------------------------

#[tokio::test]
async fn state_none_semantics_for_backup_admins_s3_buckets_and_os_overrides() {
    // 1. backup_admin_principals = State::None (confirmed zero approved principals):
    //    fails while IAM user `priya` holds backup grants without a vault Deny,
    //    and passes when vaults explicitly deny all principals with no exemption.
    let no_admins = healthy_settings().with_no_backup_admin_principals();
    let fake = healthy();
    let (fail_eval, fail_finished) =
        evaluated_with(&fake, rules::BACKUP_VAULT_ACCESS_CONTROLS, &no_admins).await;
    assert_eq!(fail_eval.outcome, Outcome::Failed);
    let fail_check = collect::result(
        ACCOUNT,
        &regions(),
        rules::BACKUP_VAULT_ACCESS_CONTROLS,
        fail_eval,
        fake.now_utc,
        fail_finished,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&fail_check).unwrap(),
            rules::BACKUP_VAULT_ACCESS_CONTROLS.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Failed
    );

    let mut deny_everyone = healthy();
    let unconditional_deny = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"backup:*","Resource":"*"}]}"#;
    for region in [EU, US] {
        deny_everyone.backup_vault_access_policy.insert(
            (region.to_owned(), VAULT.to_owned()),
            Ok(Some(unconditional_deny.to_owned())),
        );
    }
    let (pass_eval, pass_finished) = evaluated_with(
        &deny_everyone,
        rules::BACKUP_VAULT_ACCESS_CONTROLS,
        &no_admins,
    )
    .await;
    assert_eq!(pass_eval.outcome, Outcome::Passed);
    let pass_check = collect::result(
        ACCOUNT,
        &regions(),
        rules::BACKUP_VAULT_ACCESS_CONTROLS,
        pass_eval,
        deny_everyone.now_utc,
        pass_finished,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&pass_check).unwrap(),
            rules::BACKUP_VAULT_ACCESS_CONTROLS.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Passed
    );

    // 2. s3_backup_buckets = State::None returns Outcome::NotApplicable EVEN WHEN
    //    s3_object_lock_min_retention_days is unset, and replays cleanly.
    let no_s3 = EssentialEightSettings::defaults().with_no_s3_backup_buckets();
    let (na_eval, na_finished) =
        evaluated_with(&fake, rules::S3_OBJECT_LOCK_COMPLIANCE, &no_s3).await;
    assert_eq!(na_eval.outcome, Outcome::NotApplicable);
    let na_check = collect::result(
        ACCOUNT,
        &regions(),
        rules::S3_OBJECT_LOCK_COMPLIANCE,
        na_eval,
        fake.now_utc,
        na_finished,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&na_check).unwrap(),
            rules::S3_OBJECT_LOCK_COMPLIANCE.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::NotApplicable
    );

    // 3. support_date_overrides = State::None applies zero overrides and uses shipped catalog.
    let no_overrides = healthy_settings().with_no_support_date_overrides();
    let (os_eval, os_finished) =
        evaluated_with(&fake, rules::SSM_OS_VERSION_AND_EOL, &no_overrides).await;
    assert_eq!(os_eval.outcome, Outcome::Passed);
    let os_check = collect::result(
        ACCOUNT,
        &regions(),
        rules::SSM_OS_VERSION_AND_EOL,
        os_eval,
        fake.now_utc,
        os_finished,
    );
    assert_eq!(
        replayed(
            serde_json::to_value(&os_check).unwrap(),
            rules::SSM_OS_VERSION_AND_EOL.check_prefix,
        )
        .unwrap()
        .outcome,
        Outcome::Passed
    );
}

#[tokio::test]
async fn judged_aws_e8_rules_replay_and_reject_tampering_and_fit_portable_export() {
    let judged_rules = [
        rules::BACKUP_VAULT_ACCESS_CONTROLS,
        rules::INSPECTOR_SCANNING_COVERAGE,
        rules::SSM_APP_CONTROL_COMPLIANCE,
        rules::SSM_OS_VERSION_AND_EOL,
        rules::SSM_OS_RELEASE_CURRENCY,
        rules::BACKUP_PLAN_COVERAGE_AND_JOBS,
        rules::BACKUP_RESTORE_TESTING,
        rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
        rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
        rules::S3_OBJECT_LOCK_COMPLIANCE,
        rules::ACCOUNT_SECURITY_CONTACT,
        rules::CLOUDTRAIL_LOG_PROTECTION,
        rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
        rules::CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS,
        rules::SECURITY_FINDINGS_TIMELY_TRIAGE,
    ];
    let region_list = regions();
    let healthy_cfg = healthy_settings();
    let defaults_cfg = EssentialEightSettings::defaults();

    for (label, fake, cfg) in [
        ("healthy", healthy(), &healthy_cfg),
        ("failing", failing(), &healthy_cfg),
        ("defaults", healthy(), &defaults_cfg),
    ] {
        let (evaluations, finished_at) = collect::run_all(
            &fake,
            &region_list,
            &PasswordStandard::default(),
            cfg,
            &super::identity_center::healthy_settings(),
            &super::identity_center::healthy_roster(),
            fake.now_utc,
            lease(),
        )
        .await;
        for rule in judged_rules {
            let eval = evaluations
                .iter()
                .find(|(id, _)| id.id == rule.id)
                .expect("judged rule evaluated")
                .1
                .clone();
            assert!(
                eval.facts.iter().all(|f| !f.key.starts_with("setting-")),
                "{label}/{}: evaluation fact keys must not collide with setting-*",
                rule.id
            );
            let check = collect::recorded(
                "northwind",
                ACCOUNT,
                &region_list,
                rule,
                eval,
                fake.now_utc,
                finished_at,
            );
            assert!(
                portable::fits("northwind", &check),
                "{label}/{}: recorded export must fit within portable::MAX_BYTES",
                rule.id
            );
            let record = serde_json::to_value(&check).unwrap();
            let verified = replayed(record.clone(), rule.check_prefix).unwrap();
            assert_eq!(verified.outcome, check.outcome(), "{label}/{}", rule.id);

            // Tampering outcome (e.g. Failed/InsufficientEvidence -> Passed or Passed -> Failed)
            // must be rejected by the replay judge.
            let mut tampered_outcome = record.clone();
            tampered_outcome["outcome"] =
                serde_json::json!(if check.outcome() == Outcome::Passed {
                    "failed"
                } else {
                    "passed"
                });
            assert!(
                replayed(tampered_outcome, rule.check_prefix).is_err(),
                "{label}/{}: tampered outcome must be rejected",
                rule.id
            );

            // Stripping `judged` from a judged rule must be rejected.
            let mut stripped_judged = record.clone();
            stripped_judged.as_object_mut().unwrap().remove("judged");
            assert!(
                replayed(stripped_judged, rule.check_prefix).is_err(),
                "{label}/{}: missing judged payload must be rejected",
                rule.id
            );

            // Stripping `settings` from a judged rule must be rejected.
            let mut stripped_settings = record.clone();
            stripped_settings["settings"] = serde_json::json!([]);
            assert!(
                replayed(stripped_settings, rule.check_prefix).is_err(),
                "{label}/{}: missing settings must be rejected",
                rule.id
            );

            // Replacing `judged` with a bogus JSON object must be rejected.
            let mut bogus_judged = record;
            bogus_judged["judged"] = serde_json::json!({ "kind": "evaluated", "bogus": true });
            assert!(
                replayed(bogus_judged, rule.check_prefix).is_err(),
                "{label}/{}: malformed judged payload must be rejected",
                rule.id
            );
        }
    }

    // Unreadable / timeout path (`collect::not_read`) replays to InsufficientEvidence for all 16
    // judged AWS rules and rejects outcome tampering to Passed.
    let now = fixed_now();
    for (rule, eval) in collect::not_read(
        CallError::Unavailable,
        "EC2 DescribeRegions",
        &healthy_cfg,
        &super::identity_center::healthy_settings(),
    ) {
        if !judged_rules.iter().any(|r| r.id == rule.id) {
            continue;
        }
        let check = collect::recorded("northwind", ACCOUNT, &[], rule, eval, now, now);
        assert!(portable::fits("northwind", &check));
        let record = serde_json::to_value(&check).unwrap();
        let verified = replayed(record.clone(), rule.check_prefix).unwrap();
        assert_eq!(verified.outcome, Outcome::InsufficientEvidence);

        let mut tampered = record;
        tampered["outcome"] = serde_json::json!("passed");
        assert!(
            replayed(tampered, rule.check_prefix).is_err(),
            "not_read/{}: tampered outcome must be rejected",
            rule.id
        );
    }
}

#[tokio::test]
async fn backup_judges_reject_stripped_fields_and_inconsistent_restore_payloads() {
    fn judge_for(rule: RuleIdentity) -> fn(&portable::Judged<'_>) -> Option<Outcome> {
        replay_judges()
            .iter()
            .find(|j| j.rule_id == rule.id && j.rule_version == rule.version)
            .expect("judge registered")
            .judge
    }

    fn assert_replay_rejects(
        record: &serde_json::Value,
        rule: RuleIdentity,
        forged: serde_json::Value,
        label: &str,
    ) {
        let mut tampered = record.clone();
        tampered["outcome"] = serde_json::json!("passed");
        tampered["judged"] = forged;
        assert!(
            replayed(tampered, rule.check_prefix).is_err(),
            "{label}: forged judged payload must be rejected by offline replay"
        );
    }

    let finished_at = Utc.with_ymd_and_hms(2026, 12, 7, 0, 0, 0).unwrap();
    let cfg = healthy_settings();
    let fake = healthy();
    let region_list = regions();
    let (evaluations, run_finished) = collect::run_all(
        &fake,
        &region_list,
        &PasswordStandard::default(),
        &cfg,
        &super::identity_center::healthy_settings(),
        &super::identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    let record_for = |rule: RuleIdentity| {
        let eval = evaluations
            .iter()
            .find(|(id, _)| id.id == rule.id)
            .expect("rule evaluated")
            .1
            .clone();
        let check = collect::recorded(
            "northwind",
            ACCOUNT,
            &region_list,
            rule,
            eval,
            fake.now_utc,
            run_finished,
        );
        serde_json::to_value(&check).unwrap()
    };

    // B-5 Variant A: totalProtected > 0 with stripped protectedTypes and unproven = false.
    let restore_judge = judge_for(rules::BACKUP_RESTORE_TESTING);
    let restore_record = record_for(rules::BACKUP_RESTORE_TESTING);
    let b5_missing_types = serde_json::json!({
        "kind": "evaluated",
        "totalProtected": 1,
        "anyListError": false,
        "regions": [{ "jobsRead": true, "unproven": false }]
    });
    assert_eq!(
        restore_judge(&portable::Judged {
            settings: cfg.backup_restore_testing.clone(),
            judged: &b5_missing_types,
            finished_at,
        }),
        None
    );
    assert_replay_rejects(
        &restore_record,
        rules::BACKUP_RESTORE_TESTING,
        b5_missing_types,
        "B-5 variant A (stripped protectedTypes)",
    );

    // Same shape with protectedTypes restored parses cleanly and fails without restore jobs.
    let b5_with_types = serde_json::json!({
        "kind": "evaluated",
        "totalProtected": 1,
        "anyListError": false,
        "regions": [{ "protectedTypes": ["ebs"], "jobsRead": true, "unproven": false }]
    });
    assert_eq!(
        restore_judge(&portable::Judged {
            settings: cfg.backup_restore_testing.clone(),
            judged: &b5_with_types,
            finished_at,
        }),
        Some(Outcome::Failed)
    );

    // Reverse inconsistency: totalProtected == 0 with non-empty protectedTypes must reject.
    let b5_zero_with_types = serde_json::json!({
        "kind": "evaluated",
        "totalProtected": 0,
        "anyListError": false,
        "regions": [{ "protectedTypes": ["ebs"], "jobsRead": true, "unproven": false }]
    });
    assert_eq!(
        restore_judge(&portable::Judged {
            settings: cfg.backup_restore_testing.clone(),
            judged: &b5_zero_with_types,
            finished_at,
        }),
        None
    );

    // B-5 Variant B: totalProtected == 0 with anyListError == true and unproven == false.
    let b5_list_error_forged = serde_json::json!({
        "kind": "evaluated",
        "totalProtected": 0,
        "anyListError": true,
        "regions": [{ "jobsRead": true, "unproven": false }]
    });
    assert_eq!(
        restore_judge(&portable::Judged {
            settings: cfg.backup_restore_testing.clone(),
            judged: &b5_list_error_forged,
            finished_at,
        }),
        None
    );
    assert_replay_rejects(
        &restore_record,
        rules::BACKUP_RESTORE_TESTING,
        b5_list_error_forged,
        "B-5 variant B (anyListError with unproven=false)",
    );

    // Legitimate anyListError == true with region unproven == true yields InsufficientEvidence.
    let b5_list_error_valid = serde_json::json!({
        "kind": "evaluated",
        "totalProtected": 0,
        "anyListError": true,
        "regions": [{ "jobsRead": true, "unproven": true }]
    });
    assert_eq!(
        restore_judge(&portable::Judged {
            settings: cfg.backup_restore_testing.clone(),
            judged: &b5_list_error_valid,
            finished_at,
        }),
        Some(Outcome::InsufficientEvidence)
    );

    // B-6: stripping oldestCompletedJob when totalProtected > 0 and no gaps or failures.
    let plan_judge = judge_for(rules::BACKUP_PLAN_COVERAGE_AND_JOBS);
    let plan_record = record_for(rules::BACKUP_PLAN_COVERAGE_AND_JOBS);
    let b6_omitted_job = serde_json::json!({
        "kind": "evaluated",
        "regionCount": 1,
        "totalPlans": 1,
        "totalProtected": 1,
        "anyListError": false,
        "anyGapOrUnproven": false,
        "unconditionalFailures": 0,
        "minFiniteRetentionDays": 30
    });
    assert_eq!(
        plan_judge(&portable::Judged {
            settings: cfg.backup_plan_coverage.clone(),
            judged: &b6_omitted_job,
            finished_at,
        }),
        None
    );
    assert_replay_rejects(
        &plan_record,
        rules::BACKUP_PLAN_COVERAGE_AND_JOBS,
        b6_omitted_job,
        "B-6 (stripped oldestCompletedJob)",
    );

    // Same payload with a recent oldestCompletedJob parses cleanly and passes.
    let b6_with_job = serde_json::json!({
        "kind": "evaluated",
        "regionCount": 1,
        "totalPlans": 1,
        "totalProtected": 1,
        "anyListError": false,
        "anyGapOrUnproven": false,
        "unconditionalFailures": 0,
        "minFiniteRetentionDays": 30,
        "oldestCompletedJob": "2026-12-06T00:00:00Z"
    });
    assert_eq!(
        plan_judge(&portable::Judged {
            settings: cfg.backup_plan_coverage.clone(),
            judged: &b6_with_job,
            finished_at,
        }),
        Some(Outcome::Passed)
    );

    // B-7: stripping minVaultRetentionDays when totalVaults > 0 and lock grace has passed.
    let lock_judge = judge_for(rules::BACKUP_VAULT_LOCK_IMMUTABILITY);
    let lock_record = record_for(rules::BACKUP_VAULT_LOCK_IMMUTABILITY);
    let b7_omitted_retention = serde_json::json!({
        "kind": "evaluated",
        "regionCount": 1,
        "totalVaults": 1,
        "anyListError": false,
        "anyGapOrUnproven": false,
        "unconditionalFailures": 0,
        "latestLockDate": "2026-01-01T00:00:00Z",
        "anyMissingMinRetention": false
    });
    assert_eq!(
        lock_judge(&portable::Judged {
            settings: cfg.backup_vault_lock.clone(),
            judged: &b7_omitted_retention,
            finished_at,
        }),
        None
    );
    assert_replay_rejects(
        &lock_record,
        rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
        b7_omitted_retention,
        "B-7 (stripped minVaultRetentionDays)",
    );

    // Same payload with minVaultRetentionDays restored passes; future lock grace fails validly.
    let b7_with_retention = serde_json::json!({
        "kind": "evaluated",
        "regionCount": 1,
        "totalVaults": 1,
        "anyListError": false,
        "anyGapOrUnproven": false,
        "unconditionalFailures": 0,
        "latestLockDate": "2026-01-01T00:00:00Z",
        "minVaultRetentionDays": 30,
        "anyMissingMinRetention": false
    });
    assert_eq!(
        lock_judge(&portable::Judged {
            settings: cfg.backup_vault_lock.clone(),
            judged: &b7_with_retention,
            finished_at,
        }),
        Some(Outcome::Passed)
    );
    let b7_in_grace = serde_json::json!({
        "kind": "evaluated",
        "regionCount": 1,
        "totalVaults": 1,
        "anyListError": false,
        "anyGapOrUnproven": false,
        "unconditionalFailures": 0,
        "latestLockDate": "2027-01-01T00:00:00Z",
        "anyMissingMinRetention": false
    });
    assert_eq!(
        lock_judge(&portable::Judged {
            settings: cfg.backup_vault_lock.clone(),
            judged: &b7_in_grace,
            finished_at,
        }),
        Some(Outcome::Failed)
    );

    // B-8: stripping ruleProfiles when totalPlans > 0 and no list error, gap, or empty plan.
    let resilience_judge = judge_for(rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE);
    let resilience_record = record_for(rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE);
    let b8_omitted_profiles = serde_json::json!({
        "kind": "evaluated",
        "regionCount": 1,
        "totalVaults": 1,
        "totalPlans": 1,
        "anyListError": false,
        "anyGap": false,
        "unencryptedVaults": 0,
        "unencryptedRecoveryPoints": 0,
        "nonCmkVaults": 0,
        "missingKeyTypeVaults": 0,
        "emptyPlans": 0
    });
    assert_eq!(
        resilience_judge(&portable::Judged {
            settings: cfg.backup_vault_resilience.clone(),
            judged: &b8_omitted_profiles,
            finished_at,
        }),
        None
    );
    assert_replay_rejects(
        &resilience_record,
        rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        b8_omitted_profiles,
        "B-8 (stripped ruleProfiles)",
    );

    // Same payload with a cross-region ruleProfile restored passes.
    let b8_with_profile = serde_json::json!({
        "kind": "evaluated",
        "regionCount": 1,
        "totalVaults": 1,
        "totalPlans": 1,
        "anyListError": false,
        "anyGap": false,
        "unencryptedVaults": 0,
        "unencryptedRecoveryPoints": 0,
        "nonCmkVaults": 0,
        "missingKeyTypeVaults": 0,
        "emptyPlans": 0,
        "ruleProfiles": [{
            "targetAirGapped": false,
            "hasCrossRegion": true,
            "hasCrossAccount": false,
            "hasAirGappedCopy": false,
            "hasUnverifiedAirGappedCopy": false,
            "hasBadArn": false
        }]
    });
    assert_eq!(
        resilience_judge(&portable::Judged {
            settings: cfg.backup_vault_resilience.clone(),
            judged: &b8_with_profile,
            finished_at,
        }),
        Some(Outcome::Passed)
    );
}

#[tokio::test]
async fn cloudwatch_large_event_window_hours_clamps_start_time_to_unix_epoch_zero() {
    let normal_fake = healthy();
    let expected_end = normal_fake.now_utc.timestamp_millis();
    let normal_settings = healthy_settings().with_cw_app_control_event_window_hours(24);
    let (normal_eval, _) = evaluated_with(
        &normal_fake,
        rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
        &normal_settings,
    )
    .await;
    assert_eq!(normal_eval.outcome, Outcome::Passed);
    let normal_windows = normal_fake.log_event_windows.lock().unwrap().clone();
    assert!(!normal_windows.is_empty());
    for (start_ms, end_ms) in normal_windows {
        assert_eq!(end_ms, expected_end);
        assert_eq!(start_ms, expected_end - 24 * 3_600 * 1_000);
        assert!(start_ms > 0);
    }

    for hours in [500_000_u32, 2_500_000_000_u32, u32::MAX] {
        let fake = healthy();
        let cw_settings = healthy_settings().with_cw_app_control_event_window_hours(hours);
        let (eval, finished_at) = evaluated_with(
            &fake,
            rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
            &cw_settings,
        )
        .await;
        assert_eq!(eval.outcome, Outcome::Passed, "window_hours={hours}");
        let windows = fake.log_event_windows.lock().unwrap().clone();
        assert!(
            !windows.is_empty(),
            "FilterLogEvents must run for window_hours={hours}"
        );
        for (start_ms, end_ms) in windows {
            assert_eq!(
                start_ms, 0,
                "startTime must clamp to epoch 0 for window_hours={hours}"
            );
            assert_eq!(end_ms, expected_end);
            assert!(start_ms <= end_ms);
        }

        let check = collect::recorded(
            "northwind",
            ACCOUNT,
            &regions(),
            rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
            eval,
            fake.now_utc,
            finished_at,
        );
        let verified = replayed(
            serde_json::to_value(&check).unwrap(),
            rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING.check_prefix,
        )
        .unwrap();
        assert_eq!(verified.outcome, Outcome::Passed, "replay hours={hours}");
    }
}
