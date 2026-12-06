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
    Outcome, ProtectedResource, RestoreJob, S3Bucket, S3ObjectLockRead, SecurityHubRuntimeFinding,
    SsmAssociation, SsmComplianceItem, StandardStatus, US, healthy, inline, page, principal, rules,
    settled, settled_with,
};
use crate::aws_connector::{
    Config, ConfigError,
    essential_eight_constants::{BackupResilienceMode, EssentialEightParameters},
    source::{
        BackupPlanRule, LogEventsPage, RecoveryPoint, S3ObjectLock, SecurityHubControlStatus,
    },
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

/// Complete operator-configured Essential Eight parameters used by the healthy-account tests.
pub(super) fn healthy_params() -> EssentialEightParameters {
    EssentialEightParameters {
        backup_admin_principals: Some(vec![format!("arn:aws:iam::{ACCOUNT}:user/priya")]),
        app_control_compliance_type: Some(APP_CONTROL_COMPLIANCE.to_owned()),
        app_control_association: Some(APP_CONTROL_ASSOC.to_owned()),
        supported_os_versions: Some(vec![
            "microsoft windows server 2022 standard:10.0.20348".to_owned(),
            "amazon linux:2023".to_owned(),
        ]),
        unsupported_os_versions: Some(vec![
            "microsoft windows server 2012 r2 standard:6.3.9600".to_owned(),
        ]),
        backup_min_retention_days: Some(30),
        backup_max_job_age_days: Some(7),
        restore_test_interval_days: Some(30),
        backup_resilience_mode: Some(BackupResilienceMode::CrossRegion),
        backup_require_cmk: Some(true),
        cw_app_control_parameter: Some(CW_AGENT_PARAM.to_owned()),
        cw_app_control_event_window_hours: Some(24),
        s3_backup_buckets: Some(vec![BACKUP_BUCKET.to_owned()]),
        s3_object_lock_min_retention_days: Some(30),
    }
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

/// Per-Region Essential Eight fixtures where all 13 rules pass under [`healthy_params`].
pub(super) fn healthy_region(fake: &mut Fake, region: &str) {
    let now = fixed_now();
    let r = region.to_owned();

    // EC2 instances (one public Linux, one internal Windows).
    fake.ec2_instances.insert(
        (r.clone(), None),
        page(vec![
            Ec2Instance {
                id: LINUX_INSTANCE_ID.to_owned(),
                running: true,
                public_ip: true,
                is_windows: false,
            },
            Ec2Instance {
                id: WIN_INSTANCE_ID.to_owned(),
                running: true,
                public_ip: false,
                is_windows: true,
            },
        ]),
    );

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
        page(vec![LogGroup {
            name: CW_LOG_GROUP.to_owned(),
            retention_days: Some(90),
        }]),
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
    let defaults = EssentialEightParameters::default();

    for rule in [
        rules::INSPECTOR_VULNERABILITY_SLA,
        rules::INSPECTOR_SCANNING_COVERAGE,
        rules::SSM_WINDOWS_FEATURE_INVENTORY,
        rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
        rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    ] {
        assert_eq!(
            settled_with(&fake, rule, &defaults).await,
            (Outcome::Passed, CoverageState::Complete, Vec::new()),
            "non-param rule {} should pass under default parameters",
            rule.id
        );
    }

    for rule in [
        rules::BACKUP_VAULT_ACCESS_CONTROLS,
        rules::SSM_APP_CONTROL_COMPLIANCE,
        rules::SSM_OS_VERSION_AND_EOL,
        rules::BACKUP_PLAN_COVERAGE_AND_JOBS,
        rules::BACKUP_RESTORE_TESTING,
        rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
        rules::S3_OBJECT_LOCK_COMPLIANCE,
    ] {
        assert_eq!(
            settled_with(&fake, rule, &defaults).await.0,
            Outcome::InsufficientEvidence,
            "org-parameter rule {} must return InsufficientEvidence when unset",
            rule.id
        );
    }
}

#[tokio::test]
async fn whitespace_only_parameter_lists_and_strings_never_bypass_insufficient_evidence() {
    let fake = healthy();
    let blank = EssentialEightParameters {
        backup_admin_principals: Some(vec!["  ".to_owned()]),
        app_control_compliance_type: Some("   ".to_owned()),
        app_control_association: Some("\t".to_owned()),
        supported_os_versions: Some(vec![" ".to_owned()]),
        unsupported_os_versions: Some(Vec::new()),
        cw_app_control_parameter: Some("   ".to_owned()),
        s3_backup_buckets: Some(vec!["  ".to_owned()]),
        ..EssentialEightParameters::default()
    };
    for rule in [
        rules::BACKUP_VAULT_ACCESS_CONTROLS,
        rules::SSM_APP_CONTROL_COMPLIANCE,
        rules::SSM_OS_VERSION_AND_EOL,
        rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
        rules::S3_OBJECT_LOCK_COMPLIANCE,
    ] {
        assert_eq!(
            settled_with(&fake, rule, &blank).await.0,
            Outcome::InsufficientEvidence,
            "blank parameter must not bypass InsufficientEvidence on {}",
            rule.id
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
fn essential_eight_config_from_settings_validates_and_normalizes_all_parameters() {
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

    let mut full = base();
    full.insert(
        "OPEN_COMPLIANCE_AWS_BACKUP_ADMIN_PRINCIPALS",
        " arn:aws:iam::111122223333:role/BackupAdmin , arn:aws:iam::111122223333:role/BackupAdmin ",
    );
    full.insert(
        "OPEN_COMPLIANCE_AWS_APP_CONTROL_COMPLIANCE_TYPE",
        " Custom:AppControl ",
    );
    full.insert(
        "OPEN_COMPLIANCE_AWS_APP_CONTROL_ASSOCIATION",
        " Audit-AppControl ",
    );
    full.insert(
        "OPEN_COMPLIANCE_AWS_SUPPORTED_OS_VERSIONS",
        " Amazon Linux:2023 , amazon linux:2023 ",
    );
    full.insert(
        "OPEN_COMPLIANCE_AWS_UNSUPPORTED_OS_VERSIONS",
        " Ubuntu:18.04 ",
    );
    full.insert("OPEN_COMPLIANCE_AWS_BACKUP_MIN_RETENTION_DAYS", "35");
    full.insert("OPEN_COMPLIANCE_AWS_BACKUP_MAX_JOB_AGE_DAYS", "30");
    full.insert("OPEN_COMPLIANCE_AWS_RESTORE_TEST_INTERVAL_DAYS", "90");
    full.insert("OPEN_COMPLIANCE_AWS_BACKUP_RESILIENCE_MODE", "cross-region");
    full.insert("OPEN_COMPLIANCE_AWS_BACKUP_REQUIRE_CMK", "true");
    full.insert(
        "OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_PARAMETER",
        " /cw/appcontrol ",
    );
    full.insert(
        "OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_EVENT_WINDOW_HOURS",
        "24",
    );
    full.insert(
        "OPEN_COMPLIANCE_AWS_S3_BACKUP_BUCKETS",
        " Backup-A , backup-a , Backup-B ",
    );
    full.insert(
        "OPEN_COMPLIANCE_AWS_S3_OBJECT_LOCK_MIN_RETENTION_DAYS",
        "90",
    );

    let cfg = load(&full).unwrap().unwrap();
    let e8 = &cfg.essential_eight;
    assert_eq!(
        e8.backup_admin_principals.as_deref(),
        Some(&["arn:aws:iam::111122223333:role/BackupAdmin".to_owned()][..])
    );
    assert_eq!(
        e8.app_control_compliance_type.as_deref(),
        Some("Custom:AppControl")
    );
    assert_eq!(
        e8.app_control_association.as_deref(),
        Some("Audit-AppControl")
    );
    assert_eq!(
        e8.supported_os_versions.as_deref(),
        Some(&["amazon linux:2023".to_owned()][..])
    );
    assert_eq!(
        e8.unsupported_os_versions.as_deref(),
        Some(&["ubuntu:18.04".to_owned()][..])
    );
    assert_eq!(e8.backup_min_retention_days, Some(35));
    assert_eq!(e8.backup_max_job_age_days, Some(30));
    assert_eq!(e8.restore_test_interval_days, Some(90));
    assert_eq!(
        e8.backup_resilience_mode,
        Some(BackupResilienceMode::CrossRegion)
    );
    assert_eq!(e8.backup_require_cmk, Some(true));
    assert_eq!(
        e8.cw_app_control_parameter.as_deref(),
        Some("/cw/appcontrol")
    );
    assert_eq!(e8.cw_app_control_event_window_hours, Some(24));
    assert_eq!(
        e8.s3_backup_buckets.as_deref(),
        Some(&["backup-a".to_owned(), "backup-b".to_owned()][..])
    );
    assert_eq!(e8.s3_object_lock_min_retention_days, Some(90));

    // Invalid values are rejected with the exact setting name.
    for (key, bad_value) in [
        ("OPEN_COMPLIANCE_AWS_BACKUP_MAX_JOB_AGE_DAYS", "31"),
        ("OPEN_COMPLIANCE_AWS_BACKUP_MAX_JOB_AGE_DAYS", "0"),
        ("OPEN_COMPLIANCE_AWS_BACKUP_MIN_RETENTION_DAYS", "0"),
        ("OPEN_COMPLIANCE_AWS_RESTORE_TEST_INTERVAL_DAYS", "abc"),
        ("OPEN_COMPLIANCE_AWS_BACKUP_RESILIENCE_MODE", "same_region"),
        ("OPEN_COMPLIANCE_AWS_BACKUP_REQUIRE_CMK", "maybe"),
        ("OPEN_COMPLIANCE_AWS_S3_BACKUP_BUCKETS", " ,  , "),
        ("OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_PARAMETER", "   "),
        ("OPEN_COMPLIANCE_AWS_SUPPORTED_OS_VERSIONS", " , , "),
        ("OPEN_COMPLIANCE_AWS_UNSUPPORTED_OS_VERSIONS", " , , "),
    ] {
        let mut invalid = base();
        invalid.insert(key, bad_value);
        assert_eq!(
            load(&invalid).unwrap_err(),
            ConfigError::Invalid(key),
            "{key}={bad_value}"
        );
    }

    // Malformed OS version entries (<platform>:<version>) fail startup naming both setting and entry (281-17).
    for (key, raw, bad_entry) in [
        (
            "OPEN_COMPLIANCE_AWS_UNSUPPORTED_OS_VERSIONS",
            "ubuntu 20.04,windows server 2012 r2",
            "ubuntu 20.04",
        ),
        (
            "OPEN_COMPLIANCE_AWS_SUPPORTED_OS_VERSIONS",
            "amazon linux:2023,ubuntu 24.04",
            "ubuntu 24.04",
        ),
        (
            "OPEN_COMPLIANCE_AWS_SUPPORTED_OS_VERSIONS",
            "ubuntu:",
            "ubuntu:",
        ),
        (
            "OPEN_COMPLIANCE_AWS_UNSUPPORTED_OS_VERSIONS",
            ":20.04",
            ":20.04",
        ),
        ("OPEN_COMPLIANCE_AWS_SUPPORTED_OS_VERSIONS", ":", ":"),
    ] {
        let mut invalid = base();
        invalid.insert(key, raw);
        let err = load(&invalid).unwrap_err();
        assert_eq!(
            err,
            ConfigError::InvalidEntry {
                setting: key,
                entry: bad_entry.to_owned(),
            },
            "{key}={raw}"
        );
        let msg = err.to_string();
        assert!(msg.contains(key), "error message must name setting: {msg}");
        assert!(
            msg.contains(bad_entry),
            "error message must name malformed entry: {msg}"
        );
    }
}

#[test]
fn catalog_exports_match_essential_eight_rule_ids_and_all_array() {
    assert_eq!(rules::ALL.len(), 55);
    let exports = [
        rules::CATALOG_INSPECTOR_VULNERABILITY_SLA,
        rules::CATALOG_BACKUP_VAULT_ACCESS_CONTROLS,
        rules::CATALOG_INSPECTOR_SCANNING_COVERAGE,
        rules::CATALOG_SSM_WINDOWS_FEATURE_INVENTORY,
        rules::CATALOG_SSM_APP_CONTROL_COMPLIANCE,
        rules::CATALOG_SSM_OS_VERSION_AND_EOL,
        rules::CATALOG_BACKUP_PLAN_COVERAGE_AND_JOBS,
        rules::CATALOG_BACKUP_RESTORE_TESTING,
        rules::CATALOG_BACKUP_VAULT_LOCK_IMMUTABILITY,
        rules::CATALOG_BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        rules::CATALOG_CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
        rules::CATALOG_S3_OBJECT_LOCK_COMPLIANCE,
        rules::CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    ];
    for exported in exports {
        assert!(
            rules::ALL.iter().any(|r| r.id == exported.rule.id),
            "{} must be registered in rules::ALL",
            exported.rule.id
        );
        assert!(exported.rule.version.ends_with("@1"));
        assert!(!exported.versions.is_empty());
        assert!(!exported.how_to_fix.is_empty());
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
    let mut wrong_account_params = healthy_params();
    wrong_account_params.backup_admin_principals = Some(vec![
        format!("arn:aws:iam::{ACCOUNT}:user/priya"),
        "arn:aws:iam::999988887777:role/backup-admin".to_owned(),
    ]);
    assert_eq!(
        settled_with(
            &cross_acct_arn,
            rules::BACKUP_VAULT_ACCESS_CONTROLS,
            &wrong_account_params
        )
        .await
        .0,
        Outcome::Failed
    );
    wrong_account_params.backup_admin_principals = Some(vec![
        format!("arn:aws:iam::{ACCOUNT}:user/priya"),
        format!("arn:aws-us-gov:iam::{ACCOUNT}:role/service-role/backup-admin"),
    ]);
    assert_eq!(
        settled_with(
            &cross_acct_arn,
            rules::BACKUP_VAULT_ACCESS_CONTROLS,
            &wrong_account_params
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
async fn ssm_os_version_and_eol_requires_catalog_and_flags_unknown_or_unsupported_os() {
    // OS absent from both supported and unsupported catalogs -> InsufficientEvidence.
    let mut unknown_os = healthy();
    unknown_os.managed_instances.insert(
        (US.to_owned(), None),
        page(vec![
            ManagedInstance {
                id: LINUX_INSTANCE_ID.to_owned(),
                platform_type: Some("Linux".to_owned()),
                platform_name: Some("Debian".to_owned()),
                platform_version: Some("12".to_owned()),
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
        settled(&unknown_os, rules::SSM_OS_VERSION_AND_EOL).await.0,
        Outcome::InsufficientEvidence
    );

    // Extra whitespace / mixed case normalizes cleanly and passes.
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
    assert_eq!(
        settled(&messy_case, rules::SSM_OS_VERSION_AND_EOL).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Operator catalog entries with extra whitespace around `:` normalize to match SSM output.
    let mut messy_catalog = healthy_params();
    messy_catalog.supported_os_versions = Some(vec![
        "  Microsoft   Windows Server 2022 Standard :  10.0.20348 ".to_owned(),
        "  Amazon  Linux  :  2023  ".to_owned(),
    ]);
    assert_eq!(
        settled_with(&healthy(), rules::SSM_OS_VERSION_AND_EOL, &messy_catalog).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Only unsupported_os_versions set with zero servers must return InsufficientEvidence (not Pass).
    let mut no_servers = healthy();
    for region in [EU, US] {
        no_servers
            .ec2_instances
            .insert((region.to_owned(), None), page(Vec::new()));
        no_servers
            .managed_instances
            .insert((region.to_owned(), None), page(Vec::new()));
    }
    let only_unsupported = EssentialEightParameters {
        unsupported_os_versions: Some(vec!["ubuntu:18.04".to_owned()]),
        ..EssentialEightParameters::default()
    };
    assert_eq!(
        settled_with(
            &no_servers,
            rules::SSM_OS_VERSION_AND_EOL,
            &only_unsupported
        )
        .await
        .0,
        Outcome::InsufficientEvidence
    );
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

    // AVAILABLE logically air-gapped vault passes even with default parameters.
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
    assert_eq!(
        settled_with(
            &air_gapped,
            rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
            &EssentialEightParameters::default()
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Compliance lock still inside changeable grace period (lock_date > now) -> Failed.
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

    // Unlocked vault -> Failed.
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
            &EssentialEightParameters::default()
        )
        .await
        .0,
        Outcome::Failed
    );

    // AWS-owned KMS key fails when backup_require_cmk == Some(true).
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

    // CrossAccount mode fails on same-account cross-Region copy and passes on cross-account copy.
    let mut cross_acct_params = healthy_params();
    cross_acct_params.backup_resilience_mode = Some(BackupResilienceMode::CrossAccount);
    let mut cross_acct = healthy();
    assert_eq!(
        settled_with(
            &cross_acct,
            rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            &cross_acct_params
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
            &cross_acct_params
        )
        .await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // Cross-Region air-gapped vault copy satisfies AirGapped mode (keyed by (region, vault)).
    let mut air_gapped_params = healthy_params();
    air_gapped_params.backup_resilience_mode = Some(BackupResilienceMode::AirGapped);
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
            &air_gapped_params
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
            retention_days: None,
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

    // Unset event recency window -> InsufficientEvidence.
    let mut no_window_params = healthy_params();
    no_window_params.cw_app_control_event_window_hours = None;
    assert_eq!(
        settled_with(
            &healthy(),
            rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
            &no_window_params
        )
        .await
        .0,
        Outcome::InsufficientEvidence
    );
}

// ---------------------------------------------------------------------------
// #12 aws-s3-object-lock-compliance
// ---------------------------------------------------------------------------

#[tokio::test]
async fn s3_object_lock_compliance_checks_mode_retention_and_missing_bucket() {
    // Years-based COMPLIANCE retention passes even without min_retention_days configured.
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
    let mut no_min_params = healthy_params();
    no_min_params.s3_object_lock_min_retention_days = None;
    assert_eq!(
        settled_with(&years_ok, rules::S3_OBJECT_LOCK_COMPLIANCE, &no_min_params).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    // NotConfigured -> Failed.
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
    let mut params = healthy_params();
    params.app_control_compliance_type = None;
    params.app_control_association = Some("app-control-wdac".to_owned());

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
        settled_with(&fake, rules::SSM_APP_CONTROL_COMPLIANCE, &params)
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
        settled_with(&fake, rules::SSM_APP_CONTROL_COMPLIANCE, &params)
            .await
            .0,
        Outcome::InsufficientEvidence
    );

    // Explicit compliance_type="Association" without app_control_association yields InsufficientEvidence.
    let mut assoc_type_only = healthy_params();
    assoc_type_only.app_control_compliance_type = Some("Association".to_owned());
    assoc_type_only.app_control_association = None;
    assert_eq!(
        settled_with(&fake, rules::SSM_APP_CONTROL_COMPLIANCE, &assoc_type_only)
            .await
            .0,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn p1_281_3_ssm_app_control_association_mode_ignores_unrelated_non_compliant_association() {
    let mut fake = healthy();
    let mut params = healthy_params();
    params.app_control_compliance_type = None;
    params.app_control_association = Some("app-control-wdac".to_owned());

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
        settled_with(&fake, rules::SSM_APP_CONTROL_COMPLIANCE, &params).await,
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
                is_windows: false,
            },
            Ec2Instance {
                id: WIN_INSTANCE_ID.to_owned(),
                running: true,
                public_ip: false,
                is_windows: true,
            },
            Ec2Instance {
                id: "i-0stoppedwin000001".to_owned(),
                running: false,
                public_ip: false,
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
            }),
        );
        assert_eq!(
            settled(&fake, rules::INSPECTOR_SCANNING_COVERAGE).await,
            (Outcome::Passed, CoverageState::Complete, Vec::new()),
            "Inspector ECR rescanDuration={duration} must pass (281-13)"
        );
    }
}
