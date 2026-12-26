//! Contract and fixture tests for the 13 AWS Essential Eight tests (IAN-387):
//! pass, fail, insufficient-evidence, error-classification, parameter-validation, and
//! deploy-template verification.

use std::collections::BTreeMap;

use chrono::{Duration as ChronoDuration, TimeZone, Utc};

use super::{
    ACCOUNT, BackupJob, BackupPlan, BackupSelection, BackupVaultDetails, EU, Ec2Instance, Fake,
    InspectorAccountStatus, InspectorConfiguration, InspectorCoveredResource, InspectorFinding,
    LogGroup, ManagedInstance, ProtectedResource, RestoreJob, S3Bucket, S3ObjectLockRead,
    SecurityHubRuntimeFinding, SsmAssociation, SsmComplianceItem, US, page,
};
use crate::aws_connector::{
    essential_eight_settings::EssentialEightSettings,
    source::{BackupPlanRule, LogEventsPage, S3ObjectLock, SecurityHubControlStatus},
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
                left_out: false,
                metadata: super::MetadataService::TokensRequired,
            },
            Ec2Instance {
                id: WIN_INSTANCE_ID.to_owned(),
                running: true,
                public_ip: false,
                private_ips: vec!["10.0.1.20".to_owned()],
                is_windows: true,
                left_out: false,
                metadata: super::MetadataService::TokensRequired,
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
            report: Default::default(),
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
                account: None,
                resource_id: LINUX_INSTANCE_ID.to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("ACTIVE".to_owned()),
                status_reason: Some("SUCCESSFUL".to_owned()),
                last_scanned_at: Some(now - ChronoDuration::hours(6)),
            },
            InspectorCoveredResource {
                account: None,
                resource_id: WIN_INSTANCE_ID.to_owned(),
                resource_type: Some("AWS_EC2_INSTANCE".to_owned()),
                scan_type: Some("PACKAGE".to_owned()),
                status_code: Some("ACTIVE".to_owned()),
                status_reason: Some("SUCCESSFUL".to_owned()),
                last_scanned_at: Some(now - ChronoDuration::days(3)),
            },
            InspectorCoveredResource {
                account: None,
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
            resource_arn: None,
        }]),
    );
}

// ---------------------------------------------------------------------------
// Cross-cutting tests: unset parameters, config validation, deploy templates
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// #1 aws-inspector-vulnerability-sla
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// #2 aws-backup-vault-access-controls
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// #3 aws-inspector-scanning-coverage
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// #4 aws-ssm-windows-feature-inventory
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// #5 aws-ssm-app-control-compliance
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// #6 aws-ssm-os-version-and-eol
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// #7 aws-backup-plan-coverage-and-jobs
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// #8 aws-backup-restore-testing
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// #9 aws-backup-vault-lock-immutability
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// #10 aws-backup-vault-security-and-resilience
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// #11 aws-cloudwatch-app-control-event-logging
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// #12 aws-s3-object-lock-compliance
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// #13 aws-unsupported-online-service-runtimes
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// P1 regression tests (281-3, 281-4) and P2/P3 tests (281-10, 281-12, 281-13)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// IAN-441 & IAN-442: State::None semantics, 9-judge offline replay & tampering
// ---------------------------------------------------------------------------
