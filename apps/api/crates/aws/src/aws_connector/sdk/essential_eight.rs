//! Live AWS SDK and SigV4 reads and permission probes for the 13 Essential Eight AWS tests.

use std::collections::BTreeMap;

use aws_config::SdkConfig;
use aws_sdk_ec2::operation::describe_instances::builders::DescribeInstancesFluentBuilder;
use aws_sdk_securityhub::types::{
    AwsSecurityFindingFilters, StringFilter, StringFilterComparison, UnprocessedErrorCode,
};
use aws_sdk_ssm::types::{ComplianceQueryOperatorType, ComplianceStringFilter};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use url::Url;

use super::{
    PROBE_NAME, Session, classify, code, granted_by_dry_run, named, next_page,
    resources::{PROBE_PAGE, granted_or_not_found},
    sigv4::{self, AwsHttpError, JsonPost},
};
use crate::aws_connector::{
    essential_eight_constants::SECURITY_HUB_RUNTIME_CONTROLS,
    source::{
        BackupJob, BackupPlan, BackupPlanRule, BackupSelection, BackupVaultDetails, CallError,
        Ec2Instance, InspectorAccountStatus, InspectorConfiguration, InspectorCoveredResource,
        InspectorFinding, LogEventsPage, LogGroup, ManagedInstance, Page, ProtectedResource,
        RestoreJob, S3Bucket, S3ObjectLockRead, SecurityHubControlStatus,
        SecurityHubRuntimeFinding, SsmAssociation, SsmComplianceItem,
    },
};

/// Valid UUID format that names no real resource, used for probes of Backup plans, Backup
/// selections, and SSM associations so AWS answers ResourceNotFound / AssociationDoesNotExist
/// instead of a format validation error.
const PROBE_UUID: &str = "00000000-0000-0000-0000-000000000000";
/// Valid EC2 instance ID shape that names no real instance, for SSM probes.
const PROBE_INSTANCE_ID: &str = "i-00000000000000000";
/// Largest page size EC2 DescribeInstances documents (5..=1000).
const EC2_INSTANCES_PAGE: i32 = 1000;
/// Largest page size AWS Backup listings document (1..=1000).
const BACKUP_PAGE: i32 = 1000;
/// Largest page size SSM listings document (5..=50 for DescribeInstanceInformation, 1..=50 for
/// the rest).
const SSM_PAGE: i32 = 50;
/// Smallest page size SSM DescribeInstanceInformation accepts ("Minimum value of 5").
/// https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeInstanceInformation.html
const SSM_INSTANCE_PROBE_PAGE: i32 = 5;
/// Largest page size Security Hub GetFindings documents (1..=100).
const SECURITYHUB_FINDINGS_PAGE: i32 = 100;
/// Largest page size Inspector2 ListFindings documents (1..=100).
const INSPECTOR_FINDINGS_PAGE: i32 = 100;
/// Largest page size Inspector2 ListCoverage documents (1..=200).
const INSPECTOR_COVERAGE_PAGE: i32 = 200;
/// Largest page size CloudWatch Logs DescribeLogGroups documents (1..=50).
const LOG_GROUPS_PAGE: i32 = 50;
/// Largest page size S3 ListBuckets documents (1..=10000; 1000 keeps pages bounded).
const S3_BUCKETS_PAGE: i32 = 1000;

/// Documented not-found error codes accepted by permission probes of named resources.
mod missing {
    pub(super) const BACKUP_RESOURCE: &[&str] = &["ResourceNotFoundException"];
    pub(super) const SSM_INSTANCE: &[&str] = &["InvalidInstanceId"];
    pub(super) const SSM_RESOURCE: &[&str] = &["InvalidResourceId"];
    pub(super) const SSM_ASSOCIATION: &[&str] = &["AssociationDoesNotExist"];
    pub(super) const SECURITY_HUB_INACTIVE: &[&str] =
        &["InvalidAccessException", "ResourceNotFoundException"];
    pub(super) const INSPECTOR_NOT_FOUND: &[&str] = &["ResourceNotFoundException"];
    pub(super) const LOG_GROUP: &[&str] = &["ResourceNotFoundException"];
    pub(super) const S3_OBJECT_LOCK: &[&str] =
        &["NoSuchBucket", "ObjectLockConfigurationNotFoundError"];
}

/// Harmless read probe for each Essential Eight AWS action not already probed by `sdk.rs`,
/// `resources.rs`, or `storage.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EssentialEightProbe {
    Ec2Instances,
    InspectorAccountStatus,
    InspectorFindings,
    InspectorCoverage,
    InspectorConfiguration,
    BackupVaultDetails,
    BackupVaultAccessPolicy,
    BackupPlans,
    BackupPlan,
    BackupSelections,
    BackupSelection,
    ProtectedResources,
    BackupJobs,
    RestoreJobs,
    ManagedInstances,
    InventoryEntries,
    ComplianceItems,
    SsmAssociations,
    SsmAssociation,
    LogGroups,
    S3Buckets,
    S3ObjectLock,
    SecurityHubControls,
    SecurityHubFindings,
}

impl EssentialEightProbe {
    pub(super) fn of(action: &str) -> Option<Self> {
        Some(match action {
            "ec2:DescribeInstances" => Self::Ec2Instances,
            "inspector2:BatchGetAccountStatus" => Self::InspectorAccountStatus,
            "inspector2:ListFindings" => Self::InspectorFindings,
            "inspector2:ListCoverage" => Self::InspectorCoverage,
            "inspector2:GetConfiguration" => Self::InspectorConfiguration,
            "backup:DescribeBackupVault" => Self::BackupVaultDetails,
            "backup:GetBackupVaultAccessPolicy" => Self::BackupVaultAccessPolicy,
            "backup:ListBackupPlans" => Self::BackupPlans,
            "backup:GetBackupPlan" => Self::BackupPlan,
            "backup:ListBackupSelections" => Self::BackupSelections,
            "backup:GetBackupSelection" => Self::BackupSelection,
            "backup:ListProtectedResources" => Self::ProtectedResources,
            "backup:ListBackupJobs" => Self::BackupJobs,
            "backup:ListRestoreJobs" => Self::RestoreJobs,
            "ssm:DescribeInstanceInformation" => Self::ManagedInstances,
            "ssm:ListInventoryEntries" => Self::InventoryEntries,
            "ssm:ListComplianceItems" => Self::ComplianceItems,
            "ssm:ListAssociations" => Self::SsmAssociations,
            "ssm:DescribeAssociation" => Self::SsmAssociation,
            "logs:DescribeLogGroups" => Self::LogGroups,
            "s3:ListAllMyBuckets" => Self::S3Buckets,
            "s3:GetBucketObjectLockConfiguration" => Self::S3ObjectLock,
            "securityhub:BatchGetSecurityControls" => Self::SecurityHubControls,
            "securityhub:GetFindings" => Self::SecurityHubFindings,
            _ => return None,
        })
    }
}

fn http_granted_or_not_found(error: &AwsHttpError, not_found: &[&str]) -> Result<(), CallError> {
    match error.classify() {
        CallError::Unavailable
            if error
                .code
                .as_deref()
                .is_some_and(|code| not_found.contains(&code)) =>
        {
            Ok(())
        }
        other => Err(other),
    }
}

fn smithy_datetime(dt: &aws_sdk_backup::primitives::DateTime) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(dt.secs(), dt.subsec_nanos())
}

/// Parses an AWS JSON timestamp that may arrive either as RFC-3339 / ISO-8601 text or as a
/// Unix epoch number (integer or fractional seconds).
fn parse_json_timestamp(value: Option<&Value>) -> Option<DateTime<Utc>> {
    match value? {
        Value::String(s) => DateTime::parse_from_rfc3339(s.trim())
            .ok()
            .map(|dt| dt.with_timezone(&Utc)),
        Value::Number(n) => {
            if let Some(secs) = n.as_i64() {
                DateTime::from_timestamp(secs, 0)
            } else if let Some(float) = n.as_f64() {
                if !float.is_finite() || float < 0.0 || float > i64::MAX as f64 {
                    return None;
                }
                let secs = float.trunc() as i64;
                let nanos = ((float.fract()) * 1_000_000_000.0).round() as u32;
                DateTime::from_timestamp(secs, nanos.min(999_999_999))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn json_str(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn short_arn_id(arn: &str) -> String {
    arn.rsplit(['/', ':']).next().unwrap_or(arn).to_owned()
}

fn ec2_instances_dry_run(client: &aws_sdk_ec2::Client) -> DescribeInstancesFluentBuilder {
    client.describe_instances().dry_run(true)
}

pub(super) async fn ec2_instances(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<Ec2Instance>, CallError> {
    use aws_sdk_ec2::types::{InstanceStateName, PlatformValues};
    let output = aws_sdk_ec2::Client::new(config)
        .describe_instances()
        .max_results(EC2_INSTANCES_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let mut items = Vec::new();
    for reservation in output.reservations() {
        for instance in reservation.instances() {
            let id = named(instance.instance_id())?;
            let state = instance
                .state()
                .and_then(|s| s.name())
                .ok_or(CallError::Unavailable)?;
            let running = *state == InstanceStateName::Running;
            let public_ip = instance
                .public_ip_address()
                .is_some_and(|ip| !ip.trim().is_empty());
            let is_windows = instance.platform() == Some(&PlatformValues::Windows)
                || instance
                    .platform_details()
                    .is_some_and(|details| details.to_ascii_lowercase().contains("windows"));
            items.push(Ec2Instance {
                id,
                running,
                public_ip,
                is_windows,
            });
        }
    }
    Ok(Page {
        items,
        next: next_page(output.next_token()),
    })
}

fn is_valid_aws_region(region: &str) -> bool {
    let bytes = region.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && region.contains('-')
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn is_valid_s3_bucket_name(bucket: &str) -> bool {
    let bytes = bucket.as_bytes();
    (3..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && !bucket.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'.')
}

fn inspector_url(region: &str, path: &str) -> Result<Url, CallError> {
    if !is_valid_aws_region(region) {
        return Err(CallError::Unavailable);
    }
    Url::parse(&format!(
        "https://inspector2.{region}.{}{path}",
        sigv4::dns_suffix(region)
    ))
    .map_err(|_| CallError::Unavailable)
}

fn parse_inspector_account_status(body: &Value) -> Result<InspectorAccountStatus, CallError> {
    if let Some(failed_value) = body.get("failedAccounts") {
        let failed = failed_value.as_array().ok_or(CallError::Unavailable)?;
        if !failed.is_empty() {
            let mut saw_throttled = false;
            for entry in failed {
                let code = json_str(entry.get("errorCode"))
                    .map(|value| value.to_ascii_uppercase())
                    .unwrap_or_default();
                if code == "ACCESS_DENIED" {
                    return Err(CallError::Denied);
                }
                if matches!(
                    code.as_str(),
                    "SSM_THROTTLED"
                        | "EVENTBRIDGE_THROTTLED"
                        | "THROTTLING"
                        | "THROTTLING_EXCEPTION"
                        | "TOO_MANY_REQUESTS"
                ) || code.contains("THROTTL")
                {
                    saw_throttled = true;
                }
            }
            return Err(if saw_throttled {
                CallError::Throttled
            } else {
                CallError::Unavailable
            });
        }
    }
    let accounts = body
        .get("accounts")
        .and_then(Value::as_array)
        .ok_or(CallError::Unavailable)?;
    let Some(account) = accounts.first() else {
        return Ok(InspectorAccountStatus {
            account_status: Some("DISABLED".to_owned()),
            ec2_status: Some("DISABLED".to_owned()),
            ecr_status: Some("DISABLED".to_owned()),
            lambda_status: Some("DISABLED".to_owned()),
            lambda_code_status: Some("DISABLED".to_owned()),
        });
    };
    let rs = account.get("resourceState");
    Ok(InspectorAccountStatus {
        account_status: json_str(account.get("state").and_then(|s| s.get("status"))),
        ec2_status: json_str(rs.and_then(|r| r.get("ec2")).and_then(|s| s.get("status"))),
        ecr_status: json_str(rs.and_then(|r| r.get("ecr")).and_then(|s| s.get("status"))),
        lambda_status: json_str(
            rs.and_then(|r| r.get("lambda"))
                .and_then(|s| s.get("status")),
        ),
        lambda_code_status: json_str(
            rs.and_then(|r| r.get("lambdaCode"))
                .and_then(|s| s.get("status")),
        ),
    })
}

pub(super) async fn inspector_account_status(
    session: &Session,
    region: &str,
) -> Result<InspectorAccountStatus, CallError> {
    let url = inspector_url(region, "/status/batch/get")?;
    let creds = session.signing_credentials().await?;
    let payload = json!({ "accountIds": [session.account()] });
    let request = JsonPost {
        url: &url,
        region,
        service: "inspector2",
        content_type: "application/json",
        amz_target: None,
    };
    match sigv4::post_json(session.http(), &request, &payload, &creds).await {
        Ok(body) => parse_inspector_account_status(&body),
        Err(err) if err.code.as_deref() == Some("ResourceNotFoundException") => {
            Ok(InspectorAccountStatus {
                account_status: Some("DISABLED".to_owned()),
                ec2_status: Some("DISABLED".to_owned()),
                ecr_status: Some("DISABLED".to_owned()),
                lambda_status: Some("DISABLED".to_owned()),
                lambda_code_status: Some("DISABLED".to_owned()),
            })
        }
        Err(err) => Err(err.classify()),
    }
}

fn parse_inspector_findings_page(body: &Value) -> Result<Page<InspectorFinding>, CallError> {
    let list = body
        .get("findings")
        .and_then(Value::as_array)
        .ok_or(CallError::Unavailable)?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let arn = json_str(entry.get("findingArn")).ok_or(CallError::Unavailable)?;
        let pkg = entry.get("packageVulnerabilityDetails");
        let first_res = entry
            .get("resources")
            .and_then(Value::as_array)
            .and_then(|r| r.first());
        items.push(InspectorFinding {
            id: short_arn_id(&arn),
            status: json_str(entry.get("status")),
            finding_type: json_str(entry.get("type")),
            severity: json_str(entry.get("severity")),
            exploit_available: json_str(entry.get("exploitAvailable")),
            fix_available: json_str(entry.get("fixAvailable")),
            first_observed_at: parse_json_timestamp(entry.get("firstObservedAt")),
            vendor_created_at: parse_json_timestamp(pkg.and_then(|p| p.get("vendorCreatedAt"))),
            vendor_severity: json_str(pkg.and_then(|p| p.get("vendorSeverity"))),
            vulnerability_id: json_str(pkg.and_then(|p| p.get("vulnerabilityId"))),
            resource_type: json_str(first_res.and_then(|r| r.get("type"))),
            resource_id: json_str(first_res.and_then(|r| r.get("id"))),
        });
    }
    Ok(Page {
        items,
        next: json_str(body.get("nextToken")),
    })
}

pub(super) async fn inspector_findings(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<InspectorFinding>, CallError> {
    let url = inspector_url(region, "/findings/list")?;
    let creds = session.signing_credentials().await?;
    let mut payload = json!({
        "filterCriteria": {
            "findingStatus": [{ "comparison": "EQUALS", "value": "ACTIVE" }]
        },
        "maxResults": INSPECTOR_FINDINGS_PAGE,
    });
    if let Some(next) = token {
        payload["nextToken"] = Value::String(next);
    }
    let request = JsonPost {
        url: &url,
        region,
        service: "inspector2",
        content_type: "application/json",
        amz_target: None,
    };
    let body = sigv4::post_json(session.http(), &request, &payload, &creds)
        .await
        .map_err(|err| err.classify())?;
    parse_inspector_findings_page(&body)
}

fn parse_inspector_coverage_page(
    body: &Value,
) -> Result<Page<InspectorCoveredResource>, CallError> {
    let list = body
        .get("coveredResources")
        .and_then(Value::as_array)
        .ok_or(CallError::Unavailable)?;
    let mut items = Vec::with_capacity(list.len());
    for entry in list {
        let resource_id = json_str(entry.get("resourceId")).ok_or(CallError::Unavailable)?;
        let scan_status = entry.get("scanStatus");
        items.push(InspectorCoveredResource {
            resource_id,
            resource_type: json_str(entry.get("resourceType")),
            scan_type: json_str(entry.get("scanType")),
            status_code: json_str(scan_status.and_then(|s| s.get("statusCode"))),
            status_reason: json_str(scan_status.and_then(|s| s.get("reason"))),
            last_scanned_at: parse_json_timestamp(entry.get("lastScannedAt")),
        });
    }
    Ok(Page {
        items,
        next: json_str(body.get("nextToken")),
    })
}

pub(super) async fn inspector_coverage(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<InspectorCoveredResource>, CallError> {
    let url = inspector_url(region, "/coverage/list")?;
    let creds = session.signing_credentials().await?;
    let mut payload = json!({ "maxResults": INSPECTOR_COVERAGE_PAGE });
    if let Some(next) = token {
        payload["nextToken"] = Value::String(next);
    }
    let request = JsonPost {
        url: &url,
        region,
        service: "inspector2",
        content_type: "application/json",
        amz_target: None,
    };
    let body = sigv4::post_json(session.http(), &request, &payload, &creds)
        .await
        .map_err(|err| err.classify())?;
    parse_inspector_coverage_page(&body)
}

fn parse_inspector_configuration(body: &Value) -> InspectorConfiguration {
    let ecr = body.get("ecrConfiguration");
    let rescan = json_str(
        ecr.and_then(|e| e.get("rescanDurationState"))
            .and_then(|s| s.get("rescanDuration")),
    )
    .or_else(|| json_str(ecr.and_then(|e| e.get("rescanDuration"))));
    let scan_mode_state = body
        .get("ec2Configuration")
        .and_then(|e| e.get("scanModeState"));
    let ec2_scan_mode = json_str(scan_mode_state.and_then(|s| s.get("scanMode")));
    let ec2_scan_mode_status = json_str(scan_mode_state.and_then(|s| s.get("scanModeStatus")));
    InspectorConfiguration {
        ecr_rescan_duration: rescan,
        ec2_scan_mode,
        ec2_scan_mode_status,
    }
}

pub(super) async fn inspector_configuration(
    session: &Session,
    region: &str,
) -> Result<InspectorConfiguration, CallError> {
    let url = inspector_url(region, "/configuration/get")?;
    let creds = session.signing_credentials().await?;
    let request = JsonPost {
        url: &url,
        region,
        service: "inspector2",
        content_type: "application/json",
        amz_target: None,
    };
    let body = sigv4::post_json(session.http(), &request, &json!({}), &creds)
        .await
        .map_err(|err| err.classify())?;
    Ok(parse_inspector_configuration(&body))
}

pub(super) async fn backup_vault_details(
    config: &SdkConfig,
    vault: &str,
) -> Result<BackupVaultDetails, CallError> {
    let output = aws_sdk_backup::Client::new(config)
        .describe_backup_vault()
        .backup_vault_name(vault)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    Ok(BackupVaultDetails {
        name: output
            .backup_vault_name()
            .filter(|n| !n.is_empty())
            .unwrap_or(vault)
            .to_owned(),
        vault_type: output.vault_type().map(|v| v.as_str().to_owned()),
        vault_state: output.vault_state().map(|s| s.as_str().to_owned()),
        locked: output.locked(),
        lock_date: output.lock_date().and_then(smithy_datetime),
        min_retention_days: output.min_retention_days(),
        encryption_key_arn: output
            .encryption_key_arn()
            .filter(|arn| !arn.is_empty())
            .map(str::to_owned),
        encryption_key_type: output.encryption_key_type().map(|t| t.as_str().to_owned()),
    })
}

pub(super) async fn backup_vault_access_policy(
    config: &SdkConfig,
    vault: &str,
) -> Result<Option<String>, CallError> {
    match aws_sdk_backup::Client::new(config)
        .get_backup_vault_access_policy()
        .backup_vault_name(vault)
        .send()
        .await
    {
        Ok(output) => Ok(output
            .policy()
            .filter(|p| !p.trim().is_empty())
            .map(str::to_owned)),
        Err(error) if code(&error) == Some("ResourceNotFoundException") => Ok(None),
        Err(error) => Err(classify(&error)),
    }
}

pub(super) async fn backup_plan_ids(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let output = aws_sdk_backup::Client::new(config)
        .list_backup_plans()
        .max_results(BACKUP_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let items = output
        .backup_plans_list()
        .iter()
        .map(|plan| named(plan.backup_plan_id()))
        .collect::<Result<_, _>>()?;
    Ok(Page {
        items,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn backup_plan(
    config: &SdkConfig,
    plan_id: &str,
) -> Result<BackupPlan, CallError> {
    let output = aws_sdk_backup::Client::new(config)
        .get_backup_plan()
        .backup_plan_id(plan_id)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let plan = output.backup_plan().ok_or(CallError::Unavailable)?;
    let rules = plan
        .rules()
        .iter()
        .map(|rule| BackupPlanRule {
            name: rule.rule_name().to_owned(),
            target_vault: rule.target_backup_vault_name().to_owned(),
            delete_after_days: rule.lifecycle().and_then(|lc| lc.delete_after_days()),
            copy_destinations: rule
                .copy_actions()
                .iter()
                .map(|copy| copy.destination_backup_vault_arn().to_owned())
                .collect(),
        })
        .collect();
    Ok(BackupPlan {
        id: plan_id.to_owned(),
        name: plan.backup_plan_name().to_owned(),
        rules,
    })
}

pub(super) async fn backup_selection_ids(
    config: &SdkConfig,
    plan_id: &str,
    token: Option<String>,
) -> Result<Page<String>, CallError> {
    let output = aws_sdk_backup::Client::new(config)
        .list_backup_selections()
        .backup_plan_id(plan_id)
        .max_results(BACKUP_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let items = output
        .backup_selections_list()
        .iter()
        .map(|sel| named(sel.selection_id()))
        .collect::<Result<_, _>>()?;
    Ok(Page {
        items,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn backup_selection(
    config: &SdkConfig,
    plan_id: &str,
    selection_id: &str,
) -> Result<BackupSelection, CallError> {
    let output = aws_sdk_backup::Client::new(config)
        .get_backup_selection()
        .backup_plan_id(plan_id)
        .selection_id(selection_id)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let sel = output.backup_selection().ok_or(CallError::Unavailable)?;
    let has_conditions = sel.conditions().is_some_and(|cond| {
        !cond.string_equals().is_empty()
            || !cond.string_not_equals().is_empty()
            || !cond.string_like().is_empty()
            || !cond.string_not_like().is_empty()
    });
    Ok(BackupSelection {
        id: selection_id.to_owned(),
        resources: sel.resources().to_vec(),
        not_resources: sel.not_resources().to_vec(),
        uses_tags_or_conditions: !sel.list_of_tags().is_empty() || has_conditions,
    })
}

pub(super) async fn protected_resources(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<ProtectedResource>, CallError> {
    let output = aws_sdk_backup::Client::new(config)
        .list_protected_resources()
        .max_results(BACKUP_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let items = output
        .results()
        .iter()
        .map(|res| {
            Ok(ProtectedResource {
                arn: named(res.resource_arn())?,
                resource_type: res
                    .resource_type()
                    .filter(|t| !t.is_empty())
                    .map(str::to_owned),
                last_backup_time: res.last_backup_time().and_then(smithy_datetime),
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Page {
        items,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn backup_jobs(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<BackupJob>, CallError> {
    let output = aws_sdk_backup::Client::new(config)
        .list_backup_jobs()
        .max_results(BACKUP_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let items = output
        .backup_jobs()
        .iter()
        .map(|job| {
            Ok(BackupJob {
                resource_arn: named(job.resource_arn())?,
                state: job.state().map(|s| s.as_str().to_owned()),
                completion_date: job.completion_date().and_then(smithy_datetime),
                creation_date: job.creation_date().and_then(smithy_datetime),
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Page {
        items,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn restore_jobs(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<RestoreJob>, CallError> {
    let output = aws_sdk_backup::Client::new(config)
        .list_restore_jobs()
        .max_results(BACKUP_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let items = output
        .restore_jobs()
        .iter()
        .map(|job| {
            Ok(RestoreJob {
                id: named(job.restore_job_id())?,
                resource_type: job
                    .resource_type()
                    .filter(|t| !t.is_empty())
                    .map(str::to_owned),
                status: job.status().map(|s| s.as_str().to_owned()),
                validation_status: job.validation_status().map(|v| v.as_str().to_owned()),
                creation_date: job.creation_date().and_then(smithy_datetime),
                completion_date: job.completion_date().and_then(smithy_datetime),
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Page {
        items,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn managed_instances(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<ManagedInstance>, CallError> {
    let output = aws_sdk_ssm::Client::new(config)
        .describe_instance_information()
        .max_results(SSM_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let items = output
        .instance_information_list()
        .iter()
        .map(|info| {
            Ok(ManagedInstance {
                id: named(info.instance_id())?,
                platform_type: info.platform_type().map(|p| p.as_str().to_owned()),
                platform_name: info
                    .platform_name()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                platform_version: info
                    .platform_version()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                ping_status: info.ping_status().map(|p| p.as_str().to_owned()),
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Page {
        items,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn inventory_entries(
    config: &SdkConfig,
    instance_id: &str,
    type_name: &str,
    token: Option<String>,
) -> Result<Page<BTreeMap<String, String>>, CallError> {
    let output = aws_sdk_ssm::Client::new(config)
        .list_inventory_entries()
        .instance_id(instance_id)
        .type_name(type_name)
        .max_results(SSM_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let items = output
        .entries()
        .iter()
        .map(|entry| entry.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .collect();
    Ok(Page {
        items,
        next: next_page(output.next_token()),
    })
}

fn parse_compliance_item(
    item: &aws_sdk_ssm::types::ComplianceItem,
) -> Result<SsmComplianceItem, CallError> {
    Ok(SsmComplianceItem {
        compliance_type: named(item.compliance_type())?,
        resource_id: named(item.resource_id())?,
        id: item.id().filter(|id| !id.is_empty()).map(str::to_owned),
        status: item.status().map(|s| s.as_str().to_owned()),
    })
}

pub(super) async fn compliance_items(
    config: &SdkConfig,
    compliance_type: &str,
    token: Option<String>,
) -> Result<Page<SsmComplianceItem>, CallError> {
    let filter = ComplianceStringFilter::builder()
        .key("ComplianceType")
        .values(compliance_type)
        .r#type(ComplianceQueryOperatorType::Equal)
        .build();
    let output = aws_sdk_ssm::Client::new(config)
        .list_compliance_items()
        .resource_types("ManagedInstance")
        .filters(filter)
        .max_results(SSM_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let items = output
        .compliance_items()
        .iter()
        .map(parse_compliance_item)
        .collect::<Result<_, _>>()?;
    Ok(Page {
        items,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn ssm_associations(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<SsmAssociation>, CallError> {
    let output = aws_sdk_ssm::Client::new(config)
        .list_associations()
        .max_results(SSM_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let items = output
        .associations()
        .iter()
        .map(|assoc| {
            Ok(SsmAssociation {
                id: named(assoc.association_id())?,
                name: named(assoc.name())?,
                overview_status: assoc
                    .overview()
                    .and_then(|o| o.status())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Page {
        items,
        next: next_page(output.next_token()),
    })
}

pub(super) async fn describe_ssm_association(
    config: &SdkConfig,
    association_id: &str,
) -> Result<SsmAssociation, CallError> {
    let output = aws_sdk_ssm::Client::new(config)
        .describe_association()
        .association_id(association_id)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let desc = output
        .association_description()
        .ok_or(CallError::Unavailable)?;
    Ok(SsmAssociation {
        id: desc
            .association_id()
            .filter(|id| !id.is_empty())
            .unwrap_or(association_id)
            .to_owned(),
        name: named(desc.name())?,
        overview_status: desc
            .overview()
            .and_then(|o| o.status())
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    })
}

pub(super) async fn ssm_parameter(
    config: &SdkConfig,
    name: &str,
) -> Result<Option<String>, CallError> {
    match aws_sdk_ssm::Client::new(config)
        .get_parameter()
        .name(name)
        .send()
        .await
    {
        Ok(output) => Ok(output
            .parameter()
            .and_then(|p| p.value())
            .map(str::to_owned)),
        Err(error) if code(&error) == Some("ParameterNotFound") => Ok(None),
        Err(error) => Err(classify(&error)),
    }
}

fn filter_log_events_probe_payload(log_group: &str) -> Value {
    json!({ "logGroupName": log_group, "limit": 1 })
}

/// Probes `logs:FilterLogEvents` on one configured CloudWatch Logs group with a bounded 1-event
/// read. `ResourceNotFoundException` still proves IAM allowed the action on that log group.
pub(super) async fn probe_filter_log_events(
    session: &Session,
    region: &str,
    log_group: &str,
) -> Result<(), CallError> {
    let url = logs_url(region)?;
    let creds = session.signing_credentials().await?;
    let request = JsonPost {
        url: &url,
        region,
        service: "logs",
        content_type: "application/x-amz-json-1.1",
        amz_target: Some("Logs_20140328.FilterLogEvents"),
    };
    sigv4::post_json(
        session.http(),
        &request,
        &filter_log_events_probe_payload(log_group),
        &creds,
    )
    .await
    .map(drop)
    .or_else(|err| http_granted_or_not_found(&err, missing::LOG_GROUP))
}

fn logs_url(region: &str) -> Result<Url, CallError> {
    if !is_valid_aws_region(region) {
        return Err(CallError::Unavailable);
    }
    Url::parse(&format!(
        "https://logs.{region}.{}/",
        sigv4::dns_suffix(region)
    ))
    .map_err(|_| CallError::Unavailable)
}

fn parse_log_groups_page(body: &Value) -> Result<Page<LogGroup>, CallError> {
    let list = body
        .get("logGroups")
        .and_then(Value::as_array)
        .ok_or(CallError::Unavailable)?;
    let mut items = Vec::with_capacity(list.len());
    for group in list {
        let name = json_str(group.get("logGroupName")).ok_or(CallError::Unavailable)?;
        let retention_days = match group.get("retentionInDays") {
            None | Some(Value::Null) => None,
            Some(Value::Number(n)) => {
                let raw = n.as_i64().ok_or(CallError::Unavailable)?;
                Some(i32::try_from(raw).map_err(|_| CallError::Unavailable)?)
            }
            _ => return Err(CallError::Unavailable),
        };
        let arn = json_str(group.get("logGroupArn")).or_else(|| json_str(group.get("arn")));
        let deletion_protection_enabled = match group.get("deletionProtectionEnabled") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(enabled)) => Some(*enabled),
            _ => return Err(CallError::Unavailable),
        };
        let kms_key_id = json_str(group.get("kmsKeyId"));
        items.push(LogGroup {
            name,
            retention_days,
            arn,
            deletion_protection_enabled,
            kms_key_id,
        });
    }
    Ok(Page {
        items,
        next: json_str(body.get("nextToken")),
    })
}

pub(super) async fn log_groups(
    session: &Session,
    region: &str,
    token: Option<String>,
) -> Result<Page<LogGroup>, CallError> {
    let url = logs_url(region)?;
    let creds = session.signing_credentials().await?;
    let mut payload = json!({ "limit": LOG_GROUPS_PAGE });
    if let Some(next) = token {
        payload["nextToken"] = Value::String(next);
    }
    let request = JsonPost {
        url: &url,
        region,
        service: "logs",
        content_type: "application/x-amz-json-1.1",
        amz_target: Some("Logs_20140328.DescribeLogGroups"),
    };
    let body = sigv4::post_json(session.http(), &request, &payload, &creds)
        .await
        .map_err(|err| err.classify())?;
    parse_log_groups_page(&body)
}

fn parse_filter_log_events_page(body: &Value) -> Result<LogEventsPage, CallError> {
    let events = body
        .get("events")
        .and_then(Value::as_array)
        .ok_or(CallError::Unavailable)?;
    Ok(LogEventsPage {
        has_events: !events.is_empty(),
        next: json_str(body.get("nextToken")),
    })
}

pub(super) async fn has_log_events(
    session: &Session,
    region: &str,
    log_group: &str,
    start_ms: i64,
    end_ms: i64,
    token: Option<String>,
) -> Result<LogEventsPage, CallError> {
    let url = logs_url(region)?;
    let creds = session.signing_credentials().await?;
    let mut payload = json!({
        "logGroupName": log_group,
        "startTime": start_ms,
        "endTime": end_ms,
        "limit": 1,
    });
    if let Some(next) = token {
        payload["nextToken"] = Value::String(next);
    }
    let request = JsonPost {
        url: &url,
        region,
        service: "logs",
        content_type: "application/x-amz-json-1.1",
        amz_target: Some("Logs_20140328.FilterLogEvents"),
    };
    let body = sigv4::post_json(session.http(), &request, &payload, &creds)
        .await
        .map_err(|err| err.classify())?;
    parse_filter_log_events_page(&body)
}

fn s3_bucket_url(bucket: &str, region: &str) -> Result<Url, CallError> {
    if !is_valid_aws_region(region) || !is_valid_s3_bucket_name(bucket) {
        return Err(CallError::Unavailable);
    }
    let suffix = sigv4::dns_suffix(region);
    let dns_safe = !bucket.contains('.');
    if dns_safe {
        Url::parse(&format!(
            "https://{bucket}.s3.{region}.{suffix}/?object-lock"
        ))
    } else {
        let mut url = Url::parse(&format!("https://s3.{region}.{suffix}/"))
            .map_err(|_| CallError::Unavailable)?;
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|()| CallError::Unavailable)?;
            segments.push(bucket);
        }
        url.set_query(Some("object-lock"));
        Ok(url)
    }
    .map_err(|_| CallError::Unavailable)
}

pub(super) async fn s3_buckets(
    session: &Session,
    token: Option<String>,
) -> Result<Page<S3Bucket>, CallError> {
    let region = session.home_region();
    let suffix = sigv4::dns_suffix(region);
    let mut url = Url::parse(&format!("https://s3.{region}.{suffix}/"))
        .map_err(|_| CallError::Unavailable)?;
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("max-buckets", &S3_BUCKETS_PAGE.to_string());
        if let Some(next) = token {
            query.append_pair("continuation-token", &next);
        }
    }
    let creds = session.signing_credentials().await?;
    let xml = sigv4::get_text(session.http(), &url, region, "s3", &creds)
        .await
        .map_err(|err| err.classify())?;
    sigv4::parse_s3_buckets_xml(&xml)
}

pub(super) async fn s3_object_lock(
    session: &Session,
    bucket: &str,
    bucket_region: Option<&str>,
) -> Result<S3ObjectLockRead, CallError> {
    let region = bucket_region.unwrap_or_else(|| session.home_region());
    let url = s3_bucket_url(bucket, region)?;
    let creds = session.signing_credentials().await?;
    match sigv4::get_text(session.http(), &url, region, "s3", &creds).await {
        Ok(xml) => Ok(S3ObjectLockRead::Configured(
            sigv4::parse_s3_object_lock_xml(&xml)?,
        )),
        Err(err) if err.code.as_deref() == Some("ObjectLockConfigurationNotFoundError") => {
            Ok(S3ObjectLockRead::NotConfigured)
        }
        Err(err) if err.code.as_deref() == Some("NoSuchBucket") => {
            Ok(S3ObjectLockRead::BucketNotFound)
        }
        Err(err) => Err(err.classify()),
    }
}

fn parse_security_hub_controls_output(
    output: &aws_sdk_securityhub::operation::batch_get_security_controls::BatchGetSecurityControlsOutput,
) -> Result<Vec<SecurityHubControlStatus>, CallError> {
    let mut items =
        Vec::with_capacity(output.security_controls().len() + output.unprocessed_ids().len());
    let mut saw_throttled = false;
    let mut saw_unavailable = false;
    for unprocessed in output.unprocessed_ids() {
        match unprocessed.error_code() {
            Some(UnprocessedErrorCode::AccessDenied) => return Err(CallError::Denied),
            Some(UnprocessedErrorCode::LimitExceeded) => saw_throttled = true,
            Some(UnprocessedErrorCode::ResourceNotFound | UnprocessedErrorCode::NotFound) => {
                if let Some(control_id) = unprocessed
                    .security_control_id()
                    .filter(|id| !id.is_empty())
                {
                    items.push(SecurityHubControlStatus {
                        control_id: control_id.to_owned(),
                        status: Some("NOT_FOUND".to_owned()),
                        update_status: None,
                    });
                }
            }
            _ => saw_unavailable = true,
        }
    }
    if saw_throttled {
        return Err(CallError::Throttled);
    }
    if saw_unavailable {
        return Err(CallError::Unavailable);
    }
    for control in output.security_controls() {
        let control_id = named(control.security_control_id())?;
        items.push(SecurityHubControlStatus {
            control_id,
            status: control
                .security_control_status()
                .map(|s| s.as_str().to_owned()),
            update_status: control.update_status().map(|s| s.as_str().to_owned()),
        });
    }
    Ok(items)
}

pub(super) async fn security_hub_runtime_controls(
    config: &SdkConfig,
) -> Result<Vec<SecurityHubControlStatus>, CallError> {
    let client = aws_sdk_securityhub::Client::new(config);
    let mut builder = client.batch_get_security_controls();
    for control_id in SECURITY_HUB_RUNTIME_CONTROLS {
        builder = builder.security_control_ids(*control_id);
    }
    let output = builder.send().await.map_err(|error| classify(&error))?;
    parse_security_hub_controls_output(&output)
}

pub(super) async fn security_hub_runtime_findings(
    config: &SdkConfig,
    token: Option<String>,
) -> Result<Page<SecurityHubRuntimeFinding>, CallError> {
    let eq = |value: &str| {
        StringFilter::builder()
            .comparison(StringFilterComparison::Equals)
            .value(value)
            .build()
    };
    let mut filters = AwsSecurityFindingFilters::builder().record_state(eq("ACTIVE"));
    for control_id in SECURITY_HUB_RUNTIME_CONTROLS {
        filters = filters.compliance_security_control_id(eq(control_id));
    }
    let output = aws_sdk_securityhub::Client::new(config)
        .get_findings()
        .filters(filters.build())
        .max_results(SECURITYHUB_FINDINGS_PAGE)
        .set_next_token(token)
        .send()
        .await
        .map_err(|error| classify(&error))?;
    let mut items = Vec::new();
    for finding in output.findings() {
        let control_id = finding
            .compliance()
            .and_then(|c| c.security_control_id())
            .filter(|id| !id.is_empty())
            .ok_or(CallError::Unavailable)?
            .to_owned();
        let resource_id = finding
            .resources()
            .first()
            .and_then(|r| r.id())
            .filter(|id| !id.is_empty())
            .map(short_arn_id);
        items.push(SecurityHubRuntimeFinding {
            control_id,
            compliance_status: finding
                .compliance()
                .and_then(|c| c.status())
                .map(|s| s.as_str().to_owned()),
            workflow_status: finding
                .workflow()
                .and_then(|w| w.status())
                .map(|s| s.as_str().to_owned()),
            record_state: finding.record_state().map(|s| s.as_str().to_owned()),
            resource_id,
        });
    }
    Ok(Page {
        items,
        next: next_page(output.next_token()),
    })
}

fn inspector_probe_answer(
    answer: Result<Value, AwsHttpError>,
    check_account_status: bool,
) -> Result<(), CallError> {
    match answer {
        Ok(body) if check_account_status => parse_inspector_account_status(&body).map(drop),
        Ok(_) => Ok(()),
        Err(err) => http_granted_or_not_found(&err, missing::INSPECTOR_NOT_FOUND),
    }
}

async fn probe_inspector_post(
    session: &Session,
    region: &str,
    path: &str,
    payload: &Value,
    check_account_status: bool,
) -> Result<(), CallError> {
    let url = inspector_url(region, path)?;
    let creds = session.signing_credentials().await?;
    let request = JsonPost {
        url: &url,
        region,
        service: "inspector2",
        content_type: "application/json",
        amz_target: None,
    };
    let answer = sigv4::post_json(session.http(), &request, payload, &creds).await;
    inspector_probe_answer(answer, check_account_status)
}

/// Probes one Essential Eight AWS action with a harmless, bounded read.
pub(super) async fn probe(
    session: &Session,
    probe: EssentialEightProbe,
    region: &str,
) -> Result<(), CallError> {
    let config = session.regional(region);
    match probe {
        EssentialEightProbe::Ec2Instances => granted_by_dry_run(
            ec2_instances_dry_run(&aws_sdk_ec2::Client::new(&config))
                .send()
                .await,
        ),
        EssentialEightProbe::InspectorAccountStatus => {
            probe_inspector_post(
                session,
                region,
                "/status/batch/get",
                &json!({ "accountIds": [session.account()] }),
                true,
            )
            .await
        }
        EssentialEightProbe::InspectorFindings => {
            probe_inspector_post(
                session,
                region,
                "/findings/list",
                &json!({ "maxResults": 1 }),
                false,
            )
            .await
        }
        EssentialEightProbe::InspectorCoverage => {
            probe_inspector_post(
                session,
                region,
                "/coverage/list",
                &json!({ "maxResults": 1 }),
                false,
            )
            .await
        }
        EssentialEightProbe::InspectorConfiguration => {
            probe_inspector_post(session, region, "/configuration/get", &json!({}), false).await
        }
        EssentialEightProbe::BackupVaultDetails => aws_sdk_backup::Client::new(&config)
            .describe_backup_vault()
            .backup_vault_name(PROBE_NAME)
            .send()
            .await
            .map(drop)
            .or_else(|err| granted_or_not_found(&err, missing::BACKUP_RESOURCE)),
        EssentialEightProbe::BackupVaultAccessPolicy => aws_sdk_backup::Client::new(&config)
            .get_backup_vault_access_policy()
            .backup_vault_name(PROBE_NAME)
            .send()
            .await
            .map(drop)
            .or_else(|err| granted_or_not_found(&err, missing::BACKUP_RESOURCE)),
        EssentialEightProbe::BackupPlans => aws_sdk_backup::Client::new(&config)
            .list_backup_plans()
            .max_results(PROBE_PAGE)
            .send()
            .await
            .map(drop)
            .map_err(|err| classify(&err)),
        EssentialEightProbe::BackupPlan => aws_sdk_backup::Client::new(&config)
            .get_backup_plan()
            .backup_plan_id(PROBE_UUID)
            .send()
            .await
            .map(drop)
            .or_else(|err| granted_or_not_found(&err, missing::BACKUP_RESOURCE)),
        EssentialEightProbe::BackupSelections => aws_sdk_backup::Client::new(&config)
            .list_backup_selections()
            .backup_plan_id(PROBE_UUID)
            .max_results(PROBE_PAGE)
            .send()
            .await
            .map(drop)
            .or_else(|err| granted_or_not_found(&err, missing::BACKUP_RESOURCE)),
        EssentialEightProbe::BackupSelection => aws_sdk_backup::Client::new(&config)
            .get_backup_selection()
            .backup_plan_id(PROBE_UUID)
            .selection_id(PROBE_UUID)
            .send()
            .await
            .map(drop)
            .or_else(|err| granted_or_not_found(&err, missing::BACKUP_RESOURCE)),
        EssentialEightProbe::ProtectedResources => aws_sdk_backup::Client::new(&config)
            .list_protected_resources()
            .max_results(PROBE_PAGE)
            .send()
            .await
            .map(drop)
            .map_err(|err| classify(&err)),
        EssentialEightProbe::BackupJobs => aws_sdk_backup::Client::new(&config)
            .list_backup_jobs()
            .max_results(PROBE_PAGE)
            .send()
            .await
            .map(drop)
            .map_err(|err| classify(&err)),
        EssentialEightProbe::RestoreJobs => aws_sdk_backup::Client::new(&config)
            .list_restore_jobs()
            .max_results(PROBE_PAGE)
            .send()
            .await
            .map(drop)
            .map_err(|err| classify(&err)),
        EssentialEightProbe::ManagedInstances => aws_sdk_ssm::Client::new(&config)
            .describe_instance_information()
            .max_results(SSM_INSTANCE_PROBE_PAGE)
            .send()
            .await
            .map(drop)
            .map_err(|err| classify(&err)),
        EssentialEightProbe::InventoryEntries => aws_sdk_ssm::Client::new(&config)
            .list_inventory_entries()
            .instance_id(PROBE_INSTANCE_ID)
            .type_name("AWS:WindowsRole")
            .max_results(PROBE_PAGE)
            .send()
            .await
            .map(drop)
            .or_else(|err| granted_or_not_found(&err, missing::SSM_INSTANCE)),
        EssentialEightProbe::ComplianceItems => aws_sdk_ssm::Client::new(&config)
            .list_compliance_items()
            .resource_ids(PROBE_INSTANCE_ID)
            .max_results(PROBE_PAGE)
            .send()
            .await
            .map(drop)
            .or_else(|err| granted_or_not_found(&err, missing::SSM_RESOURCE)),
        EssentialEightProbe::SsmAssociations => aws_sdk_ssm::Client::new(&config)
            .list_associations()
            .max_results(PROBE_PAGE)
            .send()
            .await
            .map(drop)
            .map_err(|err| classify(&err)),
        EssentialEightProbe::SsmAssociation => aws_sdk_ssm::Client::new(&config)
            .describe_association()
            .association_id(PROBE_UUID)
            .send()
            .await
            .map(drop)
            .or_else(|err| granted_or_not_found(&err, missing::SSM_ASSOCIATION)),
        EssentialEightProbe::LogGroups => {
            let url = logs_url(region)?;
            let creds = session.signing_credentials().await?;
            let request = JsonPost {
                url: &url,
                region,
                service: "logs",
                content_type: "application/x-amz-json-1.1",
                amz_target: Some("Logs_20140328.DescribeLogGroups"),
            };
            sigv4::post_json(
                session.http(),
                &request,
                &json!({ "logGroupNamePrefix": PROBE_NAME, "limit": 1 }),
                &creds,
            )
            .await
            .map(drop)
            .map_err(|err| err.classify())
        }
        EssentialEightProbe::S3Buckets => {
            let home = session.home_region();
            let suffix = sigv4::dns_suffix(home);
            let url = Url::parse(&format!("https://s3.{home}.{suffix}/?max-buckets=1"))
                .map_err(|_| CallError::Unavailable)?;
            let creds = session.signing_credentials().await?;
            sigv4::get_text(session.http(), &url, home, "s3", &creds)
                .await
                .map(drop)
                .map_err(|err| err.classify())
        }
        EssentialEightProbe::S3ObjectLock => {
            let home = session.home_region();
            let url = s3_bucket_url(PROBE_NAME, home)?;
            let creds = session.signing_credentials().await?;
            sigv4::get_text(session.http(), &url, home, "s3", &creds)
                .await
                .map(drop)
                .or_else(|err| http_granted_or_not_found(&err, missing::S3_OBJECT_LOCK))
        }
        EssentialEightProbe::SecurityHubControls => {
            match aws_sdk_securityhub::Client::new(&config)
                .batch_get_security_controls()
                .security_control_ids(SECURITY_HUB_RUNTIME_CONTROLS[0])
                .send()
                .await
            {
                Ok(output) => parse_security_hub_controls_output(&output).map(drop),
                Err(err) => granted_or_not_found(&err, missing::SECURITY_HUB_INACTIVE),
            }
        }
        EssentialEightProbe::SecurityHubFindings => aws_sdk_securityhub::Client::new(&config)
            .get_findings()
            .max_results(PROBE_PAGE)
            .send()
            .await
            .map(drop)
            .or_else(|err| granted_or_not_found(&err, missing::SECURITY_HUB_INACTIVE)),
    }
}

#[cfg(test)]
mod tests {
    use aws_sdk_securityhub::{
        operation::batch_get_security_controls::BatchGetSecurityControlsOutput,
        types::{
            ControlStatus, SecurityControl, UnprocessedErrorCode, UnprocessedSecurityControl,
            UpdateStatus,
        },
    };
    use aws_sdk_ssm::types::{ComplianceItem, ComplianceStatus};
    use chrono::{TimeZone, Utc};
    use serde_json::json;

    use super::{
        AwsHttpError, EssentialEightProbe, filter_log_events_probe_payload,
        http_granted_or_not_found, inspector_probe_answer, missing, parse_compliance_item,
        parse_filter_log_events_page, parse_inspector_account_status,
        parse_inspector_configuration, parse_inspector_coverage_page,
        parse_inspector_findings_page, parse_json_timestamp, parse_log_groups_page,
        parse_security_hub_controls_output, s3_bucket_url,
    };
    use crate::aws_connector::source::{CallError, LogEventsPage, SecurityHubControlStatus};

    #[test]
    fn http_probe_grants_only_on_documented_not_found_never_on_unknown_or_expired() {
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 404,
                    code: Some("ObjectLockConfigurationNotFoundError".to_owned()),
                },
                missing::S3_OBJECT_LOCK
            ),
            Ok(())
        );
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 403,
                    code: Some("AccessDenied".to_owned()),
                },
                missing::S3_OBJECT_LOCK
            ),
            Err(CallError::Denied)
        );
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 403,
                    code: Some("ExpiredTokenException".to_owned()),
                },
                missing::S3_OBJECT_LOCK
            ),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            http_granted_or_not_found(
                &AwsHttpError {
                    status: 400,
                    code: Some("SomeUnknownError".to_owned()),
                },
                missing::S3_OBJECT_LOCK
            ),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn inspector_and_logs_json_parsers_decode_fields_and_reject_malformed_shapes() {
        let status = parse_inspector_account_status(&json!({
            "accounts": [{
                "state": { "status": "ENABLED" },
                "resourceState": {
                    "ec2": { "status": "ENABLED" },
                    "ecr": { "status": "ENABLED" },
                    "lambda": { "status": "DISABLED" }
                }
            }]
        }))
        .unwrap();
        assert_eq!(status.account_status.as_deref(), Some("ENABLED"));
        assert_eq!(status.ec2_status.as_deref(), Some("ENABLED"));
        assert_eq!(status.lambda_status.as_deref(), Some("DISABLED"));

        let findings = parse_inspector_findings_page(&json!({
            "findings": [{
                "findingArn": "arn:aws:inspector2:ap-southeast-2:111122223333:finding/abc123",
                "status": "ACTIVE",
                "type": "PACKAGE_VULNERABILITY",
                "severity": "CRITICAL",
                "exploitAvailable": "YES",
                "fixAvailable": "YES",
                "firstObservedAt": "2026-12-01T00:00:00Z",
                "packageVulnerabilityDetails": {
                    "vulnerabilityId": "CVE-2026-0001",
                    "vendorSeverity": "Critical",
                    "vendorCreatedAt": 1796083200
                },
                "resources": [{ "type": "AWS_EC2_INSTANCE", "id": "i-0123456789abcdef0" }]
            }],
            "nextToken": "p2"
        }))
        .unwrap();
        assert_eq!(findings.items.len(), 1);
        assert_eq!(findings.items[0].id, "abc123");
        assert_eq!(
            findings.items[0].vulnerability_id.as_deref(),
            Some("CVE-2026-0001")
        );
        assert_eq!(findings.next.as_deref(), Some("p2"));

        let cov = parse_inspector_coverage_page(&json!({
            "coveredResources": [{
                "resourceId": "i-0123456789abcdef0",
                "resourceType": "AWS_EC2_INSTANCE",
                "scanType": "PACKAGE",
                "scanStatus": { "statusCode": "ACTIVE", "reason": "SUCCESSFUL" },
                "lastScannedAt": "2026-12-06T10:00:00Z"
            }]
        }))
        .unwrap();
        assert_eq!(cov.items[0].status_code.as_deref(), Some("ACTIVE"));

        let cfg = parse_inspector_configuration(&json!({
            "ecrConfiguration": { "rescanDurationState": { "rescanDuration": "DAYS_30" } },
            "ec2Configuration": {
                "scanModeState": {
                    "scanMode": "EC2_HYBRID",
                    "scanModeStatus": "SUCCESS"
                }
            }
        }));
        assert_eq!(cfg.ecr_rescan_duration.as_deref(), Some("DAYS_30"));
        assert_eq!(cfg.ec2_scan_mode.as_deref(), Some("EC2_HYBRID"));
        assert_eq!(cfg.ec2_scan_mode_status.as_deref(), Some("SUCCESS"));

        let cfg_pending = parse_inspector_configuration(&json!({
            "ec2Configuration": {
                "scanModeState": {
                    "scanMode": "EC2_SSM_AGENT_BASED",
                    "scanModeStatus": "PENDING"
                }
            }
        }));
        assert_eq!(cfg_pending.ecr_rescan_duration, None);
        assert_eq!(
            cfg_pending.ec2_scan_mode.as_deref(),
            Some("EC2_SSM_AGENT_BASED")
        );
        assert_eq!(cfg_pending.ec2_scan_mode_status.as_deref(), Some("PENDING"));

        let cfg_omitted = parse_inspector_configuration(&json!({}));
        assert_eq!(cfg_omitted.ecr_rescan_duration, None);
        assert_eq!(cfg_omitted.ec2_scan_mode, None);
        assert_eq!(cfg_omitted.ec2_scan_mode_status, None);

        let groups = parse_log_groups_page(&json!({
            "logGroups": [
                {
                    "logGroupName": "/aws/appcontrol",
                    "logGroupArn": "arn:aws:logs:us-east-1:111122223333:log-group:/aws/appcontrol",
                    "retentionInDays": 90,
                    "deletionProtectionEnabled": true,
                    "kmsKeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"
                },
                {
                    "logGroupName": "/aws/legacy",
                    "arn": "arn:aws:logs:us-east-1:111122223333:log-group:/aws/legacy:*"
                }
            ]
        }))
        .unwrap();
        assert_eq!(groups.items[0].retention_days, Some(90));
        assert_eq!(
            groups.items[0].arn.as_deref(),
            Some("arn:aws:logs:us-east-1:111122223333:log-group:/aws/appcontrol")
        );
        assert_eq!(groups.items[0].deletion_protection_enabled, Some(true));
        assert_eq!(
            groups.items[0].kms_key_id.as_deref(),
            Some("arn:aws:kms:us-east-1:111122223333:key/abc")
        );
        assert_eq!(
            groups.items[1].arn.as_deref(),
            Some("arn:aws:logs:us-east-1:111122223333:log-group:/aws/legacy:*")
        );
        assert_eq!(groups.items[1].deletion_protection_enabled, None);
        assert_eq!(groups.items[1].kms_key_id, None);
        assert_eq!(
            parse_log_groups_page(&json!({
                "logGroups": [{ "logGroupName": "/aws/bad", "deletionProtectionEnabled": "true" }]
            })),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_log_groups_page(&json!({})),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn json_timestamp_and_s3_url_helpers_handle_formats_safely() {
        let iso = parse_json_timestamp(Some(&json!("2026-12-06T12:00:00Z"))).unwrap();
        assert_eq!(iso, Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap());
        assert!(parse_json_timestamp(Some(&json!(1_796_558_400))).is_some());
        assert!(parse_json_timestamp(Some(&json!(-1.0))).is_none());

        assert_eq!(
            s3_bucket_url("prod-backups-au", "ap-southeast-2")
                .unwrap()
                .as_str(),
            "https://prod-backups-au.s3.ap-southeast-2.amazonaws.com/?object-lock"
        );
        assert_eq!(
            s3_bucket_url("prod.dotted.bucket", "ap-southeast-2")
                .unwrap()
                .as_str(),
            "https://s3.ap-southeast-2.amazonaws.com/prod.dotted.bucket?object-lock"
        );
        assert_eq!(
            s3_bucket_url("prod-backups-au", "evil.example.com#"),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            s3_bucket_url("../escape", "ap-southeast-2"),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            s3_bucket_url("bucket@evil.com", "ap-southeast-2"),
            Err(CallError::Unavailable)
        );
        assert!(EssentialEightProbe::of("backup:ListRestoreJobs").is_some());
        assert_eq!(EssentialEightProbe::of("ssm:GetParameter"), None);
        assert_eq!(EssentialEightProbe::of("logs:FilterLogEvents"), None);
        assert_eq!(
            filter_log_events_probe_payload("/aws/e8/windows-app-control"),
            json!({ "logGroupName": "/aws/e8/windows-app-control", "limit": 1 })
        );
        assert_eq!(
            EssentialEightProbe::of("securityhub:BatchGetSecurityControls"),
            Some(EssentialEightProbe::SecurityHubControls)
        );
        assert_eq!(
            EssentialEightProbe::of("backup:ListRestoreTestingPlans"),
            None
        );
        assert_eq!(
            EssentialEightProbe::of("backup:ListRestoreTestingSelections"),
            None
        );
        assert_eq!(EssentialEightProbe::of("s3:DeleteBucket"), None);
    }

    #[test]
    fn parse_inspector_account_status_checks_failed_accounts_and_requires_accounts_array() {
        assert_eq!(
            parse_inspector_account_status(&json!({
                "accounts": [],
                "failedAccounts": [{ "accountId": "111122223333", "errorCode": "ACCESS_DENIED" }]
            })),
            Err(CallError::Denied)
        );
        assert_eq!(
            parse_inspector_account_status(&json!({
                "accounts": [],
                "failedAccounts": [{ "accountId": "111122223333", "errorCode": "SSM_THROTTLED" }]
            })),
            Err(CallError::Throttled)
        );
        assert_eq!(
            parse_inspector_account_status(&json!({
                "accounts": [],
                "failedAccounts": [{ "accountId": "111122223333", "errorCode": "INTERNAL_ERROR" }]
            })),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            parse_inspector_account_status(&json!({})),
            Err(CallError::Unavailable)
        );
        let disabled = parse_inspector_account_status(&json!({ "accounts": [] })).unwrap();
        assert_eq!(disabled.account_status.as_deref(), Some("DISABLED"));
    }

    #[test]
    fn inspector_probes_handle_inactive_service_identically_and_catch_denied_failed_accounts() {
        let not_found = AwsHttpError {
            status: 404,
            code: Some("ResourceNotFoundException".to_owned()),
        };
        assert_eq!(inspector_probe_answer(Err(not_found.clone()), true), Ok(()));
        assert_eq!(inspector_probe_answer(Err(not_found), false), Ok(()));

        let denied = AwsHttpError {
            status: 403,
            code: Some("AccessDeniedException".to_owned()),
        };
        assert_eq!(
            inspector_probe_answer(Err(denied.clone()), true),
            Err(CallError::Denied)
        );
        assert_eq!(
            inspector_probe_answer(Err(denied), false),
            Err(CallError::Denied)
        );

        let failed_account_denied = json!({
            "accounts": [],
            "failedAccounts": [{ "accountId": "111122223333", "errorCode": "ACCESS_DENIED" }]
        });
        assert_eq!(
            inspector_probe_answer(Ok(failed_account_denied), true),
            Err(CallError::Denied)
        );
    }

    #[test]
    fn filter_log_events_parser_preserves_next_token_on_empty_pages() {
        assert_eq!(
            parse_filter_log_events_page(&json!({ "events": [], "nextToken": "tok-2" })),
            Ok(LogEventsPage {
                has_events: false,
                next: Some("tok-2".to_owned()),
            })
        );
        assert_eq!(
            parse_filter_log_events_page(&json!({ "events": [{ "message": "allowed" }] })),
            Ok(LogEventsPage {
                has_events: true,
                next: None,
            })
        );
        assert_eq!(
            parse_filter_log_events_page(&json!({})),
            Err(CallError::Unavailable)
        );
    }

    #[test]
    fn ssm_compliance_item_parser_preserves_association_id() {
        let item = ComplianceItem::builder()
            .compliance_type("Association")
            .resource_id("i-0123456789abcdef0")
            .id("assoc-wdac-001")
            .status(ComplianceStatus::Compliant)
            .build();
        let parsed = parse_compliance_item(&item).unwrap();
        assert_eq!(parsed.compliance_type, "Association");
        assert_eq!(parsed.resource_id, "i-0123456789abcdef0");
        assert_eq!(parsed.id.as_deref(), Some("assoc-wdac-001"));
        assert_eq!(parsed.status.as_deref(), Some("COMPLIANT"));

        let empty_id = ComplianceItem::builder()
            .compliance_type("Association")
            .resource_id("i-0123456789abcdef0")
            .id("")
            .status(ComplianceStatus::Compliant)
            .build();
        assert_eq!(parse_compliance_item(&empty_id).unwrap().id, None);
    }

    #[test]
    fn security_hub_controls_parser_maps_statuses_and_unprocessed_errors() {
        let ok_output = BatchGetSecurityControlsOutput::builder()
            .security_controls(
                SecurityControl::builder()
                    .security_control_id("Lambda.2")
                    .security_control_status(ControlStatus::Enabled)
                    .update_status(UpdateStatus::Ready)
                    .build(),
            )
            .unprocessed_ids(
                UnprocessedSecurityControl::builder()
                    .security_control_id("EKS.9")
                    .error_code(UnprocessedErrorCode::ResourceNotFound)
                    .build(),
            )
            .build();
        assert_eq!(
            parse_security_hub_controls_output(&ok_output).unwrap(),
            vec![
                SecurityHubControlStatus {
                    control_id: "EKS.9".to_owned(),
                    status: Some("NOT_FOUND".to_owned()),
                    update_status: None,
                },
                SecurityHubControlStatus {
                    control_id: "Lambda.2".to_owned(),
                    status: Some("ENABLED".to_owned()),
                    update_status: Some("READY".to_owned()),
                },
            ]
        );

        let denied_output = BatchGetSecurityControlsOutput::builder()
            .unprocessed_ids(
                UnprocessedSecurityControl::builder()
                    .security_control_id("Lambda.2")
                    .error_code(UnprocessedErrorCode::AccessDenied)
                    .build(),
            )
            .build();
        assert_eq!(
            parse_security_hub_controls_output(&denied_output),
            Err(CallError::Denied)
        );

        let throttled_output = BatchGetSecurityControlsOutput::builder()
            .unprocessed_ids(
                UnprocessedSecurityControl::builder()
                    .security_control_id("EKS.2")
                    .error_code(UnprocessedErrorCode::LimitExceeded)
                    .build(),
            )
            .build();
        assert_eq!(
            parse_security_hub_controls_output(&throttled_output),
            Err(CallError::Throttled)
        );
    }
}
