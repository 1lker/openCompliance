//! TDD unit tests for the 15 Google Cloud Essential Eight tests, error classification,
//! SSRF/URL validation, pagination/incompleteness, checked arithmetic, and normalization.

use std::{collections::HashMap, sync::Mutex};

use chrono::{Duration, TimeZone, Utc};
use reqwest::StatusCode;
use serde_json::{Value, json};

use super::{
    ALLOWED_BACKUP_VAULT_LOCATIONS, APP_CONTROL_LOG_WINDOW_HOURS,
    APP_CONTROL_POLICY_ASSIGNMENT_IDS, APPROVED_BACKUP_ADMIN_PRINCIPALS, BACKUP_BUCKETS,
    BACKUPDR_PLAN_COVERAGE_AND_JOBS, BACKUPDR_RESTORE_OPERATIONS, BACKUPDR_VAULT_IAM_CONTROLS,
    BACKUPDR_VAULT_IMMUTABILITY_LOCK, BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
    BUCKET_MIN_BACKUP_RETENTION_DAYS, CLOUD_LOGGING_APP_CONTROL_EVENTS, ESSENTIAL_EIGHT_CATALOG,
    EssentialEightSettings, JUDGES, LOGGING_BUCKET_AND_SINK_IMMUTABILITY, LOGGING_SINKS_AND_ALERTS,
    MAX_BACKUP_AGE_HOURS, OSCONFIG_APP_CONTROL_POLICIES, OSCONFIG_WINDOWS_INVENTORY, PARAMETERS,
    PLAN_MIN_BACKUP_RETENTION_DAYS, REQUIRE_BACKUP_VAULT_CMEK, RESTORE_TEST_INTERVAL_DAYS,
    RUNTIME_SUPPORT_DATE_OVERRIDES, SCC_THREAT_FINDINGS_TRIAGED, SCC_VULNERABILITY_SLA,
    STORAGE_BUCKET_LOCK_IMMUTABILITY, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES, V1_RULES,
    VAULT_MIN_BACKUP_RETENTION_DAYS, VM_OS_RELEASE_CURRENCY, VM_OS_RELEASE_CURRENCY_OVERRIDES,
    VM_OS_SUPPORT_DATE_OVERRIDES, VM_OS_VERSION_AND_EOL, VM_OS_VULNERABILITY_REMEDIATION_SLA,
    VULNERABILITY_SCANNING_CADENCE,
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, RuleIdentity, portable,
    },
    google_cloud::{
        Config, Parameters,
        collect::{
            self, APP_CONTROL_LOG_FILTER, AncestorPolicies, Project, SCC_THREAT_FILTER_QUERY,
            SCC_VULNERABILITY_FILTER_QUERY,
        },
        essential_eight_constants::{
            TimestampRelation, days_to_seconds, extract_os_policy_assignment_id, extract_zone,
            hours_to_seconds, normalize_gke_version_keys, normalize_list_lower,
            normalize_os_release, parse_protobuf_duration_seconds, parse_retention_seconds,
            timestamp_relation,
        },
        rules::{self, RULES},
        source::{
            APP_ENGINE, BACKUP_DR, CLOUD_FUNCTIONS, COMPUTE, CONTAINER, Fetch, IAM, LOGGING,
            MONITORING, OS_CONFIG, RESOURCE_MANAGER, Request, SECURITY_CENTER,
            SECURITY_CENTER_MANAGEMENT, SERVICE_USAGE, SQL_ADMIN, STORAGE, SourceError, TokenScope,
            WEB_SECURITY_SCANNER, classify, is_allowed_url, list_aggregated, list_all, list_post,
        },
    },
    test_settings::Value as SettingValue,
};

const PROJECT: &str = "northwind-prod-421";
const ZONE: &str = "australia-southeast1-a";
const LOCATION: &str = "australia-southeast1";

#[derive(Default)]
struct Recorded {
    responses: HashMap<String, Result<Value, SourceError>>,
    post_pages: HashMap<(String, Option<String>), Result<Value, SourceError>>,
    requests: Mutex<Vec<Request>>,
}

impl Recorded {
    fn set(&mut self, url: impl Into<String>, response: Result<Value, SourceError>) {
        self.responses.insert(url.into(), response);
    }

    fn set_post(
        &mut self,
        url: impl Into<String>,
        page_token: Option<&str>,
        response: Result<Value, SourceError>,
    ) {
        self.post_pages
            .insert((url.into(), page_token.map(str::to_owned)), response);
    }

    fn sent(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }
}

impl Fetch for Recorded {
    async fn fetch(&self, request: Request) -> Result<Value, SourceError> {
        let response = match &request {
            Request::Read { url, body, .. } => {
                let token = body["pageToken"].as_str().map(str::to_owned);
                self.post_pages
                    .get(&(url.clone(), token))
                    .or_else(|| self.responses.get(url))
                    .cloned()
                    .unwrap_or(Err(SourceError::NotFound))
            }
            Request::Get { url, .. } => self
                .responses
                .get(url)
                .cloned()
                .unwrap_or(Err(SourceError::NotFound)),
        };
        self.requests.lock().unwrap().push(request);
        response
    }
}

fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

fn project() -> Project {
    Project {
        id: PROJECT.to_owned(),
        name: "Northwind production".to_owned(),
        number: None,
        ancestors: None,
    }
}

fn org_project() -> Project {
    Project {
        id: PROJECT.to_owned(),
        name: "Northwind production".to_owned(),
        number: None,
        ancestors: Some(vec![
            "folders/77".to_owned(),
            "organizations/1234".to_owned(),
        ]),
    }
}

fn full_parameters() -> EssentialEightSettings {
    EssentialEightSettings::defaults()
        .with_approved_backup_admins(&["Group:Backup-Admins@Northwind.Example"])
        .with_app_control_policy_assignment_ids(&[" E8-App-Control "])
        .with_plan_min_backup_retention_days(30)
        .with_max_backup_age_hours(24)
        .with_restore_test_interval_days(90)
        .with_vault_min_backup_retention_days(30)
        .with_require_backup_vault_cmek(true)
        .with_allowed_backup_vault_locations(&["Australia-Southeast1"])
        .with_app_control_log_window_hours(24)
        .with_backup_buckets(&[" Northwind-Backups "])
        .with_bucket_min_backup_retention_days(30)
        .with_triage_min_severity("medium")
        .with_critical_triage_sla_hours(4)
        .with_high_triage_sla_hours(24)
        .with_medium_triage_sla_hours(72)
        .with_siem_sink_destinations(&[
            "logging.googleapis.com/projects/northwind-siem/locations/global/buckets/security",
        ])
        .with_log_alert_policies(&["Suspicious sudo"])
        .with_log_buckets(&["_Default"])
        .with_min_log_retention_days(30)
        .with_approved_log_admins(&["group:log-admins@northwind.example"])
}

fn e8_compliant() -> Recorded {
    let mut source = Recorded::default();
    let recent_2h = (now() - Duration::hours(2)).to_rfc3339();
    let recent_6h = (now() - Duration::hours(6)).to_rfc3339();
    let past_lock = (now() - Duration::days(60)).to_rfc3339();
    let restore_end = (now() - Duration::days(10)).to_rfc3339();

    // Baseline endpoints
    source.set(
        format!("{RESOURCE_MANAGER}/projects/{PROJECT}:getIamPolicy"),
        Ok(json!({ "bindings": [
            { "role": "roles/iam.securityReviewer", "members": ["serviceAccount:oc-reader@northwind-ops.iam.gserviceaccount.com"] },
            { "role": "roles/backupdr.admin", "members": [
                "group:backup-admins@northwind.example",
                "serviceAccount:service-123456789@gcp-sa-backupdr.iam.gserviceaccount.com"
            ] }
        ] })),
    );
    source.set(
        format!("{RESOURCE_MANAGER}/folders/77:getIamPolicy"),
        Ok(json!({ "bindings": [] })),
    );
    source.set(
        format!("{RESOURCE_MANAGER}/organizations/1234:getIamPolicy"),
        Ok(json!({ "bindings": [] })),
    );
    source.set(
        format!("{IAM}/projects/{PROJECT}/serviceAccounts"),
        Ok(json!({ "accounts": [] })),
    );
    source.set(
        format!("{STORAGE}/b?project={PROJECT}&projection=full"),
        Ok(json!({ "items": [
            {
                "name": "northwind-backups",
                "iamConfiguration": { "uniformBucketLevelAccess": { "enabled": true } },
                "retentionPolicy": {
                    "retentionPeriod": "2592000",
                    "effectiveTime": past_lock,
                    "isLocked": true
                }
            },
            {
                "name": "northwind-app-assets",
                "iamConfiguration": { "uniformBucketLevelAccess": { "enabled": true } }
            }
        ] })),
    );
    source.set(
        format!("{STORAGE}/b/northwind-backups/iam?optionsRequestedPolicyVersion=3"),
        Ok(json!({ "bindings": [] })),
    );
    source.set(
        format!("{STORAGE}/b/northwind-app-assets/iam?optionsRequestedPolicyVersion=3"),
        Ok(json!({ "bindings": [] })),
    );
    source.set(
        format!("{COMPUTE}/projects/{PROJECT}/global/networks"),
        Ok(json!({ "items": [{ "name": "production" }] })),
    );
    source.set(
        format!("{COMPUTE}/projects/{PROJECT}/global/firewalls"),
        Ok(json!({ "items": [] })),
    );
    source.set(
        format!("{SQL_ADMIN}/projects/{PROJECT}/instances"),
        Ok(json!({ "items": [] })),
    );

    // Backup and DR
    let vault_name = format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/prod-vault");
    let plan_name = format!("projects/{PROJECT}/locations/{LOCATION}/backupPlans/daily-prod-plan");
    source.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupVaults"),
        Ok(json!({ "backupVaults": [{
            "name": vault_name,
            "state": "ACTIVE",
            "accessRestriction": "WITHIN_PROJECT",
            "backupMinimumEnforcedRetentionDuration": "2592000s",
            "effectiveTime": past_lock,
            "encryptionConfig": {
                "kmsKeyName": format!("projects/{PROJECT}/locations/{LOCATION}/keyRings/kr/cryptoKeys/backup-key")
            }
        }] })),
    );
    source.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupPlans"),
        Ok(json!({ "backupPlans": [{
            "name": plan_name,
            "state": "ACTIVE",
            "backupRules": [{
                "ruleId": "daily-rule",
                "backupRetentionDays": 35
            }]
        }] })),
    );
    source.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupPlanAssociations"),
        Ok(json!({ "backupPlanAssociations": [{
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupPlanAssociations/assoc-1"),
            "state": "ACTIVE",
            "resource": format!("projects/{PROJECT}/zones/{ZONE}/instances/web-1"),
            "backupPlan": plan_name,
            "rulesConfigInfo": [{
                "ruleId": "daily-rule",
                "lastBackupState": "SUCCEEDED",
                "lastSuccessfulBackupConsistencyTime": recent_6h
            }]
        }] })),
    );
    source.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations"),
        Ok(json!({ "locations": [{
            "name": format!("projects/{PROJECT}/locations/{LOCATION}")
        }] })),
    );
    source.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/{LOCATION}/operations"),
        Ok(json!({ "operations": [{
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/operations/op-restore-1"),
            "done": true,
            "metadata": {
                "verb": "restore",
                "target": vault_name,
                "createTime": restore_end,
                "endTime": restore_end
            }
        }] })),
    );

    // Compute instances + OS Config
    source.set(
        format!("{COMPUTE}/projects/{PROJECT}/aggregated/instances"),
        Ok(json!({ "items": {
            format!("zones/{ZONE}"): {
                "instances": [
                    {
                        "id": "1001",
                        "name": "web-1",
                        "status": "RUNNING",
                        "zone": format!("https://www.googleapis.com/compute/v1/projects/{PROJECT}/zones/{ZONE}"),
                        "networkInterfaces": [{
                            "accessConfigs": [{ "natIP": "203.0.113.10" }]
                        }]
                    },
                    {
                        "id": "1002",
                        "name": "win-app-1",
                        "status": "RUNNING",
                        "zone": format!("https://www.googleapis.com/compute/v1/projects/{PROJECT}/zones/{ZONE}"),
                        "networkInterfaces": [{}]
                    }
                ]
            },
            "zones/us-east1-b": {
                "warning": { "code": "NO_RESULTS_ON_PAGE", "message": "There are no results for scope" }
            }
        } })),
    );
    source.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/vulnerabilityReports"),
        Ok(json!({ "vulnerabilityReports": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/vulnerabilityReport"),
                "updateTime": recent_2h,
                "vulnerabilities": [{
                    "createTime": recent_6h,
                    "availableInventoryItemIds": ["pkg-fix-1"],
                    "details": { "cve": "CVE-2026-1001", "severity": "CRITICAL" }
                }]
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/vulnerabilityReport"),
                "updateTime": recent_2h,
                "vulnerabilities": [{
                    "createTime": (now() - Duration::days(10)).to_rfc3339(),
                    "availableInventoryItemIds": ["pkg-fix-2"],
                    "details": { "cve": "CVE-2026-1002", "severity": "MEDIUM" }
                }]
            }
        ] })),
    );
    source.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"),
        Ok(json!({ "inventories": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/inventory"),
                "osInfo": { "shortName": "debian", "longName": "Debian GNU/Linux 12", "version": "12" },
                "updateTime": recent_2h,
                "items": {}
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/inventory"),
                "osInfo": { "shortName": "windows", "longName": "Microsoft Windows Server 2022", "version": "2022" },
                "updateTime": recent_2h,
                "items": {
                    "app-1": {
                        "installedPackage": {
                            "windowsApplication": {
                                "displayName": "Microsoft Edge",
                                "displayVersion": "131.0.0.0"
                            }
                        }
                    },
                    "app-2": {
                        "installedPackage": {
                            "windowsApplication": {
                                "displayName": "Microsoft .NET Framework 4.8",
                                "displayVersion": "4.8.09032"
                            }
                        }
                    }
                }
            }
        ] })),
    );
    source.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/osPolicyAssignments"),
        Ok(json!({ "osPolicyAssignments": [{
            "name": format!("projects/{PROJECT}/locations/{ZONE}/osPolicyAssignments/e8-app-control"),
            "osPolicies": [{ "id": "wdac-enforce", "mode": "ENFORCEMENT" }]
        }] })),
    );
    source.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/osPolicyAssignments/-/reports"),
        Ok(json!({ "osPolicyAssignmentReports": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/osPolicyAssignments/e8-app-control/report"),
                "instance": "1001",
                "osPolicyAssignment": format!("projects/{PROJECT}/locations/{ZONE}/osPolicyAssignments/e8-app-control@rev1"),
                "osPolicyCompliances": [{ "osPolicyId": "wdac-enforce", "complianceState": "COMPLIANT" }]
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/osPolicyAssignments/e8-app-control/report"),
                "instance": "1002",
                "osPolicyAssignment": format!("projects/{PROJECT}/locations/{ZONE}/osPolicyAssignments/e8-app-control@rev1"),
                "osPolicyCompliances": [{ "osPolicyId": "wdac-enforce", "complianceState": "COMPLIANT" }]
            }
        ] })),
    );

    // Service Usage & Web Security Scanner
    source.set(
        format!("{SERVICE_USAGE}/projects/{PROJECT}/services?filter=state:ENABLED"),
        Ok(json!({ "services": [
            { "name": format!("projects/{PROJECT}/services/containerscanning.googleapis.com"), "state": "ENABLED" },
            { "name": format!("projects/{PROJECT}/services/cloudfunctions.googleapis.com"), "state": "ENABLED" },
            { "name": format!("projects/{PROJECT}/services/appengine.googleapis.com"), "state": "ENABLED" },
            { "name": format!("projects/{PROJECT}/services/container.googleapis.com"), "state": "ENABLED" }
        ] })),
    );
    let scan_config = format!("projects/{PROJECT}/scanConfigs/daily-web");
    source.set(
        format!("{WEB_SECURITY_SCANNER}/projects/{PROJECT}/scanConfigs"),
        Ok(json!({ "scanConfigs": [{
            "name": scan_config,
            "startingUrls": ["https://app.northwind.example"],
            "schedule": { "intervalDurationDays": 1 }
        }] })),
    );
    source.set(
        format!("{WEB_SECURITY_SCANNER}/{scan_config}/scanRuns"),
        Ok(json!({ "scanRuns": [{
            "name": format!("{scan_config}/scanRuns/run-1"),
            "executionState": "FINISHED",
            "resultState": "SUCCESS",
            "endTime": recent_6h
        }] })),
    );

    // Security Command Center v2
    source.set(
        format!("{SECURITY_CENTER}/projects/{PROJECT}/sources/-/locations/-/findings?{SCC_VULNERABILITY_FILTER_QUERY}"),
        Ok(json!({ "listFindingsResults": [{
            "finding": {
                "name": format!("projects/{PROJECT}/sources/1/locations/global/findings/f1"),
                "resourceName": format!("//run.googleapis.com/projects/{PROJECT}/locations/{LOCATION}/services/api"),
                "state": "ACTIVE",
                "mute": "UNMUTED",
                "findingClass": "VULNERABILITY",
                "severity": "HIGH",
                "createTime": (now() - Duration::days(3)).to_rfc3339(),
                "vulnerability": {
                    "cve": {
                        "id": "CVE-2026-2001",
                        "upstreamFixAvailable": true,
                        "observedInTheWild": false,
                        "exploitationActivity": "NO_KNOWN"
                    }
                }
            }
        }] })),
    );

    // Cloud Logging
    source.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [{
            "name": "central-siem",
            "destination": "logging.googleapis.com/projects/northwind-siem/locations/global/buckets/security",
            "disabled": false
        }] })),
    );
    source.set_post(
        format!("{LOGGING}/entries:list"),
        None,
        Ok(json!({ "entries": [
            {
                "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
                "timestamp": recent_2h,
                "jsonPayload": {
                    "Channel": "Microsoft-Windows-AppLocker/EXE and DLL",
                    "EventID": 8002
                }
            },
            {
                "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
                "timestamp": recent_2h,
                "jsonPayload": {
                    "Channel": "Microsoft-Windows-CodeIntegrity/Operational",
                    "EventID": 3077
                }
            }
        ] })),
    );

    // Online service runtimes (Cloud Functions v2, App Engine, GKE)
    source.set(
        format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
        Ok(json!({ "functions": [{
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/functions/invoice-fn"),
            "state": "ACTIVE",
            "buildConfig": { "runtime": "python312" }
        }] })),
    );
    source.set(
        format!("{APP_ENGINE}/apps/{PROJECT}/services"),
        Ok(json!({ "services": [{ "id": "default", "name": format!("apps/{PROJECT}/services/default") }] })),
    );
    source.set(
        format!("{APP_ENGINE}/apps/{PROJECT}/services/default/versions"),
        Ok(json!({ "versions": [
            { "id": "v2", "runtime": "nodejs22", "servingStatus": "SERVING" },
            { "id": "v1-old", "runtime": "nodejs16", "servingStatus": "STOPPED" }
        ] })),
    );
    source.set(
        format!("{CONTAINER}/projects/{PROJECT}/locations/-/clusters"),
        Ok(json!({ "clusters": [{
            "name": "prod-gke",
            "currentMasterVersion": "1.35.2-gke.1100",
            "releaseChannel": { "channel": "REGULAR" }
        }] })),
    );

    // Security Command Center threat detection and one fresh threat finding.
    source.set(
        format!(
            "{SECURITY_CENTER_MANAGEMENT}/projects/{PROJECT}/locations/global/securityCenterServices"
        ),
        Ok(json!({ "securityCenterServices": [{
            "name": format!("projects/{PROJECT}/locations/global/securityCenterServices/event-threat-detection"),
            "intendedEnablementState": "ENABLED",
            "effectiveEnablementState": "ENABLED"
        }] })),
    );
    source.set(
        format!("{SECURITY_CENTER}/projects/{PROJECT}/sources/-/locations/-/findings?{SCC_THREAT_FILTER_QUERY}"),
        Ok(json!({ "listFindingsResults": [{
            "finding": {
                "name": format!("projects/{PROJECT}/sources/2/locations/global/findings/t1"),
                "category": "Persistence: IAM Anomalous Grant",
                "resourceName": format!("//cloudresourcemanager.googleapis.com/projects/{PROJECT}"),
                "state": "ACTIVE",
                "mute": "UNMUTED",
                "findingClass": "THREAT",
                "severity": "HIGH",
                "createTime": recent_2h
            }
        }] })),
    );

    // Cloud Logging: the _Default bucket is locked for 400 days.
    source.set(
        format!("{LOGGING}/projects/{PROJECT}/locations/-/buckets"),
        Ok(json!({ "buckets": [{
            "name": format!("projects/{PROJECT}/locations/global/buckets/_Default"),
            "lifecycleState": "ACTIVE",
            "locked": true,
            "retentionDays": 400
        }] })),
    );

    // Cloud Monitoring: one log-based alert policy that pages the on-call channel.
    source.set(
        format!("{MONITORING}/projects/{PROJECT}/alertPolicies"),
        Ok(json!({ "alertPolicies": [{
            "name": format!("projects/{PROJECT}/alertPolicies/41"),
            "displayName": "Suspicious sudo",
            "enabled": true,
            "conditions": [{
                "conditionMatchedLog": { "filter": "logName:\"syslog\" AND textPayload:\"sudo\"" }
            }],
            "notificationChannels": [format!("projects/{PROJECT}/notificationChannels/9")]
        }] })),
    );

    source
}

async fn run_with_times(
    source: &Recorded,
    proj: Project,
    e8_settings: &EssentialEightSettings,
    started_at: chrono::DateTime<Utc>,
    finished_at: chrono::DateTime<Utc>,
) -> Vec<CheckResult> {
    let snapshot = collect::snapshot(
        source,
        proj,
        &mut AncestorPolicies::default(),
        e8_settings.app_control_log_window_hours(),
        started_at,
    )
    .await;
    rules::results_with_settings(
        &snapshot,
        &Parameters::default(),
        e8_settings,
        started_at,
        finished_at,
    )
}

async fn run_with(
    source: &Recorded,
    proj: Project,
    e8_settings: &EssentialEightSettings,
) -> Vec<CheckResult> {
    run_with_times(source, proj, e8_settings, now(), now()).await
}

fn result_of(results: &[CheckResult], rule: RuleIdentity) -> &CheckResult {
    results
        .iter()
        .find(|result| result.collection().rule.id == rule.id)
        .unwrap_or_else(|| panic!("missing result for {}", rule.id))
}

fn outcome_of(
    results: &[CheckResult],
    rule: RuleIdentity,
) -> (Outcome, CoverageState, Vec<CoverageReason>) {
    let result = result_of(results, rule);
    (
        result.outcome(),
        result.collection().coverage.state(),
        result.collection().coverage.reasons().to_vec(),
    )
}

fn passed(results: &[CheckResult], rule: RuleIdentity) -> bool {
    outcome_of(results, rule) == (Outcome::Passed, CoverageState::Complete, Vec::new())
}

fn failed(results: &[CheckResult], rule: RuleIdentity) -> bool {
    outcome_of(results, rule).0 == Outcome::Failed
}

fn insufficient(results: &[CheckResult], rule: RuleIdentity) -> bool {
    outcome_of(results, rule).0 == Outcome::InsufficientEvidence
}

fn insufficient_with_reason(
    results: &[CheckResult],
    rule: RuleIdentity,
    reason: CoverageReason,
) -> bool {
    let (outcome, coverage, reasons) = outcome_of(results, rule);
    outcome == Outcome::InsufficientEvidence
        && coverage != CoverageState::Complete
        && reasons.contains(&reason)
}

// =========================================================================
// 1. Error classification, SSRF/URL validation, pagination, checked arithmetic
// =========================================================================

#[test]
fn classify_401_and_unauthenticated_is_not_missing_permission() {
    let cases = [
        (StatusCode::UNAUTHORIZED, json!({})),
        (
            StatusCode::UNAUTHORIZED,
            json!({ "error": { "code": 401, "status": "UNAUTHENTICATED", "message": "Request had invalid authentication credentials." } }),
        ),
        (
            StatusCode::FORBIDDEN,
            json!({ "error": { "code": 403, "status": "UNAUTHENTICATED", "details": [{ "reason": "ACCESS_TOKEN_EXPIRED" }] } }),
        ),
        (
            StatusCode::FORBIDDEN,
            json!({ "error": { "code": 403, "errors": [{ "reason": "authError" }] } }),
        ),
    ];
    for (status, body) in cases {
        let error = classify(status, &body);
        assert_eq!(error, SourceError::Unauthenticated, "body: {body}");
        assert_eq!(error.reason(), CoverageReason::SourceUnavailable);
        assert_ne!(error.reason(), CoverageReason::MissingPermission);
    }
}

#[test]
fn classify_403_distinguishes_api_disabled_rate_limit_permission_denied_and_unknown() {
    assert_eq!(
        classify(
            StatusCode::FORBIDDEN,
            &json!({ "error": { "status": "PERMISSION_DENIED", "details": [{ "reason": "SERVICE_DISABLED" }] } })
        ),
        SourceError::ApiDisabled
    );
    assert_eq!(
        classify(
            StatusCode::FORBIDDEN,
            &json!({ "error": { "errors": [{ "reason": "accessNotConfigured" }] } })
        ),
        SourceError::ApiDisabled
    );
    assert_eq!(
        classify(
            StatusCode::FORBIDDEN,
            &json!({ "error": { "status": "RESOURCE_EXHAUSTED", "details": [{ "reason": "RATE_LIMIT_EXCEEDED" }] } })
        ),
        SourceError::RateLimited
    );
    assert_eq!(
        classify(
            StatusCode::FORBIDDEN,
            &json!({ "error": { "status": "PERMISSION_DENIED", "details": [{ "reason": "IAM_PERMISSION_DENIED" }] } })
        ),
        SourceError::PermissionDenied
    );
    assert_eq!(
        classify(StatusCode::FORBIDDEN, &json!({})),
        SourceError::PermissionDenied
    );
    // An unknown 403 status never grants permission and is not misclassified as missing IAM permission.
    let unknown = classify(
        StatusCode::FORBIDDEN,
        &json!({ "error": { "status": "FAILED_PRECONDITION", "details": [{ "reason": "UNRECOGNIZED_VENDOR_CODE" }] } }),
    );
    assert_eq!(unknown, SourceError::Unavailable);
    assert_eq!(unknown.reason(), CoverageReason::SourceUnavailable);
}

#[test]
fn classify_403_maps_bigquery_legacy_access_denied_to_permission_denied() {
    // BigQuery REST API v2 returns HTTP 403 with legacy `error.errors[].reason = "accessDenied"`
    // (without gRPC `status: "PERMISSION_DENIED"`).
    // Reference: https://docs.cloud.google.com/bigquery/docs/troubleshoot-access-control
    let error = classify(
        StatusCode::FORBIDDEN,
        &json!({
            "error": {
                "code": 403,
                "message": "Access Denied: Dataset northwind-prod-421:analytics: User does not have bigquery.datasets.get permission.",
                "errors": [{
                    "domain": "global",
                    "reason": "accessDenied",
                    "message": "Access Denied: Dataset northwind-prod-421:analytics: User does not have bigquery.datasets.get permission."
                }]
            }
        }),
    );
    assert_eq!(error, SourceError::PermissionDenied);
    assert_eq!(error.reason(), CoverageReason::MissingPermission);
}

#[test]
fn classify_404_429_and_5xx_are_unreadable() {
    assert_eq!(
        classify(StatusCode::NOT_FOUND, &json!({})),
        SourceError::NotFound
    );
    assert_eq!(
        classify(StatusCode::TOO_MANY_REQUESTS, &json!({})),
        SourceError::RateLimited
    );
    assert_eq!(
        classify(StatusCode::INTERNAL_SERVER_ERROR, &json!({})),
        SourceError::Unavailable
    );
    assert_eq!(
        classify(StatusCode::SERVICE_UNAVAILABLE, &json!({})),
        SourceError::Unavailable
    );
}

#[test]
fn url_validation_and_read_methods_block_ssrf_and_mutations() {
    assert!(is_allowed_url(
        "https://backupdr.googleapis.com/v1/projects/p/locations/-/backupVaults"
    ));
    assert!(is_allowed_url(
        "https://logging.googleapis.com/v2/entries:list"
    ));
    assert!(!is_allowed_url(
        "http://backupdr.googleapis.com/v1/projects/p/locations/-/backupVaults"
    ));
    assert!(!is_allowed_url(
        "https://backupdr.googleapis.com:8443/v1/projects/p"
    ));
    assert!(!is_allowed_url(
        "https://user:pass@backupdr.googleapis.com/v1/projects/p"
    ));
    assert!(!is_allowed_url(
        "https://backupdr.googleapis.com.evil.example/v1/projects/p"
    ));
    assert!(!is_allowed_url(
        "http://metadata.google.internal/computeMetadata/v1/"
    ));
    assert!(!is_allowed_url("https://example.com/"));

    assert!(
        Request::Read {
            url: format!("{LOGGING}/entries:list"),
            body: json!({ "filter": APP_CONTROL_LOG_FILTER }),
            scope: TokenScope::Platform,
        }
        .is_read()
    );
    assert!(
        !Request::Read {
            url: format!("{LOGGING}/entries:write"),
            body: json!({}),
            scope: TokenScope::Platform,
        }
        .is_read()
    );
    assert!(
        !Request::Read {
            url: format!("{RESOURCE_MANAGER}/projects/{PROJECT}:setIamPolicy"),
            body: json!({}),
            scope: TokenScope::ReadOnly,
        }
        .is_read()
    );
}

#[tokio::test]
async fn pagination_and_incompleteness_helpers_detect_gaps_and_loops() {
    let mut source = Recorded::default();
    let vaults_url = format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupVaults");
    source.set(
        &vaults_url,
        Ok(json!({ "backupVaults": [], "unreachable": ["locations/europe-west9"] })),
    );
    let listed = list_all(&source, &vaults_url, "backupVaults", TokenScope::Platform).await;
    assert_eq!(listed.gaps, vec![SourceError::PartialListing]);

    let clusters_url = format!("{CONTAINER}/projects/{PROJECT}/locations/-/clusters");
    source.set(
        &clusters_url,
        Ok(json!({ "clusters": [], "missingZones": ["us-central1-f"] })),
    );
    let listed = list_all(&source, &clusters_url, "clusters", TokenScope::Platform).await;
    assert_eq!(listed.gaps, vec![SourceError::PartialListing]);

    let agg_url = format!("{COMPUTE}/projects/{PROJECT}/aggregated/instances");
    source.set(
        &agg_url,
        Ok(json!({ "items": {
            "zones/us-central1-a": { "instances": [{ "name": "vm-1" }] },
            "zones/us-central1-b": { "warning": { "code": "NO_RESULTS_ON_PAGE" } },
            "zones/europe-west3-a": { "warning": { "code": "UNREACHABLE" } }
        } })),
    );
    let agg = list_aggregated(&source, &agg_url, "instances", TokenScope::ReadOnly).await;
    assert_eq!(agg.items.len(), 1);
    assert_eq!(agg.gaps, vec![SourceError::PartialListing]);

    let log_url = format!("{LOGGING}/entries:list");
    source.set_post(
        &log_url,
        None,
        Ok(json!({ "entries": [{ "id": 1 }], "nextPageToken": "p2" })),
    );
    source.set_post(
        &log_url,
        Some("p2"),
        Ok(json!({ "entries": [{ "id": 2 }], "nextPageToken": "p2" })),
    );
    let logged = list_post(
        &source,
        &log_url,
        &json!({}),
        "entries",
        TokenScope::Platform,
    )
    .await;
    assert_eq!(logged.items.len(), 2);
    assert_eq!(logged.gaps, vec![SourceError::PaginationGap]);
}

#[test]
fn checked_arithmetic_and_normalization_reject_overflows_and_normalize_inputs() {
    assert_eq!(parse_protobuf_duration_seconds("2592000s"), Some(2_592_000));
    assert_eq!(
        parse_protobuf_duration_seconds(" 86400.500s "),
        Some(86_400)
    );
    assert_eq!(parse_protobuf_duration_seconds("-10s"), None);
    assert_eq!(parse_protobuf_duration_seconds("2592000"), None);
    assert_eq!(
        parse_protobuf_duration_seconds("99999999999999999999999s"),
        None
    );

    assert_eq!(parse_retention_seconds(&json!("2592000")), Some(2_592_000));
    assert_eq!(parse_retention_seconds(&json!(2_592_000)), Some(2_592_000));
    assert_eq!(parse_retention_seconds(&json!("-1")), None);
    assert_eq!(parse_retention_seconds(&json!(-5)), None);
    assert_eq!(
        parse_retention_seconds(&json!("99999999999999999999999")),
        None
    );

    assert_eq!(days_to_seconds(-1), None);
    assert_eq!(days_to_seconds(i64::MAX), None);
    assert_eq!(hours_to_seconds(-1), None);
    assert_eq!(hours_to_seconds(i64::MAX), None);

    assert_eq!(
        timestamp_relation(&(now() - Duration::hours(3)).to_rfc3339(), now()),
        Some(TimestampRelation::ElapsedSeconds(10_800))
    );
    assert_eq!(
        timestamp_relation(&(now() + Duration::hours(2)).to_rfc3339(), now()),
        Some(TimestampRelation::FutureSeconds(7_200))
    );
    assert_eq!(timestamp_relation("not-a-timestamp", now()), None);

    assert_eq!(
        normalize_list_lower(&[" B ".into(), "a".into(), "b".into(), " ".into()]),
        vec!["a".to_owned(), "b".to_owned()]
    );
    assert_eq!(
        normalize_os_release(" Debian ", " 12 "),
        Some("debian:12".to_owned())
    );
    assert_eq!(
        normalize_gke_version_keys(" 1.33.2-gke.1100 "),
        vec!["gke:1.33".to_owned(), "gke:1.33.2-gke.1100".to_owned()]
    );
    assert_eq!(
        extract_zone(
            "https://www.googleapis.com/compute/v1/projects/p/zones/Australia-Southeast1-A"
        ),
        Some("australia-southeast1-a".to_owned())
    );
    assert_eq!(
        extract_os_policy_assignment_id(
            "projects/p/locations/us-central1-a/osPolicyAssignments/E8-App-Control@rev-3"
        ),
        Some("e8-app-control".to_owned())
    );
    assert_eq!(
        extract_os_policy_assignment_id(
            "projects/p/locations/us-central1-a/ospolicyassignments/e8-app-control"
        ),
        Some("e8-app-control".to_owned())
    );
}

#[test]
fn essential_eight_catalog_rules_match_contract_and_exclude_ism_1810() {
    assert_eq!(ESSENTIAL_EIGHT_CATALOG.len(), 18);
    assert_eq!(RULES.len(), 37);
    assert_eq!(PARAMETERS.len(), 14);
    assert_eq!(JUDGES.len(), 14);
    assert_eq!(V1_RULES.len(), 10);
    for entry in ESSENTIAL_EIGHT_CATALOG {
        assert!(entry.rule.id.starts_with("google-cloud."));
        let has_v1 = V1_RULES.iter().any(|v1| v1.id == entry.rule.id);
        let expected_version = if has_v1 {
            format!("{}@2", entry.rule.id)
        } else {
            format!("{}@1", entry.rule.id)
        };
        assert_eq!(entry.rule.version, expected_version);
        assert!(entry.rule.check_prefix.starts_with("gcp-"));
        assert!(!entry.rule.permissions.is_empty());
        assert!(
            entry
                .rule
                .permissions
                .iter()
                .all(|permission| permission.ends_with(".list")
                    || permission.ends_with(".getIamPolicy")),
            "{} requests non-read permission",
            entry.rule.id
        );
        assert_eq!(
            entry.versions.first().map(|v| v.version),
            Some(entry.rule.version)
        );
        if has_v1 {
            assert_eq!(
                entry.versions.len(),
                2,
                "{} must keep @1 history",
                entry.rule.id
            );
            assert_eq!(entry.versions[1].version, format!("{}@1", entry.rule.id));
            assert!(
                !entry.how_to_fix.contains("OPEN_COMPLIANCE_GCP_"),
                "{} how_to_fix still references removed env var",
                entry.rule.id
            );
            let v2 = &entry.versions[0];
            for text in [
                v2.checks,
                v2.passes_when,
                v2.fails_when,
                v2.insufficient_when,
            ] {
                assert!(
                    !text.contains("OPEN_COMPLIANCE_GCP_"),
                    "{} @2 catalog text still references removed env var: {text}",
                    entry.rule.id
                );
            }
        } else {
            assert_eq!(entry.versions.len(), 1);
        }
        assert!(RULES.iter().any(|rule| rule.id == entry.rule.id));
        assert!(!entry.rule.id.contains("synchronisation"));
    }
}

#[tokio::test]
async fn fully_configured_compliant_project_passes_all_15_essential_eight_tests() {
    let source = e8_compliant();
    let results = run_with(&source, org_project(), &full_parameters()).await;
    assert_eq!(results.len(), RULES.len());
    for entry in ESSENTIAL_EIGHT_CATALOG {
        assert!(
            passed(&results, entry.rule),
            "{} did not pass",
            entry.rule.id
        );
    }
    assert!(source.sent().iter().all(Request::is_read));
    assert!(source.sent().iter().all(|req| is_allowed_url(req.url())));
}

// =========================================================================
// 2. Per-rule pass, fail, insufficient-evidence & error-classification tests
// =========================================================================

#[tokio::test]
async fn test_01_backupdr_vault_iam_controls() {
    let params = full_parameters();

    // Pass
    let source = e8_compliant();
    assert!(passed(
        &run_with(&source, org_project(), &params).await,
        BACKUPDR_VAULT_IAM_CONTROLS
    ));

    // Unset approved_backup_admin_principals -> insufficient_evidence
    assert!(insufficient(
        &run_with(&source, org_project(), &EssentialEightSettings::defaults()).await,
        BACKUPDR_VAULT_IAM_CONTROLS
    ));

    // Unconditional FAIL: UNRESTRICTED vault fails even with unset parameters
    let mut unrestricted = e8_compliant();
    unrestricted.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupVaults"),
        Ok(json!({ "backupVaults": [{ "name": "v1", "state": "ACTIVE", "accessRestriction": "UNRESTRICTED" }] })),
    );
    assert!(failed(
        &run_with(
            &unrestricted,
            org_project(),
            &EssentialEightSettings::defaults()
        )
        .await,
        BACKUPDR_VAULT_IAM_CONTROLS
    ));

    // Fail: unauthorized principal holds backupdr.restoreUser on inherited folder
    let mut inherited_fail = e8_compliant();
    inherited_fail.set(
        format!("{RESOURCE_MANAGER}/folders/77:getIamPolicy"),
        Ok(json!({ "bindings": [{ "role": "roles/backupdr.restoreUser", "members": ["user:bob@northwind.example"] }] })),
    );
    assert!(failed(
        &run_with(&inherited_fail, org_project(), &params).await,
        BACKUPDR_VAULT_IAM_CONTROLS
    ));

    // Insufficient evidence: 0 vaults, 403 PermissionDenied vs 401 Unauthenticated
    let mut no_vaults = e8_compliant();
    no_vaults.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupVaults"),
        Ok(json!({ "backupVaults": [] })),
    );
    assert!(insufficient(
        &run_with(&no_vaults, org_project(), &params).await,
        BACKUPDR_VAULT_IAM_CONTROLS
    ));

    let mut denied = e8_compliant();
    denied.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupVaults"),
        Err(SourceError::PermissionDenied),
    );
    assert!(insufficient_with_reason(
        &run_with(&denied, org_project(), &params).await,
        BACKUPDR_VAULT_IAM_CONTROLS,
        CoverageReason::MissingPermission
    ));

    let mut unauth = e8_compliant();
    unauth.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupVaults"),
        Err(SourceError::Unauthenticated),
    );
    let results = run_with(&unauth, org_project(), &params).await;
    assert!(insufficient_with_reason(
        &results,
        BACKUPDR_VAULT_IAM_CONTROLS,
        CoverageReason::SourceUnavailable
    ));
    assert!(
        !outcome_of(&results, BACKUPDR_VAULT_IAM_CONTROLS)
            .2
            .contains(&CoverageReason::MissingPermission)
    );

    // Unreadable backupVaults.list must not false-fail on project roles/owner
    let mut unread_vaults_with_owner = e8_compliant();
    unread_vaults_with_owner.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupVaults"),
        Err(SourceError::PermissionDenied),
    );
    unread_vaults_with_owner.set(
        format!("{RESOURCE_MANAGER}/projects/{PROJECT}:getIamPolicy"),
        Ok(json!({ "bindings": [{ "role": "roles/owner", "members": ["user:alice@northwind.example"] }] })),
    );
    assert!(insufficient_with_reason(
        &run_with(&unread_vaults_with_owner, org_project(), &params).await,
        BACKUPDR_VAULT_IAM_CONTROLS,
        CoverageReason::MissingPermission
    ));
}

#[tokio::test]
async fn unreadable_project_leaves_all_essential_eight_rules_unknown() {
    let source = Recorded::default();
    let results = run_with(&source, project(), &EssentialEightSettings::defaults()).await;
    for entry in ESSENTIAL_EIGHT_CATALOG {
        let (outcome, state, _) = outcome_of(&results, entry.rule);
        assert_eq!(outcome, Outcome::InsufficientEvidence, "{}", entry.rule.id);
        assert_eq!(state, CoverageState::Unknown, "{}", entry.rule.id);
    }
}

#[tokio::test]
async fn test_02_vm_os_vulnerability_remediation_sla() {
    let params = full_parameters();

    // Pass
    assert!(passed(
        &run_with(&e8_compliant(), project(), &params).await,
        VM_OS_VULNERABILITY_REMEDIATION_SLA
    ));

    // Fail: internet-facing CRITICAL > 48h (ISM-1877)
    let mut crit_overdue = e8_compliant();
    crit_overdue.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/vulnerabilityReports"),
        Ok(json!({ "vulnerabilityReports": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/vulnerabilityReport"),
                "updateTime": now().to_rfc3339(),
                "vulnerabilities": [{
                    "createTime": (now() - Duration::hours(49)).to_rfc3339(),
                    "availableInventoryItemIds": ["fix-1"],
                    "details": { "cve": "CVE-2026-9991", "severity": "CRITICAL" }
                }]
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/vulnerabilityReport"),
                "updateTime": now().to_rfc3339(),
                "vulnerabilities": []
            }
        ] })),
    );
    assert!(failed(
        &run_with(&crit_overdue, project(), &params).await,
        VM_OS_VULNERABILITY_REMEDIATION_SLA
    ));

    // Fail: internet-facing HIGH > 14d (ISM-1694)
    let mut high_15d = e8_compliant();
    high_15d.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/vulnerabilityReports"),
        Ok(json!({ "vulnerabilityReports": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/vulnerabilityReport"),
                "updateTime": now().to_rfc3339(),
                "vulnerabilities": [{
                    "createTime": (now() - Duration::days(15)).to_rfc3339(),
                    "availableInventoryItemIds": ["fix-2"],
                    "details": { "cve": "CVE-2026-9992", "severity": "HIGH" }
                }]
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/vulnerabilityReport"),
                "updateTime": now().to_rfc3339(),
                "vulnerabilities": []
            }
        ] })),
    );
    assert!(failed(
        &run_with(&high_15d, project(), &params).await,
        VM_OS_VULNERABILITY_REMEDIATION_SLA
    ));

    // Fail: internal MEDIUM > 30d (ISM-1695 / ISM-1902)
    let mut internal_31d = e8_compliant();
    internal_31d.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/vulnerabilityReports"),
        Ok(json!({ "vulnerabilityReports": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/vulnerabilityReport"),
                "updateTime": now().to_rfc3339(),
                "vulnerabilities": []
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/vulnerabilityReport"),
                "updateTime": now().to_rfc3339(),
                "vulnerabilities": [{
                    "createTime": (now() - Duration::days(31)).to_rfc3339(),
                    "availableInventoryItemIds": ["fix-3"],
                    "details": { "cve": "CVE-2026-9993", "severity": "MEDIUM" }
                }]
            }
        ] })),
    );
    assert!(failed(
        &run_with(&internal_31d, project(), &params).await,
        VM_OS_VULNERABILITY_REMEDIATION_SLA
    ));

    // Insufficient evidence: missing report for running VM & API disabled
    let mut missing_report = e8_compliant();
    missing_report.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/vulnerabilityReports"),
        Ok(json!({ "vulnerabilityReports": [] })),
    );
    assert!(insufficient(
        &run_with(&missing_report, project(), &params).await,
        VM_OS_VULNERABILITY_REMEDIATION_SLA
    ));

    let mut api_off = e8_compliant();
    api_off.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/vulnerabilityReports"),
        Err(SourceError::ApiDisabled),
    );
    assert!(insufficient_with_reason(
        &run_with(&api_off, project(), &params).await,
        VM_OS_VULNERABILITY_REMEDIATION_SLA,
        CoverageReason::SourceUnavailable
    ));
}

#[tokio::test]
async fn test_03_vulnerability_scanning_cadence() {
    let params = full_parameters();

    // Pass
    assert!(passed(
        &run_with(&e8_compliant(), project(), &params).await,
        VULNERABILITY_SCANNING_CADENCE
    ));

    // Fail: internet-facing VM report stale > 24h (ISM-1701)
    let mut stale_vm = e8_compliant();
    stale_vm.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/vulnerabilityReports"),
        Ok(json!({ "vulnerabilityReports": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/vulnerabilityReport"),
                "updateTime": (now() - Duration::hours(25)).to_rfc3339(),
                "vulnerabilities": []
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/vulnerabilityReport"),
                "updateTime": (now() - Duration::days(2)).to_rfc3339(),
                "vulnerabilities": []
            }
        ] })),
    );
    assert!(failed(
        &run_with(&stale_vm, project(), &params).await,
        VULNERABILITY_SCANNING_CADENCE
    ));

    // Fail: Web Security Scanner interval > 1 day (ISM-1698)
    let mut weekly_scanner = e8_compliant();
    weekly_scanner.set(
        format!("{WEB_SECURITY_SCANNER}/projects/{PROJECT}/scanConfigs"),
        Ok(json!({ "scanConfigs": [{
            "name": format!("projects/{PROJECT}/scanConfigs/daily-web"),
            "schedule": { "intervalDurationDays": 7 }
        }] })),
    );
    assert!(failed(
        &run_with(&weekly_scanner, project(), &params).await,
        VULNERABILITY_SCANNING_CADENCE
    ));

    // Fail: GKE clusters exist but containerscanning.googleapis.com is not enabled (ISM-1700)
    let mut no_container_scan = e8_compliant();
    no_container_scan.set(
        format!("{SERVICE_USAGE}/projects/{PROJECT}/services?filter=state:ENABLED"),
        Ok(json!({ "services": [
            { "name": format!("projects/{PROJECT}/services/container.googleapis.com"), "state": "ENABLED" }
        ] })),
    );
    assert!(failed(
        &run_with(&no_container_scan, project(), &params).await,
        VULNERABILITY_SCANNING_CADENCE
    ));

    // Insufficient evidence: scanner API permission denied & GKE cluster listing permission denied
    let mut denied = e8_compliant();
    denied.set(
        format!("{WEB_SECURITY_SCANNER}/projects/{PROJECT}/scanConfigs"),
        Err(SourceError::PermissionDenied),
    );
    assert!(insufficient_with_reason(
        &run_with(&denied, project(), &params).await,
        VULNERABILITY_SCANNING_CADENCE,
        CoverageReason::MissingPermission
    ));

    let mut gke_denied = e8_compliant();
    gke_denied.set(
        format!("{CONTAINER}/projects/{PROJECT}/locations/-/clusters"),
        Err(SourceError::PermissionDenied),
    );
    assert!(insufficient_with_reason(
        &run_with(&gke_denied, project(), &params).await,
        VULNERABILITY_SCANNING_CADENCE,
        CoverageReason::MissingPermission
    ));

    // GKE ApiDisabled is benign when container.googleapis.com is not enabled
    let mut gke_off = e8_compliant();
    gke_off.set(
        format!("{SERVICE_USAGE}/projects/{PROJECT}/services?filter=state:ENABLED"),
        Ok(json!({ "services": [
            { "name": format!("projects/{PROJECT}/services/containerscanning.googleapis.com"), "state": "ENABLED" }
        ] })),
    );
    gke_off.set(
        format!("{CONTAINER}/projects/{PROJECT}/locations/-/clusters"),
        Err(SourceError::ApiDisabled),
    );
    assert!(passed(
        &run_with(&gke_off, project(), &params).await,
        VULNERABILITY_SCANNING_CADENCE
    ));
}

#[tokio::test]
async fn test_04_scc_vulnerability_sla() {
    let params = full_parameters();

    // Pass
    assert!(passed(
        &run_with(&e8_compliant(), project(), &params).await,
        SCC_VULNERABILITY_SLA
    ));

    // Fail: non-critical finding with observedInTheWild = true older than 48h (ISM-1876)
    let mut exploited = e8_compliant();
    exploited.set(
        format!("{SECURITY_CENTER}/projects/{PROJECT}/sources/-/locations/-/findings?{SCC_VULNERABILITY_FILTER_QUERY}"),
        Ok(json!({ "listFindingsResults": [{
            "finding": {
                "name": "f-exploit",
                "resourceName": format!("//run.googleapis.com/projects/{PROJECT}/locations/{LOCATION}/services/api"),
                "state": "ACTIVE",
                "mute": "UNMUTED",
                "findingClass": "VULNERABILITY",
                "severity": "MEDIUM",
                "createTime": (now() - Duration::hours(50)).to_rfc3339(),
                "vulnerability": {
                    "cve": {
                        "id": "CVE-2026-5001",
                        "upstreamFixAvailable": true,
                        "observedInTheWild": true,
                        "exploitationActivity": "CONFIRMED"
                    }
                }
            }
        }] })),
    );
    assert!(failed(
        &run_with(&exploited, project(), &params).await,
        SCC_VULNERABILITY_SLA
    ));

    // Fail: internal non-critical finding older than 30 days (ISM-1693)
    let mut internal_old = e8_compliant();
    internal_old.set(
        format!("{SECURITY_CENTER}/projects/{PROJECT}/sources/-/locations/-/findings?{SCC_VULNERABILITY_FILTER_QUERY}"),
        Ok(json!({ "listFindingsResults": [{
            "finding": {
                "name": "f-internal",
                "resourceName": format!("//compute.googleapis.com/projects/{PROJECT}/zones/{ZONE}/instances/internal-1"),
                "state": "ACTIVE",
                "mute": "UNMUTED",
                "findingClass": "VULNERABILITY",
                "severity": "LOW",
                "createTime": (now() - Duration::days(31)).to_rfc3339(),
                "vulnerability": {
                    "cve": {
                        "id": "CVE-2026-5002",
                        "upstreamFixAvailable": true,
                        "observedInTheWild": false,
                        "exploitationActivity": "NO_KNOWN"
                    }
                }
            }
        }] })),
    );
    assert!(failed(
        &run_with(&internal_old, project(), &params).await,
        SCC_VULNERABILITY_SLA
    ));

    // Fail: non-critical online service finding older than 14 days (ISM-1690)
    let mut online_15d = e8_compliant();
    online_15d.set(
        format!("{SECURITY_CENTER}/projects/{PROJECT}/sources/-/locations/-/findings?{SCC_VULNERABILITY_FILTER_QUERY}"),
        Ok(json!({ "listFindingsResults": [{
            "finding": {
                "name": "f-online",
                "resourceName": format!("//run.googleapis.com/projects/{PROJECT}/locations/{LOCATION}/services/api"),
                "state": "ACTIVE",
                "mute": "UNMUTED",
                "findingClass": "VULNERABILITY",
                "severity": "HIGH",
                "createTime": (now() - Duration::days(15)).to_rfc3339(),
                "vulnerability": {
                    "cve": {
                        "id": "CVE-2026-5003",
                        "upstreamFixAvailable": true,
                        "observedInTheWild": false,
                        "exploitationActivity": "NO_KNOWN"
                    }
                }
            }
        }] })),
    );
    assert!(failed(
        &run_with(&online_15d, project(), &params).await,
        SCC_VULNERABILITY_SLA
    ));

    // Insufficient evidence: 401 unauthenticated vs 403 disabled
    let mut unauth = e8_compliant();
    unauth.set(
        format!("{SECURITY_CENTER}/projects/{PROJECT}/sources/-/locations/-/findings?{SCC_VULNERABILITY_FILTER_QUERY}"),
        Err(SourceError::Unauthenticated),
    );
    assert!(insufficient_with_reason(
        &run_with(&unauth, project(), &params).await,
        SCC_VULNERABILITY_SLA,
        CoverageReason::SourceUnavailable
    ));
}

#[tokio::test]
async fn test_05_osconfig_app_control_policies() {
    let params = full_parameters();

    // Pass
    assert!(passed(
        &run_with(&e8_compliant(), project(), &params).await,
        OSCONFIG_APP_CONTROL_POLICIES
    ));

    // Unset assignment parameter -> insufficient_evidence
    assert!(insufficient(
        &run_with(
            &e8_compliant(),
            project(),
            &EssentialEightSettings::defaults()
        )
        .await,
        OSCONFIG_APP_CONTROL_POLICIES
    ));

    // Fail: VM reports NON_COMPLIANT
    let mut non_compliant = e8_compliant();
    non_compliant.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/osPolicyAssignments/-/reports"),
        Ok(json!({ "osPolicyAssignmentReports": [
            {
                "instance": "1001",
                "osPolicyAssignment": format!("projects/{PROJECT}/locations/{ZONE}/osPolicyAssignments/e8-app-control@rev1"),
                "osPolicyCompliances": [{ "osPolicyId": "wdac-enforce", "complianceState": "NON_COMPLIANT" }]
            },
            {
                "instance": "1002",
                "osPolicyAssignment": format!("projects/{PROJECT}/locations/{ZONE}/osPolicyAssignments/e8-app-control@rev1"),
                "osPolicyCompliances": [{ "osPolicyId": "wdac-enforce", "complianceState": "COMPLIANT" }]
            }
        ] })),
    );
    assert!(failed(
        &run_with(&non_compliant, project(), &params).await,
        OSCONFIG_APP_CONTROL_POLICIES
    ));

    // Insufficient evidence: API disabled
    let mut disabled = e8_compliant();
    disabled.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/osPolicyAssignments"),
        Err(SourceError::ApiDisabled),
    );
    assert!(insufficient_with_reason(
        &run_with(&disabled, project(), &params).await,
        OSCONFIG_APP_CONTROL_POLICIES,
        CoverageReason::SourceUnavailable
    ));
}

#[tokio::test]
async fn test_06_osconfig_windows_inventory() {
    let params = full_parameters();

    // Pass (Edge + .NET 4.8 clean)
    assert!(passed(
        &run_with(&e8_compliant(), project(), &params).await,
        OSCONFIG_WINDOWS_INVENTORY
    ));

    // Fail: IE11 installed (ISM-1654)
    let mut ie11 = e8_compliant();
    ie11.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"),
        Ok(json!({ "inventories": [
            { "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/inventory"), "osInfo": { "shortName": "debian", "version": "12" }, "items": {} },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/inventory"),
                "osInfo": { "shortName": "windows", "version": "2022" },
                "items": {
                    "ie": { "installedPackage": { "windowsApplication": { "displayName": "Internet Explorer 11", "displayVersion": "11.0.9600" } } }
                }
            }
        ] })),
    );
    assert!(failed(
        &run_with(&ie11, project(), &params).await,
        OSCONFIG_WINDOWS_INVENTORY
    ));

    // Fail: .NET Framework 3.5 installed (ISM-1655)
    let mut net35 = e8_compliant();
    net35.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"),
        Ok(json!({ "inventories": [
            { "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/inventory"), "osInfo": { "shortName": "debian", "version": "12" }, "items": {} },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/inventory"),
                "osInfo": { "shortName": "windows", "version": "2022" },
                "items": {
                    "netfx": { "installedPackage": { "windowsApplication": { "displayName": "Microsoft .NET Framework 3.5 SP1", "displayVersion": "3.5.30729" } } }
                }
            }
        ] })),
    );
    assert!(failed(
        &run_with(&net35, project(), &params).await,
        OSCONFIG_WINDOWS_INVENTORY
    ));

    // Insufficient evidence: missing inventory for running VM
    let mut missing_inv = e8_compliant();
    missing_inv.set(
        format!(
            "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"
        ),
        Ok(json!({ "inventories": [] })),
    );
    assert!(insufficient(
        &run_with(&missing_inv, project(), &params).await,
        OSCONFIG_WINDOWS_INVENTORY
    ));
}

#[tokio::test]
async fn test_07_vm_os_version_and_eol() {
    let params = full_parameters();

    // Pass using shipped lifecycle catalog by default (even with support_date_overrides unset)
    assert!(passed(
        &run_with(
            &e8_compliant(),
            project(),
            &EssentialEightSettings::defaults()
        )
        .await,
        VM_OS_VERSION_AND_EOL
    ));
    assert!(passed(
        &run_with(&e8_compliant(), project(), &params).await,
        VM_OS_VERSION_AND_EOL
    ));

    // Fail: VM runs unsupported OS (debian:10, EOS 2024-06-30) via shipped catalog
    let mut eol_vm = e8_compliant();
    eol_vm.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"),
        Ok(json!({ "inventories": [
            { "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/inventory"), "osInfo": { "shortName": "debian", "version": "10" }, "items": {} },
            { "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/inventory"), "osInfo": { "shortName": "windows", "version": "2022" }, "items": {} }
        ] })),
    );
    assert!(failed(
        &run_with(&eol_vm, project(), &EssentialEightSettings::defaults()).await,
        VM_OS_VERSION_AND_EOL
    ));

    // Insufficient evidence: unmapped OS version not present in the shipped lifecycle catalog
    let mut unmapped = e8_compliant();
    unmapped.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"),
        Ok(json!({ "inventories": [
            { "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/inventory"), "osInfo": { "shortName": "custom-linux", "version": "1.0" }, "items": {} },
            { "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/inventory"), "osInfo": { "shortName": "windows", "version": "2022" }, "items": {} }
        ] })),
    );
    assert!(insufficient(
        &run_with(&unmapped, project(), &EssentialEightSettings::defaults()).await,
        VM_OS_VERSION_AND_EOL
    ));
}

#[tokio::test]
async fn test_08_backupdr_plan_coverage_and_jobs() {
    let params = full_parameters();

    // Pass
    assert!(passed(
        &run_with(&e8_compliant(), project(), &params).await,
        BACKUPDR_PLAN_COVERAGE_AND_JOBS
    ));

    // Unset retention/age parameters -> insufficient_evidence
    assert!(insufficient(
        &run_with(
            &e8_compliant(),
            project(),
            &EssentialEightSettings::defaults()
        )
        .await,
        BACKUPDR_PLAN_COVERAGE_AND_JOBS
    ));

    // Unconditional FAIL: lastBackupState == FAILED fails even with unset parameters
    let mut failed_job = e8_compliant();
    failed_job.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupPlanAssociations"),
        Ok(json!({ "backupPlanAssociations": [{
            "name": "assoc-1",
            "state": "ACTIVE",
            "resource": "vm-1",
            "backupPlan": format!("projects/{PROJECT}/locations/{LOCATION}/backupPlans/daily-prod-plan"),
            "rulesConfigInfo": [{ "ruleId": "daily-rule", "lastBackupState": "FAILED" }]
        }] })),
    );
    assert!(failed(
        &run_with(&failed_job, project(), &EssentialEightSettings::defaults()).await,
        BACKUPDR_PLAN_COVERAGE_AND_JOBS
    ));

    // Fail: retention below operator minimum
    let mut short_retention = e8_compliant();
    short_retention.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupPlans"),
        Ok(json!({ "backupPlans": [{
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupPlans/daily-prod-plan"),
            "state": "ACTIVE",
            "backupRules": [{ "ruleId": "daily-rule", "backupRetentionDays": 7 }]
        }] })),
    );
    assert!(failed(
        &run_with(&short_retention, project(), &params).await,
        BACKUPDR_PLAN_COVERAGE_AND_JOBS
    ));

    // Insufficient evidence: rule in FIRST_BACKUP_PENDING
    let mut pending = e8_compliant();
    pending.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupPlanAssociations"),
        Ok(json!({ "backupPlanAssociations": [{
            "name": "assoc-1",
            "state": "ACTIVE",
            "resource": "vm-1",
            "backupPlan": format!("projects/{PROJECT}/locations/{LOCATION}/backupPlans/daily-prod-plan"),
            "rulesConfigInfo": [{ "ruleId": "daily-rule", "lastBackupState": "FIRST_BACKUP_PENDING" }]
        }] })),
    );
    assert!(insufficient(
        &run_with(&pending, project(), &params).await,
        BACKUPDR_PLAN_COVERAGE_AND_JOBS
    ));
}

#[tokio::test]
async fn test_09_backupdr_restore_operations() {
    let params = full_parameters();

    // Pass
    assert!(passed(
        &run_with(&e8_compliant(), project(), &params).await,
        BACKUPDR_RESTORE_OPERATIONS
    ));

    // Unset restore_test_interval_days -> insufficient_evidence
    assert!(insufficient(
        &run_with(
            &e8_compliant(),
            project(),
            &EssentialEightSettings::defaults()
        )
        .await,
        BACKUPDR_RESTORE_OPERATIONS
    ));

    // Fail: only restore operations in window failed with error
    let mut failed_restore = e8_compliant();
    failed_restore.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/{LOCATION}/operations"),
        Ok(json!({ "operations": [{
            "name": "op-fail",
            "done": true,
            "error": { "code": 13, "message": "restore failed" },
            "metadata": { "verb": "restore", "endTime": (now() - Duration::days(5)).to_rfc3339() }
        }] })),
    );
    assert!(failed(
        &run_with(&failed_restore, project(), &params).await,
        BACKUPDR_RESTORE_OPERATIONS
    ));

    // Insufficient evidence: no restore operation in window (bounded LRO retention)
    let mut empty_ops = e8_compliant();
    empty_ops.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/{LOCATION}/operations"),
        Ok(json!({ "operations": [] })),
    );
    assert!(insufficient(
        &run_with(&empty_ops, project(), &params).await,
        BACKUPDR_RESTORE_OPERATIONS
    ));
}

#[tokio::test]
async fn test_10_backupdr_vault_immutability_lock() {
    // Unset min_backup_retention_days -> insufficient_evidence (no default in @2)
    let unset_results = run_with(
        &e8_compliant(),
        project(),
        &EssentialEightSettings::defaults(),
    )
    .await;
    assert!(insufficient(
        &unset_results,
        BACKUPDR_VAULT_IMMUTABILITY_LOCK
    ));
    let unset_obs = result_of(&unset_results, BACKUPDR_VAULT_IMMUTABILITY_LOCK);
    assert!(
        unset_obs
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("min_backup_retention_days")
                && obs.detail.contains("Settings page")),
        "unset retention must name parameter and Settings page: {:?}",
        unset_obs.observations()
    );
    // Passes when min_backup_retention_days is set and satisfied
    assert!(passed(
        &run_with(&e8_compliant(), project(), &full_parameters()).await,
        BACKUPDR_VAULT_IMMUTABILITY_LOCK
    ));

    // Fail: unlocked vault (no effectiveTime) fails even when min_backup_retention_days is unset
    let mut unlocked = e8_compliant();
    unlocked.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupVaults"),
        Ok(json!({ "backupVaults": [{
            "name": "v1",
            "state": "ACTIVE",
            "backupMinimumEnforcedRetentionDuration": "2592000s"
        }] })),
    );
    assert!(failed(
        &run_with(&unlocked, project(), &EssentialEightSettings::defaults()).await,
        BACKUPDR_VAULT_IMMUTABILITY_LOCK
    ));

    // Fail: future effectiveTime (lock not yet active)
    let mut future_lock = e8_compliant();
    future_lock.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupVaults"),
        Ok(json!({ "backupVaults": [{
            "name": "v1",
            "state": "ACTIVE",
            "backupMinimumEnforcedRetentionDuration": "2592000s",
            "effectiveTime": (now() + Duration::days(3)).to_rfc3339()
        }] })),
    );
    assert!(failed(
        &run_with(&future_lock, project(), &EssentialEightSettings::defaults()).await,
        BACKUPDR_VAULT_IMMUTABILITY_LOCK
    ));

    // Insufficient evidence: no active BackupVaults
    let mut no_vaults = e8_compliant();
    no_vaults.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupVaults"),
        Ok(json!({ "backupVaults": [] })),
    );
    assert!(insufficient(
        &run_with(&no_vaults, project(), &EssentialEightSettings::defaults()).await,
        BACKUPDR_VAULT_IMMUTABILITY_LOCK
    ));
}

#[tokio::test]
async fn test_11_backupdr_vault_security_and_resilience() {
    let params = full_parameters();

    // Pass
    assert!(passed(
        &run_with(&e8_compliant(), project(), &params).await,
        BACKUPDR_VAULT_SECURITY_AND_RESILIENCE
    ));

    // Unset resilience targets -> insufficient_evidence
    assert!(insufficient(
        &run_with(
            &e8_compliant(),
            project(),
            &EssentialEightSettings::defaults()
        )
        .await,
        BACKUPDR_VAULT_SECURITY_AND_RESILIENCE
    ));

    // Unconditional FAIL: UNRESTRICTED accessRestriction fails even with unset params
    let mut unrestricted = e8_compliant();
    unrestricted.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupVaults"),
        Ok(json!({ "backupVaults": [{
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/v1"),
            "state": "ACTIVE",
            "accessRestriction": "UNRESTRICTED",
            "backupMinimumEnforcedRetentionDuration": "2592000s"
        }] })),
    );
    assert!(failed(
        &run_with(
            &unrestricted,
            project(),
            &EssentialEightSettings::defaults()
        )
        .await,
        BACKUPDR_VAULT_SECURITY_AND_RESILIENCE
    ));

    // Fail: missing CMEK when required
    let mut no_cmek = e8_compliant();
    no_cmek.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupVaults"),
        Ok(json!({ "backupVaults": [{
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/backupVaults/v1"),
            "state": "ACTIVE",
            "accessRestriction": "WITHIN_PROJECT",
            "backupMinimumEnforcedRetentionDuration": "2592000s"
        }] })),
    );
    assert!(failed(
        &run_with(&no_cmek, project(), &params).await,
        BACKUPDR_VAULT_SECURITY_AND_RESILIENCE
    ));
}

#[tokio::test]
async fn test_12_cloud_logging_app_control_events() {
    let params = full_parameters();

    // Pass (genuine AppLocker allow 8002 + WDAC block 3077 entries + enabled sink)
    assert!(passed(
        &run_with(&e8_compliant(), project(), &params).await,
        CLOUD_LOGGING_APP_CONTROL_EVENTS
    ));

    // Unset lookback window -> insufficient_evidence
    assert!(insufficient(
        &run_with(
            &e8_compliant(),
            project(),
            &EssentialEightSettings::defaults()
        )
        .await,
        CLOUD_LOGGING_APP_CONTROL_EVENTS
    ));

    // Fail: only blocked events received (missing allowed events)
    let mut blocked_only = e8_compliant();
    blocked_only.set_post(
        format!("{LOGGING}/entries:list"),
        None,
        Ok(json!({ "entries": [{
            "logName": format!("projects/{PROJECT}/logs/Microsoft-Windows-CodeIntegrity%2FOperational"),
            "timestamp": (now() - Duration::hours(1)).to_rfc3339(),
            "jsonPayload": { "EventID": 3077 }
        }] })),
    );
    assert!(failed(
        &run_with(&blocked_only, project(), &params).await,
        CLOUD_LOGGING_APP_CONTROL_EVENTS
    ));

    // Unconditional FAIL: all sinks disabled
    let mut sinks_off = e8_compliant();
    sinks_off.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [{ "name": "siem", "disabled": true }] })),
    );
    assert!(failed(
        &run_with(&sinks_off, project(), &EssentialEightSettings::defaults()).await,
        CLOUD_LOGGING_APP_CONTROL_EVENTS
    ));

    // Pass: Linux fapolicyd allow + deny entries
    let mut fapolicyd = e8_compliant();
    fapolicyd.set_post(
        format!("{LOGGING}/entries:list"),
        None,
        Ok(json!({ "entries": [
            {
                "logName": format!("projects/{PROJECT}/logs/fapolicyd"),
                "timestamp": (now() - Duration::hours(1)).to_rfc3339(),
                "textPayload": "rule=1 dec=allow perm=execute auid=0"
            },
            {
                "logName": format!("projects/{PROJECT}/logs/fapolicyd"),
                "timestamp": (now() - Duration::hours(1)).to_rfc3339(),
                "textPayload": "rule=9 dec=deny perm=execute auid=1000"
            }
        ] })),
    );
    assert!(passed(
        &run_with(&fapolicyd, project(), &params).await,
        CLOUD_LOGGING_APP_CONTROL_EVENTS
    ));

    // Insufficient evidence: allowed-only events (zero blocked attempts observed in window)
    let mut allowed_only = e8_compliant();
    allowed_only.set_post(
        format!("{LOGGING}/entries:list"),
        None,
        Ok(json!({ "entries": [{
            "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
            "timestamp": (now() - Duration::hours(1)).to_rfc3339(),
            "jsonPayload": {
                "Channel": "Microsoft-Windows-AppLocker/EXE and DLL",
                "EventID": 8002
            }
        }] })),
    );
    assert!(insufficient(
        &run_with(&allowed_only, project(), &params).await,
        CLOUD_LOGGING_APP_CONTROL_EVENTS
    ));

    // Insufficient evidence: permission denied
    let mut denied = e8_compliant();
    denied.set_post(
        format!("{LOGGING}/entries:list"),
        None,
        Err(SourceError::PermissionDenied),
    );
    assert!(insufficient_with_reason(
        &run_with(&denied, project(), &params).await,
        CLOUD_LOGGING_APP_CONTROL_EVENTS,
        CoverageReason::MissingPermission
    ));
}

#[tokio::test]
async fn test_13_storage_bucket_lock_immutability() {
    let params = full_parameters();

    // Pass (non-backup bucket without lock does not fail)
    assert!(passed(
        &run_with(&e8_compliant(), project(), &params).await,
        STORAGE_BUCKET_LOCK_IMMUTABILITY
    ));

    // Unset backup_buckets -> insufficient_evidence
    assert!(insufficient(
        &run_with(
            &e8_compliant(),
            project(),
            &EssentialEightSettings::defaults()
        )
        .await,
        STORAGE_BUCKET_LOCK_IMMUTABILITY
    ));

    // Fail: designated backup bucket unlocked
    let mut unlocked = e8_compliant();
    unlocked.set(
        format!("{STORAGE}/b?project={PROJECT}&projection=full"),
        Ok(json!({ "items": [{
            "name": "northwind-backups",
            "retentionPolicy": { "retentionPeriod": "2592000", "isLocked": false }
        }] })),
    );
    assert!(failed(
        &run_with(&unlocked, project(), &params).await,
        STORAGE_BUCKET_LOCK_IMMUTABILITY
    ));

    // Insufficient evidence: API error on buckets.list
    let mut err = e8_compliant();
    err.set(
        format!("{STORAGE}/b?project={PROJECT}&projection=full"),
        Err(SourceError::PermissionDenied),
    );
    assert!(insufficient_with_reason(
        &run_with(&err, project(), &params).await,
        STORAGE_BUCKET_LOCK_IMMUTABILITY,
        CoverageReason::MissingPermission
    ));
}

#[tokio::test]
async fn test_14_unsupported_online_service_runtimes() {
    let params = full_parameters();

    // Pass via shipped lifecycle catalog by default (stopped App Engine nodejs16 version ignored;
    // active python312/nodejs22/gke:1.35 pass on 2026-12-06)
    assert!(passed(
        &run_with(
            &e8_compliant(),
            project(),
            &EssentialEightSettings::defaults()
        )
        .await,
        UNSUPPORTED_ONLINE_SERVICE_RUNTIMES
    ));
    assert!(passed(
        &run_with(&e8_compliant(), project(), &params).await,
        UNSUPPORTED_ONLINE_SERVICE_RUNTIMES
    ));

    // Fail: Cloud Function uses unsupported runtime python38 (EOS 2024-10-14)
    let mut old_fn = e8_compliant();
    old_fn.set(
        format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
        Ok(json!({ "functions": [{
            "name": "fn-old",
            "state": "ACTIVE",
            "buildConfig": { "runtime": "python38" }
        }] })),
    );
    assert!(failed(
        &run_with(&old_fn, project(), &EssentialEightSettings::defaults()).await,
        UNSUPPORTED_ONLINE_SERVICE_RUNTIMES
    ));

    // Fail: GKE cluster uses unsupported minor version 1.33 (EOS 2026-08-12 < 2026-12-06)
    let mut old_gke = e8_compliant();
    old_gke.set(
        format!("{CONTAINER}/projects/{PROJECT}/locations/-/clusters"),
        Ok(json!({ "clusters": [{ "name": "legacy-gke", "currentMasterVersion": "1.33.2-gke.1100" }] })),
    );
    assert!(failed(
        &run_with(&old_gke, project(), &EssentialEightSettings::defaults()).await,
        UNSUPPORTED_ONLINE_SERVICE_RUNTIMES
    ));

    // Fail: GKE cluster master upgraded (1.35), but node pool runs unsupported version 1.32
    let mut old_pool = e8_compliant();
    old_pool.set(
        format!("{CONTAINER}/projects/{PROJECT}/locations/-/clusters"),
        Ok(json!({ "clusters": [{
            "name": "prod-gke",
            "currentMasterVersion": "1.35.2-gke.1100",
            "nodePools": [
                { "name": "default-pool", "status": "RUNNING", "version": "1.35.2-gke.1100" },
                { "name": "legacy-pool", "status": "RUNNING", "version": "1.32.4-gke.100" }
            ]
        }] })),
    );
    assert!(failed(
        &run_with(&old_pool, project(), &EssentialEightSettings::defaults()).await,
        UNSUPPORTED_ONLINE_SERVICE_RUNTIMES
    ));

    // Insufficient evidence: unmapped runtime not in shipped lifecycle catalog
    let mut unmapped = e8_compliant();
    unmapped.set(
        format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
        Ok(json!({ "functions": [{
            "name": "fn-elixir",
            "state": "ACTIVE",
            "buildConfig": { "runtime": "elixir99" }
        }] })),
    );
    assert!(insufficient(
        &run_with(&unmapped, project(), &EssentialEightSettings::defaults()).await,
        UNSUPPORTED_ONLINE_SERVICE_RUNTIMES
    ));

    // App Engine 404 NotFound (no App Engine application initialized) is zero services, not a gap.
    let mut app_engine_uninitialized = e8_compliant();
    app_engine_uninitialized.set(
        format!("{APP_ENGINE}/apps/{PROJECT}/services"),
        Err(SourceError::NotFound),
    );
    assert!(passed(
        &run_with(&app_engine_uninitialized, project(), &params).await,
        UNSUPPORTED_ONLINE_SERVICE_RUNTIMES
    ));

    // Permission denied on an enabled runtime API still yields InsufficientEvidence.
    let mut app_engine_denied = e8_compliant();
    app_engine_denied.set(
        format!("{APP_ENGINE}/apps/{PROJECT}/services"),
        Err(SourceError::PermissionDenied),
    );
    assert!(insufficient_with_reason(
        &run_with(&app_engine_denied, project(), &params).await,
        UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
        CoverageReason::MissingPermission
    ));
}

#[test]
fn config_ignores_removed_essential_eight_env_vars() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let removed_e8: HashMap<String, String> = [
        (
            "APPROVED_BACKUP_ADMIN_PRINCIPALS",
            "group:backup@northwind.example",
        ),
        ("APP_CONTROL_POLICY_ASSIGNMENT_IDS", "e8-app-control"),
        ("SUPPORTED_OS_RELEASES", "debian:12"),
        ("UNSUPPORTED_OS_RELEASES", "debian:10"),
        ("MIN_BACKUP_RETENTION_DAYS", "0"),
        ("MAX_BACKUP_AGE_HOURS", "0"),
        ("RESTORE_TEST_INTERVAL_DAYS", "0"),
        ("REQUIRE_BACKUP_VAULT_CMEK", "maybe"),
        ("ALLOWED_BACKUP_VAULT_LOCATIONS", " , "),
        ("APP_CONTROL_LOG_WINDOW_HOURS", "0"),
        ("BACKUP_BUCKETS", "northwind-backups"),
        ("SUPPORTED_ONLINE_SERVICE_RUNTIMES", "python312"),
        ("UNSUPPORTED_ONLINE_SERVICE_RUNTIMES", "python38"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();

    // Setting only removed E8 env vars leaves the connector unconfigured (Ok(None)).
    assert!(
        Config::from_settings(&policy, true, |k| removed_e8.get(k).cloned())
            .unwrap()
            .is_none()
    );

    // Alongside valid baseline config, removed E8 env vars are ignored without error.
    let mut with_baseline = removed_e8;
    with_baseline.insert("WORKSPACE".to_owned(), "northwind".to_owned());
    with_baseline.insert("PROJECTS".to_owned(), PROJECT.to_owned());
    with_baseline.insert(
        "SERVICE_ACCOUNT".to_owned(),
        "oc-reader@northwind-ops.iam.gserviceaccount.com".to_owned(),
    );
    let cfg = Config::from_settings(&policy, true, |k| with_baseline.get(k).cloned())
        .unwrap()
        .expect("baseline GCP config must still load");
    assert_eq!(cfg.parameters, Parameters::default());
}

#[test]
fn whitespace_only_parameter_lists_are_rejected_by_accepts() {
    for param in [
        &APPROVED_BACKUP_ADMIN_PRINCIPALS,
        &APP_CONTROL_POLICY_ASSIGNMENT_IDS,
        &VM_OS_SUPPORT_DATE_OVERRIDES,
        &VM_OS_RELEASE_CURRENCY_OVERRIDES,
        &ALLOWED_BACKUP_VAULT_LOCATIONS,
        &BACKUP_BUCKETS,
        &RUNTIME_SUPPORT_DATE_OVERRIDES,
    ] {
        assert!(
            !param.accepts(&SettingValue::Names {
                names: vec!["   ".to_owned()],
            }),
            "{} must reject whitespace-only items",
            param.key
        );
    }
}

#[tokio::test]
async fn malformed_provider_resource_paths_are_rejected_and_never_fetched() {
    let mut source = e8_compliant();
    source.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations"),
        Ok(json!({ "locations": [{ "name": "projects/other-proj/locations/us-central1" }] })),
    );
    source.set(
        format!("{WEB_SECURITY_SCANNER}/projects/{PROJECT}/scanConfigs"),
        Ok(json!({ "scanConfigs": [{ "name": format!("projects/{PROJECT}/scanConfigs/../evil"), "schedule": { "intervalDurationDays": 1 } }] })),
    );
    source.set(
        format!("{APP_ENGINE}/apps/{PROJECT}/services"),
        Ok(json!({ "services": [{ "id": "default?inject=1" }] })),
    );
    let results = run_with(&source, project(), &full_parameters()).await;
    assert!(insufficient_with_reason(
        &results,
        BACKUPDR_RESTORE_OPERATIONS,
        CoverageReason::SourceUnavailable
    ));
    assert!(insufficient_with_reason(
        &results,
        VULNERABILITY_SCANNING_CADENCE,
        CoverageReason::SourceUnavailable
    ));
    assert!(insufficient_with_reason(
        &results,
        UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
        CoverageReason::SourceUnavailable
    ));
    assert!(!source.sent().iter().any(|req| {
        req.url().contains("other-proj")
            || req.url().contains("..")
            || req.url().contains("inject=1")
    }));
}

// =========================================================================
// 3. Review r2 P1 regression tests (281-5, 281-6, 281-7)
// =========================================================================

#[tokio::test]
async fn p1_281_5_window_unset_skips_entries_list_and_reports_insufficient_evidence() {
    let source = e8_compliant();
    let results = run_with(&source, project(), &EssentialEightSettings::defaults()).await;
    assert!(insufficient(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS));
    assert!(
        !source
            .sent()
            .iter()
            .any(|req| req.url().contains("entries:list")),
        "entries:list must not be called when app_control_log_window_hours is unset"
    );
}

#[tokio::test]
async fn p1_281_5_entries_list_filters_window_orders_newest_first_and_stops_early() {
    let mut source = e8_compliant();
    let params = full_parameters();
    let recent_1h = (now() - Duration::hours(1)).to_rfc3339();
    let recent_2h = (now() - Duration::hours(2)).to_rfc3339();
    source.set_post(
        format!("{LOGGING}/entries:list"),
        None,
        Ok(json!({
            "entries": [
                {
                    "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
                    "timestamp": recent_1h,
                    "jsonPayload": {
                        "Channel": "Microsoft-Windows-AppLocker/EXE and DLL",
                        "EventID": 8002
                    }
                },
                {
                    "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
                    "timestamp": recent_1h,
                    "jsonPayload": {
                        "Channel": "Microsoft-Windows-CodeIntegrity/Operational",
                        "EventID": 3077
                    }
                }
            ],
            "nextPageToken": "page-2"
        })),
    );
    source.set_post(
        format!("{LOGGING}/entries:list"),
        Some("page-2"),
        Ok(json!({
            "entries": [{
                "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
                "timestamp": recent_2h,
                "jsonPayload": {
                    "Channel": "Microsoft-Windows-AppLocker/EXE and DLL",
                    "EventID": 8002
                }
            }]
        })),
    );

    let results = run_with(&source, project(), &params).await;
    assert!(passed(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS));

    let sent = source.sent();
    let entries_bodies: Vec<&Value> = sent
        .iter()
        .filter_map(|req| match req {
            Request::Read { url, body, .. } if url.ends_with("/entries:list") => Some(body),
            _ => None,
        })
        .collect();
    assert_eq!(
        entries_bodies.len(),
        1,
        "entries:list must stop paginating as soon as allowed and blocked events are observed"
    );
    assert_eq!(
        entries_bodies[0]["orderBy"].as_str(),
        Some("timestamp desc"),
        "entries:list must query newest entries first"
    );
    let filter = entries_bodies[0]["filter"].as_str().unwrap_or_default();
    let expected_cutoff =
        (now() - Duration::hours(24)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    assert!(
        filter.contains("timestamp >=") && filter.contains(&expected_cutoff),
        "entries:list filter must bound timestamp to lookback window ({expected_cutoff}), got: {filter}"
    );
}

#[tokio::test]
async fn p1_281_5_ops_agent_windows_event_log_filter_and_channel_classification() {
    let params = full_parameters();
    let recent_1h = (now() - Duration::hours(1)).to_rfc3339();

    let mut ops_agent = e8_compliant();
    ops_agent.set_post(
        format!("{LOGGING}/entries:list"),
        None,
        Ok(json!({ "entries": [
            {
                "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
                "timestamp": recent_1h,
                "jsonPayload": {
                    "Channel": "Microsoft-Windows-AppLocker/EXE and DLL",
                    "EventID": 8002
                }
            },
            {
                "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
                "timestamp": recent_1h,
                "jsonPayload": {
                    "Channel": "Microsoft-Windows-CodeIntegrity/Operational",
                    "EventID": 3077
                }
            }
        ] })),
    );
    let results = run_with(&ops_agent, project(), &params).await;
    assert!(passed(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS));

    let sent = ops_agent.sent();
    let filter = sent
        .iter()
        .find_map(|req| match req {
            Request::Read { url, body, .. } if url.ends_with("/entries:list") => {
                body["filter"].as_str()
            }
            _ => None,
        })
        .unwrap_or_default();
    assert!(
        filter.contains("windows_event_log")
            && filter.contains("jsonPayload.Channel")
            && filter.contains("Microsoft-Windows-CodeIntegrity")
            && filter.contains("Microsoft-Windows-AppLocker"),
        "entries:list filter must match Ops Agent windows_event_log and jsonPayload.Channel, got: {filter}"
    );

    // Unrelated Windows Event Log channel (Application) sharing EventID 8002 must not count as allowed.
    let mut unrelated_channel = e8_compliant();
    unrelated_channel.set_post(
        format!("{LOGGING}/entries:list"),
        None,
        Ok(json!({ "entries": [
            {
                "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
                "timestamp": recent_1h,
                "jsonPayload": {
                    "Channel": "Application",
                    "EventID": 8002
                }
            },
            {
                "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
                "timestamp": recent_1h,
                "jsonPayload": {
                    "Channel": "Microsoft-Windows-CodeIntegrity/Operational",
                    "EventID": 3077
                }
            }
        ] })),
    );
    assert!(
        failed(
            &run_with(&unrelated_channel, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "unrelated Windows Event Log channel must not satisfy allowed execution evidence"
    );
}

#[tokio::test]
async fn p1_281_6_wdac_3076_3089_3099_are_never_classified_as_allowed_events() {
    let params = full_parameters();
    let recent_1h = (now() - Duration::hours(1)).to_rfc3339();
    let log_name = format!("projects/{PROJECT}/logs/windows_event_log");
    let channel = "Microsoft-Windows-CodeIntegrity/Operational";

    let cases: [(&str, Value); 4] = [
        (
            "3077 + paired 3089 signature metadata",
            json!({ "entries": [
                { "logName": log_name, "timestamp": recent_1h, "jsonPayload": { "Channel": channel, "EventID": 3077 } },
                { "logName": log_name, "timestamp": recent_1h, "jsonPayload": { "Channel": channel, "EventID": 3089 } }
            ] }),
        ),
        (
            "3076 audit-mode block alone",
            json!({ "entries": [
                { "logName": log_name, "timestamp": recent_1h, "jsonPayload": { "Channel": channel, "EventID": 3076 } }
            ] }),
        ),
        (
            "3076 audit-mode block + 3077 enforced block",
            json!({ "entries": [
                { "logName": log_name, "timestamp": recent_1h, "jsonPayload": { "Channel": channel, "EventID": 3076 } },
                { "logName": log_name, "timestamp": recent_1h, "jsonPayload": { "Channel": channel, "EventID": 3077 } }
            ] }),
        ),
        (
            "3077 enforced block + 3099 policy refreshed",
            json!({ "entries": [
                { "logName": log_name, "timestamp": recent_1h, "jsonPayload": { "Channel": channel, "EventID": 3077 } },
                { "logName": log_name, "timestamp": recent_1h, "jsonPayload": { "Channel": channel, "EventID": 3099 } }
            ] }),
        ),
    ];

    for (label, payload) in cases {
        let mut source = e8_compliant();
        source.set_post(format!("{LOGGING}/entries:list"), None, Ok(payload));
        assert!(
            failed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "WDAC case '{label}' must fail without genuine allowed-execution evidence"
        );
    }
}

#[tokio::test]
async fn p1_281_6_required_sink_and_unrelated_filter_sinks_do_not_count() {
    let params = full_parameters();
    let recent_1h = (now() - Duration::hours(1)).to_rfc3339();
    let valid_entries = json!({ "entries": [
        {
            "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
            "timestamp": recent_1h,
            "jsonPayload": {
                "Channel": "Microsoft-Windows-AppLocker/EXE and DLL",
                "EventID": 8002
            }
        },
        {
            "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
            "timestamp": recent_1h,
            "jsonPayload": {
                "Channel": "Microsoft-Windows-CodeIntegrity/Operational",
                "EventID": 3077
            }
        }
    ] });

    let invalid_sink_cases: [(&str, Value); 4] = [
        (
            "only _Required enabled while _Default disabled",
            json!({ "sinks": [
                {
                    "name": "_Required",
                    "disabled": false,
                    "filter": "LOG_ID(\"cloudaudit.googleapis.com/activity\") OR LOG_ID(\"cloudaudit.googleapis.com/system_event\")"
                },
                {
                    "name": "_Default",
                    "disabled": true,
                    "filter": ""
                }
            ] }),
        ),
        (
            "_Required never counts even with omitted filter",
            json!({ "sinks": [
                { "name": "_Required", "disabled": false }
            ] }),
        ),
        (
            "custom sink restricted solely to Cloud Audit Logs",
            json!({ "sinks": [
                {
                    "name": "audit-only-siem",
                    "disabled": false,
                    "filter": "logName:\"cloudaudit.googleapis.com\""
                }
            ] }),
        ),
        (
            "custom sink restricted solely to unrelated resource type",
            json!({ "sinks": [
                {
                    "name": "gke-only-siem",
                    "disabled": false,
                    "filter": "resource.type=\"k8s_cluster\""
                }
            ] }),
        ),
    ];

    for (label, sinks_payload) in invalid_sink_cases {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(sinks_payload),
        );
        source.set_post(
            format!("{LOGGING}/entries:list"),
            None,
            Ok(valid_entries.clone()),
        );
        assert!(
            failed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "sink case '{label}' must fail because no enabled sink routes application control logs"
        );
    }

    // Standard GCP _Default sink excluding only audit logs must still count and pass.
    let mut default_sink = e8_compliant();
    default_sink.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [
            {
                "name": "_Required",
                "disabled": false,
                "filter": "LOG_ID(\"cloudaudit.googleapis.com/activity\")"
            },
            {
                "name": "_Default",
                "disabled": false,
                "filter": "NOT LOG_ID(\"cloudaudit.googleapis.com/activity\") AND NOT LOG_ID(\"externalaudit.googleapis.com/activity\") AND NOT LOG_ID(\"cloudaudit.googleapis.com/system_event\") AND NOT LOG_ID(\"externalaudit.googleapis.com/system_event\") AND NOT LOG_ID(\"cloudaudit.googleapis.com/access_transparency\") AND NOT LOG_ID(\"externalaudit.googleapis.com/access_transparency\")"
            }
        ] })),
    );
    default_sink.set_post(format!("{LOGGING}/entries:list"), None, Ok(valid_entries));
    assert!(passed(
        &run_with(&default_sink, project(), &params).await,
        CLOUD_LOGGING_APP_CONTROL_EVENTS
    ));
}

#[tokio::test]
async fn p1_281_7_osconfig_proto3_omitted_fix_ids_are_unfixable_and_items_fix_is_enforced() {
    let params = full_parameters();
    let vuln_url =
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/vulnerabilityReports");
    let overdue_time = (now() - Duration::days(45)).to_rfc3339();
    let recent_update = now().to_rfc3339();

    // Proto3 JSON omits empty `availableInventoryItemIds`: unfixable CVE must NOT fail.
    let mut omitted_fix = e8_compliant();
    omitted_fix.set(
        vuln_url.as_str(),
        Ok(json!({ "vulnerabilityReports": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/vulnerabilityReport"),
                "updateTime": recent_update,
                "vulnerabilities": [{
                    "createTime": overdue_time,
                    "installedInventoryItemIds": ["pkg-installed-1"],
                    "details": { "cve": "CVE-2026-7001", "severity": "CRITICAL" }
                }]
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/vulnerabilityReport"),
                "updateTime": recent_update,
                "vulnerabilities": []
            }
        ] })),
    );
    assert!(
        passed(
            &run_with(&omitted_fix, project(), &params).await,
            VM_OS_VULNERABILITY_REMEDIATION_SLA
        ),
        "overdue CVE with proto3-omitted availableInventoryItemIds must be treated as unfixable"
    );

    // v1 `items[]` without `availableInventoryItemId`: unfixable CVE must NOT fail.
    let mut items_no_fix = e8_compliant();
    items_no_fix.set(
        vuln_url.as_str(),
        Ok(json!({ "vulnerabilityReports": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/vulnerabilityReport"),
                "updateTime": recent_update,
                "vulnerabilities": [{
                    "createTime": overdue_time,
                    "items": [{ "installedInventoryItemId": "pkg-installed-1" }],
                    "details": { "cve": "CVE-2026-7002", "severity": "CRITICAL" }
                }]
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/vulnerabilityReport"),
                "updateTime": recent_update,
                "vulnerabilities": []
            }
        ] })),
    );
    assert!(
        passed(
            &run_with(&items_no_fix, project(), &params).await,
            VM_OS_VULNERABILITY_REMEDIATION_SLA
        ),
        "overdue CVE with items[] lacking availableInventoryItemId must be treated as unfixable"
    );

    // v1 `items[].availableInventoryItemId` populated with legacy `availableInventoryItemIds: []`: MUST fail.
    let mut items_with_fix = e8_compliant();
    items_with_fix.set(
        vuln_url.as_str(),
        Ok(json!({ "vulnerabilityReports": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/vulnerabilityReport"),
                "updateTime": recent_update,
                "vulnerabilities": [{
                    "createTime": (now() - Duration::hours(49)).to_rfc3339(),
                    "availableInventoryItemIds": [],
                    "items": [{
                        "installedInventoryItemId": "pkg-installed-1",
                        "availableInventoryItemId": "pkg-fix-1"
                    }],
                    "details": { "cve": "CVE-2026-7003", "severity": "CRITICAL" }
                }]
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/vulnerabilityReport"),
                "updateTime": recent_update,
                "vulnerabilities": []
            }
        ] })),
    );
    assert!(
        failed(
            &run_with(&items_with_fix, project(), &params).await,
            VM_OS_VULNERABILITY_REMEDIATION_SLA
        ),
        "overdue CVE with items[].availableInventoryItemId must fail SLA check"
    );

    // Pure v1 `items[].availableInventoryItemId` populated with deprecated `availableInventoryItemIds` omitted: MUST fail.
    let mut items_only_fix = e8_compliant();
    items_only_fix.set(
        vuln_url.as_str(),
        Ok(json!({ "vulnerabilityReports": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/vulnerabilityReport"),
                "updateTime": recent_update,
                "vulnerabilities": [{
                    "createTime": (now() - Duration::hours(49)).to_rfc3339(),
                    "items": [{
                        "installedInventoryItemId": "pkg-installed-1",
                        "availableInventoryItemId": "pkg-fix-2"
                    }],
                    "details": { "cve": "CVE-2026-7004", "severity": "CRITICAL" }
                }]
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/vulnerabilityReport"),
                "updateTime": recent_update,
                "vulnerabilities": []
            }
        ] })),
    );
    assert!(
        failed(
            &run_with(&items_only_fix, project(), &params).await,
            VM_OS_VULNERABILITY_REMEDIATION_SLA
        ),
        "overdue CVE with pure v1 items[].availableInventoryItemId must fail SLA check"
    );
}

#[tokio::test]
async fn p1_281_7_scc_proto3_omitted_upstream_fix_and_non_cve_findings() {
    let params = full_parameters();
    let scc_url = format!(
        "{SECURITY_CENTER}/projects/{PROJECT}/sources/-/locations/-/findings?{SCC_VULNERABILITY_FILTER_QUERY}"
    );

    // Proto3 JSON omits `upstreamFixAvailable: false` on CVE findings -> unfixable, must PASS.
    let mut omitted_fix = e8_compliant();
    omitted_fix.set(
        scc_url.as_str(),
        Ok(json!({ "listFindingsResults": [{
            "finding": {
                "name": "f-unfixable-proto3",
                "resourceName": format!("//run.googleapis.com/projects/{PROJECT}/locations/{LOCATION}/services/api"),
                "state": "ACTIVE",
                "mute": "UNMUTED",
                "findingClass": "VULNERABILITY",
                "severity": "CRITICAL",
                "createTime": (now() - Duration::days(40)).to_rfc3339(),
                "vulnerability": {
                    "cve": {
                        "id": "CVE-2026-7771"
                    }
                }
            }
        }] })),
    );
    assert!(
        passed(
            &run_with(&omitted_fix, project(), &params).await,
            SCC_VULNERABILITY_SLA
        ),
        "CVE finding with proto3-omitted upstreamFixAvailable and no fixedPackage must be treated as unfixable"
    );

    // CVE finding with omitted `upstreamFixAvailable` but populated `fixedPackage` -> fixable and overdue, must FAIL.
    let mut fixed_pkg = e8_compliant();
    fixed_pkg.set(
        scc_url.as_str(),
        Ok(json!({ "listFindingsResults": [{
            "finding": {
                "name": "f-fixed-package",
                "resourceName": format!("//run.googleapis.com/projects/{PROJECT}/locations/{LOCATION}/services/api"),
                "state": "ACTIVE",
                "mute": "UNMUTED",
                "findingClass": "VULNERABILITY",
                "severity": "CRITICAL",
                "createTime": (now() - Duration::hours(49)).to_rfc3339(),
                "vulnerability": {
                    "cve": {
                        "id": "CVE-2026-7772"
                    },
                    "fixedPackage": {
                        "packageName": "openssl",
                        "packageType": "OS",
                        "packageVersion": "3.0.15-1"
                    }
                }
            }
        }] })),
    );
    assert!(
        failed(
            &run_with(&fixed_pkg, project(), &params).await,
            SCC_VULNERABILITY_SLA
        ),
        "overdue CVE finding with fixedPackage metadata must fail SLA check"
    );

    // Non-CVE Web Security Scanner XSS finding overdue (>14 days) -> must FAIL (not InsufficientEvidence).
    let mut non_cve_overdue = e8_compliant();
    non_cve_overdue.set(
        scc_url.as_str(),
        Ok(json!({ "listFindingsResults": [{
            "finding": {
                "name": "f-wss-xss-overdue",
                "category": "XSS_SCRIPTING",
                "resourceName": format!("//websecurityscanner.googleapis.com/projects/{PROJECT}/scanConfigs/daily-web"),
                "state": "ACTIVE",
                "mute": "UNMUTED",
                "findingClass": "VULNERABILITY",
                "severity": "HIGH",
                "createTime": (now() - Duration::days(15)).to_rfc3339()
            }
        }] })),
    );
    assert!(
        failed(
            &run_with(&non_cve_overdue, project(), &params).await,
            SCC_VULNERABILITY_SLA
        ),
        "overdue non-CVE VULNERABILITY finding must fail SLA check instead of InsufficientEvidence"
    );

    // Non-CVE Web Security Scanner XSS finding within 14-day SLA -> must PASS.
    let mut non_cve_fresh = e8_compliant();
    non_cve_fresh.set(
        scc_url.as_str(),
        Ok(json!({ "listFindingsResults": [{
            "finding": {
                "name": "f-wss-xss-fresh",
                "category": "XSS_SCRIPTING",
                "resourceName": format!("//websecurityscanner.googleapis.com/projects/{PROJECT}/scanConfigs/daily-web"),
                "state": "ACTIVE",
                "mute": "UNMUTED",
                "findingClass": "VULNERABILITY",
                "severity": "HIGH",
                "createTime": (now() - Duration::days(3)).to_rfc3339()
            }
        }] })),
    );
    assert!(
        passed(
            &run_with(&non_cve_fresh, project(), &params).await,
            SCC_VULNERABILITY_SLA
        ),
        "non-CVE VULNERABILITY finding within SLA must pass"
    );
}

// =========================================================================
// 4. Review r2 P2 & edge-case tests (281-5, 281-6, 281-8 seam, 281-16)
// =========================================================================

#[tokio::test]
async fn p1_281_5_entries_list_paginates_until_both_classes_seen_without_page_cap() {
    let mut source = e8_compliant();
    let params = full_parameters();
    let recent = (now() - Duration::hours(1)).to_rfc3339();
    let log_url = format!("{LOGGING}/entries:list");
    let win_log = format!("projects/{PROJECT}/logs/windows_event_log");

    source.set_post(
        log_url.as_str(),
        None,
        Ok(json!({
            "entries": [{
                "logName": win_log,
                "timestamp": recent,
                "jsonPayload": {
                    "Channel": "Microsoft-Windows-AppLocker/EXE and DLL",
                    "EventID": 8002
                }
            }],
            "nextPageToken": "p2"
        })),
    );
    source.set_post(
        log_url.as_str(),
        Some("p2"),
        Ok(json!({
            "entries": [{
                "logName": win_log,
                "timestamp": recent,
                "jsonPayload": {
                    "Channel": "Microsoft-Windows-CodeIntegrity/Operational",
                    "EventID": 3089
                }
            }],
            "nextPageToken": "p3"
        })),
    );
    source.set_post(
        log_url.as_str(),
        Some("p3"),
        Ok(json!({
            "entries": [{
                "logName": win_log,
                "timestamp": recent,
                "jsonPayload": {
                    "Channel": "Microsoft-Windows-CodeIntegrity/Operational",
                    "EventID": 3077
                }
            }],
            "nextPageToken": "p4"
        })),
    );
    source.set_post(log_url.as_str(), Some("p4"), Ok(json!({ "entries": [] })));

    let results = run_with(&source, project(), &params).await;
    assert!(passed(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS));

    let entry_calls = source
        .sent()
        .iter()
        .filter(|req| req.url().ends_with("/entries:list"))
        .count();
    assert_eq!(
        entry_calls, 3,
        "entries:list must paginate through page 3 to find blocked event and stop before page 4"
    );
}

#[tokio::test]
async fn p1_281_6_custom_sinks_filter_semantics_and_exclusions() {
    let params = full_parameters();

    let passing_sinks: [(&str, Value); 3] = [
        (
            "Ops Agent windows_event_log + Channel filter",
            json!({ "sinks": [{
                "name": "ops-agent-siem",
                "disabled": false,
                "filter": "logName:\"logs/windows_event_log\" AND jsonPayload.Channel:(\"Microsoft-Windows-CodeIntegrity\" OR \"Microsoft-Windows-AppLocker\")"
            }] }),
        ),
        (
            "project-qualified windows_event_log exact match",
            json!({ "sinks": [{
                "name": "project-win-siem",
                "disabled": false,
                "filter": format!("logName=\"projects/{PROJECT}/logs/windows_event_log\"")
            }] }),
        ),
        (
            "gce_instance sink excluding only Cloud Audit Data Access",
            json!({ "sinks": [{
                "name": "vm-siem",
                "disabled": false,
                "filter": "resource.type=\"gce_instance\"",
                "exclusions": [{
                    "name": "drop-data-access",
                    "disabled": false,
                    "filter": "LOG_ID(\"cloudaudit.googleapis.com/data_access\")"
                }]
            }] }),
        ),
    ];

    for (label, sinks_payload) in passing_sinks {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(sinks_payload),
        );
        assert!(
            passed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "valid sink case '{label}' must pass"
        );
    }

    let failing_sinks: [(&str, Value); 4] = [
        (
            "severity >= ERROR drops INFO allowed execution events",
            json!({ "sinks": [{
                "name": "errors-only",
                "disabled": false,
                "filter": "severity >= ERROR"
            }] }),
        ),
        (
            "Ops Agent filter restricted to System channel",
            json!({ "sinks": [{
                "name": "sys-only",
                "disabled": false,
                "filter": "logName:\"logs/windows_event_log\" AND jsonPayload.Channel=\"System\""
            }] }),
        ),
        (
            "empty inclusion filter with active gce_instance exclusion",
            json!({ "sinks": [{
                "name": "drop-gce-events",
                "disabled": false,
                "filter": "",
                "exclusions": [{
                    "name": "exclude-gce",
                    "disabled": false,
                    "filter": "resource.type=\"gce_instance\""
                }]
            }] }),
        ),
        (
            "project-qualified logName for a different project",
            json!({ "sinks": [{
                "name": "wrong-project",
                "disabled": false,
                "filter": "logName=\"projects/other-proj-999/logs/windows_event_log\""
            }] }),
        ),
    ];

    for (label, sinks_payload) in failing_sinks {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(sinks_payload),
        );
        assert!(
            failed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "invalid sink case '{label}' must fail"
        );
    }
}

#[tokio::test]
async fn p1_281_8_opt_in_log_entries_denied_helper_distinguishes_opt_in_from_required_sinks() {
    let params = full_parameters();

    // Only opt-in entries:list PermissionDenied (sinks readable) -> true
    let mut opt_in_denied = e8_compliant();
    opt_in_denied.set_post(
        format!("{LOGGING}/entries:list"),
        None,
        Err(SourceError::PermissionDenied),
    );
    let snap = collect::snapshot(
        &opt_in_denied,
        project(),
        &mut AncestorPolicies::default(),
        params.app_control_log_window_hours(),
        now(),
    )
    .await;
    assert!(snap.only_opt_in_log_entries_denied());

    // Required sinks.list also denied -> false (must degrade connector health)
    let mut sinks_denied = opt_in_denied;
    sinks_denied.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Err(SourceError::PermissionDenied),
    );
    let snap = collect::snapshot(
        &sinks_denied,
        project(),
        &mut AncestorPolicies::default(),
        params.app_control_log_window_hours(),
        now(),
    )
    .await;
    assert!(!snap.only_opt_in_log_entries_denied());

    // RateLimited on entries:list -> false (transient error, not missing opt-in permission)
    let mut rate_limited = e8_compliant();
    rate_limited.set_post(
        format!("{LOGGING}/entries:list"),
        None,
        Err(SourceError::RateLimited),
    );
    let snap = collect::snapshot(
        &rate_limited,
        project(),
        &mut AncestorPolicies::default(),
        params.app_control_log_window_hours(),
        now(),
    )
    .await;
    assert!(!snap.only_opt_in_log_entries_denied());
}

#[tokio::test]
async fn p2_281_16_disabled_optional_runtime_apis_are_not_queried_and_pass() {
    let params = full_parameters();

    // Project using only GKE: App Engine and Cloud Functions are disabled in Service Usage.
    let mut gke_only = e8_compliant();
    gke_only.set(
        format!("{SERVICE_USAGE}/projects/{PROJECT}/services?filter=state:ENABLED"),
        Ok(json!({ "services": [
            { "name": format!("projects/{PROJECT}/services/containerscanning.googleapis.com"), "state": "ENABLED" },
            { "name": format!("projects/{PROJECT}/services/container.googleapis.com"), "state": "ENABLED" }
        ] })),
    );
    gke_only.set(
        format!("{APP_ENGINE}/apps/{PROJECT}/services"),
        Err(SourceError::ApiDisabled),
    );
    gke_only.set(
        format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
        Err(SourceError::ApiDisabled),
    );

    let results = run_with(&gke_only, project(), &params).await;
    assert!(passed(&results, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));
    let sent = gke_only.sent();
    assert!(
        !sent.iter().any(|req| req.url().starts_with(APP_ENGINE)),
        "disabled appengine.googleapis.com must not be queried"
    );
    assert!(
        !sent
            .iter()
            .any(|req| req.url().starts_with(CLOUD_FUNCTIONS)),
        "disabled cloudfunctions.googleapis.com must not be queried"
    );
    assert!(
        sent.iter().any(|req| req.url().starts_with(CONTAINER)),
        "enabled container.googleapis.com must still be queried"
    );

    // VM-only project: none of the 3 runtime APIs are enabled -> none queried, passes cleanly.
    let mut vm_only = e8_compliant();
    vm_only.set(
        format!("{SERVICE_USAGE}/projects/{PROJECT}/services?filter=state:ENABLED"),
        Ok(json!({ "services": [] })),
    );
    vm_only.set(
        format!("{APP_ENGINE}/apps/{PROJECT}/services"),
        Err(SourceError::NotFound),
    );
    vm_only.set(
        format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
        Err(SourceError::ApiDisabled),
    );
    vm_only.set(
        format!("{CONTAINER}/projects/{PROJECT}/locations/-/clusters"),
        Err(SourceError::ApiDisabled),
    );
    let results = run_with(&vm_only, project(), &params).await;
    assert!(passed(&results, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));
    let sent = vm_only.sent();
    assert!(
        !sent.iter().any(|req| {
            req.url().starts_with(APP_ENGINE)
                || req.url().starts_with(CLOUD_FUNCTIONS)
                || req.url().starts_with(CONTAINER)
        }),
        "disabled optional runtime APIs must not be queried when enabled_services is readable"
    );

    // When Service Usage cannot be read, optional runtime APIs are still queried (fail-closed).
    let mut su_denied = e8_compliant();
    su_denied.set(
        format!("{SERVICE_USAGE}/projects/{PROJECT}/services?filter=state:ENABLED"),
        Err(SourceError::PermissionDenied),
    );
    su_denied.set(
        format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
        Err(SourceError::ApiDisabled),
    );
    assert!(insufficient_with_reason(
        &run_with(&su_denied, project(), &params).await,
        UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
        CoverageReason::SourceUnavailable
    ));
}

#[tokio::test]
async fn p2_281_16_app_engine_404_not_found_treated_as_zero_services_not_gap() {
    let params = full_parameters();

    // App Engine API enabled in Service Usage, but no App Engine application initialized -> 404.
    let mut no_app = e8_compliant();
    no_app.set(
        format!("{APP_ENGINE}/apps/{PROJECT}/services"),
        Err(SourceError::NotFound),
    );
    let results = run_with(&no_app, project(), &params).await;
    assert!(passed(&results, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));
    assert_eq!(
        outcome_of(&results, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES).1,
        CoverageState::Complete
    );

    // A 404 on versions of an existing service is still a genuine coverage gap.
    let mut missing_versions = e8_compliant();
    missing_versions.set(
        format!("{APP_ENGINE}/apps/{PROJECT}/services/default/versions"),
        Err(SourceError::NotFound),
    );
    assert!(insufficient_with_reason(
        &run_with(&missing_versions, project(), &params).await,
        UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
        CoverageReason::SourceUnavailable
    ));
}

// =========================================================================
// 5. Review r3 P1 regression tests (281-19, 281-20)
// =========================================================================

#[tokio::test]
async fn p1_281_19_sink_filter_or_binds_tighter_than_explicit_and_implicit_and() {
    let params = full_parameters();

    // In Google Cloud Logging query language, OR binds tighter than explicit and implicit AND:
    // `a AND b OR c` means `a AND (b OR c)`, and `a OR b AND c` means `(a OR b) AND c`.
    let false_pass_sinks: [(&str, &str); 5] = [
        (
            "explicit AND + OR with audit log guard",
            "logName:\"cloudaudit.googleapis.com\" AND severity=ERROR OR severity=INFO",
        ),
        (
            "explicit AND + OR with unrelated resource.type",
            "resource.type=\"k8s_cluster\" AND logName:\"other\" OR logName:\"fapolicyd\"",
        ),
        (
            "implicit juxtaposition AND + OR with unrelated resource.type",
            "resource.type=\"k8s_cluster\" logName:\"other\" OR logName:\"fapolicyd\"",
        ),
        (
            "OR before explicit AND with unrelated resource.type",
            "logName:\"fapolicyd\" OR logName:\"auditd\" AND resource.type=\"k8s_cluster\"",
        ),
        (
            "OR before implicit juxtaposition AND with unrelated resource.type",
            "logName:\"fapolicyd\" OR logName:\"auditd\" resource.type=\"k8s_cluster\"",
        ),
    ];

    for (label, filter) in false_pass_sinks {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [
                { "name": "_Default", "disabled": true, "filter": "" },
                { "name": "mixed-precedence-siem", "disabled": false, "filter": filter }
            ] })),
        );
        assert!(
            failed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "false-pass mixed AND/OR sink '{label}' must fail under Cloud Logging precedence"
        );
    }

    let routing_sinks: [(&str, &str); 5] = [
        (
            "explicit AND + OR routing fapolicyd on gce_instance",
            "resource.type=\"gce_instance\" AND logName:\"other\" OR logName:\"fapolicyd\"",
        ),
        (
            "implicit juxtaposition AND + OR routing fapolicyd on gce_instance",
            "resource.type=\"gce_instance\" logName:\"other\" OR logName:\"fapolicyd\"",
        ),
        (
            "OR before explicit AND routing fapolicyd on gce_instance",
            "logName:\"other\" OR logName:\"fapolicyd\" AND resource.type=\"gce_instance\"",
        ),
        (
            "OR before implicit juxtaposition AND routing fapolicyd on gce_instance",
            "logName:\"other\" OR logName:\"fapolicyd\" resource.type=\"gce_instance\"",
        ),
        (
            "NOT over mixed AND/OR preserves GCE fapolicyd logs",
            "logName:\"fapolicyd\" AND NOT (resource.type=\"k8s_cluster\" AND severity=ERROR OR severity=INFO)",
        ),
    ];

    for (label, filter) in routing_sinks {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "routing-precedence-siem",
                "disabled": false,
                "filter": filter
            }] })),
        );
        assert!(
            passed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "true-routing mixed AND/OR sink '{label}' must pass under Cloud Logging precedence"
        );
    }
}

#[tokio::test]
async fn p1_281_19_sink_filter_value_group_or_binds_tighter_than_explicit_and_implicit_and() {
    let params = full_parameters();

    let false_pass_value_groups: [(&str, &str); 4] = [
        (
            "logName value group with explicit AND + OR",
            "logName:(\"cloudaudit.googleapis.com\" AND \"other\" OR \"fapolicyd\")",
        ),
        (
            "logName value group with implicit juxtaposition AND + OR",
            "logName:(\"cloudaudit.googleapis.com\" \"other\" OR \"fapolicyd\")",
        ),
        (
            "Channel value group with explicit AND + OR",
            "jsonPayload.Channel:(\"Application\" AND \"System\" OR \"Microsoft-Windows-AppLocker\")",
        ),
        (
            "Channel value group with OR before implicit juxtaposition AND",
            "jsonPayload.Channel:(\"Microsoft-Windows-AppLocker\" OR \"Microsoft-Windows-CodeIntegrity\" \"Application\")",
        ),
    ];

    for (label, filter) in false_pass_value_groups {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "value-group-false-pass",
                "disabled": false,
                "filter": filter
            }] })),
        );
        assert!(
            failed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "false-pass value-group sink '{label}' must fail under Cloud Logging precedence"
        );
    }

    let routing_value_groups: [(&str, &str); 3] = [
        (
            "Channel value group with explicit AND + OR routing Windows app control",
            "jsonPayload.Channel:(\"Microsoft-Windows\" AND \"CodeIntegrity\" OR \"AppLocker\")",
        ),
        (
            "Channel value group with implicit juxtaposition AND + OR routing Windows app control",
            "jsonPayload.Channel:(\"Microsoft-Windows\" \"CodeIntegrity\" OR \"AppLocker\")",
        ),
        (
            "logName value group with NOT over mixed implicit AND + OR",
            "logName:(\"fapolicyd\" AND NOT (\"cloudaudit.googleapis.com\" \"other\" OR \"fapolicyd\"))",
        ),
    ];

    for (label, filter) in routing_value_groups {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "value-group-routing",
                "disabled": false,
                "filter": filter
            }] })),
        );
        assert!(
            passed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "true-routing value-group sink '{label}' must pass under Cloud Logging precedence"
        );
    }
}

#[tokio::test]
async fn p1_281_20_sink_exclusions_are_evaluated_per_probe_with_inclusion() {
    let params = full_parameters();

    // Inclusion admits only Ops Agent windows_event_log probes, and active exclusion drops every
    // admitted probe even though Linux probes do not match the exclusion.
    let dropped_sinks: [(&str, &str, &str); 2] = [
        (
            "windows_event_log inclusion dropped by logName:\"windows\" exclusion",
            "logName:\"logs/windows_event_log\"",
            "logName:\"windows\"",
        ),
        (
            "windows_event_log inclusion dropped by jsonPayload.Channel:\"Microsoft-Windows\" exclusion",
            "logName:\"logs/windows_event_log\"",
            "jsonPayload.Channel:\"Microsoft-Windows\"",
        ),
    ];

    for (label, inclusion, exclusion) in dropped_sinks {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "win-only-dropped",
                "disabled": false,
                "filter": inclusion,
                "exclusions": [{
                    "name": "drop-admitted",
                    "disabled": false,
                    "filter": exclusion
                }]
            }] })),
        );
        assert!(
            failed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "sink '{label}' must fail when every probe admitted by its inclusion is excluded"
        );
    }

    // When another probe admitted by the same sink's inclusion is definitely not excluded, pass.
    let mut partial_exclusion = e8_compliant();
    partial_exclusion.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [{
            "name": "win-and-linux-siem",
            "disabled": false,
            "filter": "logName:\"logs/windows_event_log\" OR logName:\"fapolicyd\"",
            "exclusions": [{
                "name": "drop-windows-only",
                "disabled": false,
                "filter": "logName:\"windows\""
            }]
        }] })),
    );
    assert!(
        passed(
            &run_with(&partial_exclusion, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "sink must pass when at least one included probe (fapolicyd) is definitely not excluded"
    );
}

#[tokio::test]
async fn p1_281_20_undecidable_or_unparseable_sink_exclusion_reports_insufficient_evidence() {
    let params = full_parameters();

    let undecidable_cases: [(&str, &str, &str, &str); 3] = [
        (
            "catch-all regex exclusion logName =~ \".*\" on _Default",
            "_Default",
            "",
            "logName =~ \".*\"",
        ),
        (
            "unparseable exclusion syntax on custom sink",
            "custom-unparseable-siem",
            "resource.type=\"gce_instance\"",
            "logName ~ \".*\"",
        ),
        (
            "unsupported sample() exclusion function on custom sink",
            "sampled-siem",
            "",
            "sample(insertId, 0.5)",
        ),
    ];

    for (label, sink_name, inclusion, exclusion) in undecidable_cases {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": sink_name,
                "disabled": false,
                "filter": inclusion,
                "exclusions": [{
                    "name": "undecidable-exclusion",
                    "disabled": false,
                    "filter": exclusion
                }]
            }] })),
        );
        let results = run_with(&source, project(), &params).await;
        assert!(
            insufficient(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS),
            "sink case '{label}' must report InsufficientEvidence instead of passing or failing"
        );
        let result = result_of(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS);
        assert!(
            result
                .observations()
                .iter()
                .any(|obs| obs.detail.contains(sink_name)),
            "InsufficientEvidence observation for '{label}' must name sink '{sink_name}', got: {:?}",
            result.observations()
        );
    }

    // If another enabled sink definitely routes app-control logs, an undecidable exclusion on
    // _Default must not block passing.
    let mut fallback_sink = e8_compliant();
    fallback_sink.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [
            {
                "name": "_Default",
                "disabled": false,
                "filter": "",
                "exclusions": [{
                    "name": "drop-all-regex",
                    "disabled": false,
                    "filter": "logName =~ \".*\""
                }]
            },
            {
                "name": "dedicated-app-control-siem",
                "disabled": false,
                "filter": "logName:\"fapolicyd\""
            }
        ] })),
    );
    assert!(
        passed(
            &run_with(&fallback_sink, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "another definitely routing sink must satisfy ISM-1660 alongside an undecidable sink"
    );

    // Disabled undecidable exclusions must be ignored.
    let mut disabled_regex = e8_compliant();
    disabled_regex.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [{
            "name": "_Default",
            "disabled": false,
            "filter": "",
            "exclusions": [{
                "name": "disabled-regex",
                "disabled": true,
                "filter": "logName =~ \".*\""
            }]
        }] })),
    );
    assert!(
        passed(
            &run_with(&disabled_regex, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "disabled regex exclusion must not block sink routing"
    );
}

#[tokio::test]
async fn p1_281_20_negated_sink_exclusion_preserving_app_control_logs_passes() {
    let params = full_parameters();

    let preserving_negated_exclusions: [(&str, &str); 2] = [
        (
            "gce_instance exclusion preserving Linux fapolicyd and auditd logs",
            "resource.type=\"gce_instance\" AND NOT (logName:\"fapolicyd\" OR logName:\"auditd\")",
        ),
        (
            "gce_instance exclusion preserving Windows CodeIntegrity logs",
            "resource.type=\"gce_instance\" AND NOT (logName:\"logs/windows_event_log\" AND jsonPayload.Channel:\"Microsoft-Windows-CodeIntegrity\")",
        ),
    ];

    for (label, exclusion) in preserving_negated_exclusions {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "_Default",
                "disabled": false,
                "filter": "",
                "exclusions": [{
                    "name": "preserve-app-control",
                    "disabled": false,
                    "filter": exclusion
                }]
            }] })),
        );
        assert!(
            passed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "negated exclusion '{label}' preserves app-control logs and must pass"
        );
    }

    // Negated exclusion preserving only Linux logs on a Windows-only sink still excludes every
    // admitted probe and must fail.
    let mut mismatched_negated = e8_compliant();
    mismatched_negated.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [{
            "name": "win-only-siem",
            "disabled": false,
            "filter": "logName:\"logs/windows_event_log\"",
            "exclusions": [{
                "name": "preserve-linux-only",
                "disabled": false,
                "filter": "resource.type=\"gce_instance\" AND NOT (logName:\"fapolicyd\" OR logName:\"auditd\")"
            }]
        }] })),
    );
    assert!(
        failed(
            &run_with(&mismatched_negated, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "Windows-only sink whose negated exclusion preserves only Linux logs must fail"
    );
}

// =========================================================================
// 6. Review r4 P1 regression tests (281-23)
// =========================================================================

#[tokio::test]
async fn p1_281_23_missing_field_ne_inclusions_do_not_false_pass() {
    let params = full_parameters();

    // Scenario 1: audit-log `!=` inclusion on absent `protoPayload` / `protoPayload.*` evaluates
    // to FALSE in Cloud Logging, so zero GCE VM application-control logs are routed -> MUST FAIL.
    let audit_ne_inclusions: [(&str, &str); 3] = [
        (
            "protoPayload.methodName != storage.objects.get",
            "protoPayload.methodName != \"storage.objects.get\"",
        ),
        (
            "protoPayload.serviceName != k8s.io",
            "protoPayload.serviceName != \"k8s.io\"",
        ),
        ("bare protoPayload != audit", "protoPayload != \"audit\""),
    ];

    for (label, filter) in audit_ne_inclusions {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [
                { "name": "_Default", "disabled": true, "filter": "" },
                { "name": "audit-ne-siem", "disabled": false, "filter": filter }
            ] })),
        );
        assert!(
            failed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "audit-log != inclusion '{label}' must fail because missing protoPayload != evaluates to FALSE"
        );
    }

    // Scenario 2: `jsonPayload.Channel != "System"` with active Windows exclusion drops Windows
    // probes and evaluates FALSE on Linux/direct probes lacking `jsonPayload.Channel` -> MUST FAIL.
    let mut channel_ne_win_excluded = e8_compliant();
    channel_ne_win_excluded.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [
            { "name": "_Default", "disabled": true, "filter": "" },
            {
                "name": "win-channel-ne-siem",
                "disabled": false,
                "filter": "jsonPayload.Channel != \"System\"",
                "exclusions": [{
                    "name": "drop-windows",
                    "disabled": false,
                    "filter": "logName:\"windows\""
                }]
            }
        ] })),
    );
    assert!(
        failed(
            &run_with(&channel_ne_win_excluded, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "jsonPayload.Channel != \"System\" with active logName:\"windows\" exclusion must fail (Linux probes lack jsonPayload.Channel)"
    );

    // Control check: without the Windows exclusion, Ops Agent Windows probes DO have
    // `jsonPayload.Channel` != "System" -> MUST PASS.
    let mut channel_ne_present = e8_compliant();
    channel_ne_present.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [
            { "name": "_Default", "disabled": true, "filter": "" },
            {
                "name": "win-channel-ne-siem",
                "disabled": false,
                "filter": "jsonPayload.Channel != \"System\""
            }
        ] })),
    );
    assert!(
        passed(
            &run_with(&channel_ne_present, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "jsonPayload.Channel != \"System\" without Windows exclusion must pass on Ops Agent Windows probes"
    );
}

#[tokio::test]
async fn p1_281_23_missing_proto_payload_ne_exclusion_on_default_passes() {
    let params = full_parameters();

    // Scenario 3: `_Default` with an audit-log `!=` exclusion leaves GCE VM app-control logs
    // untouched because absent `protoPayload` / `protoPayload.*` evaluates to FALSE -> MUST PASS.
    let audit_ne_exclusions: [(&str, &str); 3] = [
        (
            "protoPayload.serviceName != iam.googleapis.com",
            "protoPayload.serviceName != \"iam.googleapis.com\"",
        ),
        (
            "protoPayload.methodName != storage.objects.get",
            "protoPayload.methodName != \"storage.objects.get\"",
        ),
        ("bare protoPayload != audit", "protoPayload != \"audit\""),
    ];

    for (label, exclusion) in audit_ne_exclusions {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "_Default",
                "disabled": false,
                "filter": "",
                "exclusions": [{
                    "name": "drop-non-iam-audit",
                    "disabled": false,
                    "filter": exclusion
                }]
            }] })),
        );
        assert!(
            passed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "_Default with missing-field exclusion '{label}' must pass because missing protoPayload != evaluates to FALSE"
        );
    }
}

#[tokio::test]
async fn p1_281_23_boolean_not_vs_ne_and_all_comparison_operators_on_missing_fields() {
    let params = full_parameters();

    // Boolean NOT / `-` around a comparison on a missing field turns FALSE into TRUE.
    let not_inclusion_cases: [(&str, &str); 4] = [
        (
            "NOT protoPayload.serviceName = iam.googleapis.com",
            "NOT protoPayload.serviceName = \"iam.googleapis.com\"",
        ),
        (
            "-protoPayload.methodName = storage.objects.get",
            "-protoPayload.methodName = \"storage.objects.get\"",
        ),
        (
            "NOT protoPayload.methodName != storage.objects.get",
            "NOT protoPayload.methodName != \"storage.objects.get\"",
        ),
        (
            "NOT protoPayload.methodName !~ \"storage\"",
            "NOT protoPayload.methodName !~ \"storage\"",
        ),
    ];

    for (label, filter) in not_inclusion_cases {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [
                { "name": "_Default", "disabled": true, "filter": "" },
                { "name": "not-missing-siem", "disabled": false, "filter": filter }
            ] })),
        );
        assert!(
            passed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "Boolean NOT inclusion '{label}' on missing field must evaluate to TRUE and pass"
        );
    }

    // `NOT jsonPayload.Channel = "System"` with Windows exclusion still routes Linux probes
    // where `jsonPayload.Channel` is missing -> MUST PASS.
    let mut not_channel_linux = e8_compliant();
    not_channel_linux.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [
            { "name": "_Default", "disabled": true, "filter": "" },
            {
                "name": "not-channel-siem",
                "disabled": false,
                "filter": "NOT jsonPayload.Channel = \"System\"",
                "exclusions": [{
                    "name": "drop-windows",
                    "disabled": false,
                    "filter": "logName:\"windows\""
                }]
            }
        ] })),
    );
    assert!(
        passed(
            &run_with(&not_channel_linux, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "NOT jsonPayload.Channel = \"System\" must evaluate to TRUE on Linux probes lacking Channel"
    );

    // Boolean NOT on a missing field in an exclusion drops every probe -> MUST FAIL.
    let mut not_exclusion_drops = e8_compliant();
    not_exclusion_drops.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [{
            "name": "_Default",
            "disabled": false,
            "filter": "",
            "exclusions": [{
                "name": "drop-non-audit",
                "disabled": false,
                "filter": "NOT protoPayload.methodName = \"storage.objects.get\""
            }]
        }] })),
    );
    assert!(
        failed(
            &run_with(&not_exclusion_drops, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "NOT missingField=foo in an exclusion evaluates to TRUE and must fail"
    );

    // Per Google's Missing fields spec, ALL comparisons (`=`, `!=`, `:`, `<`, `<=`, `>`, `>=`,
    // `=~`, `!~`) on missing fields fail silently (FALSE), never TRUE and never UNKNOWN.
    let missing_ops: [(&str, &str); 8] = [
        ("missing <", "protoPayload.count < 10"),
        ("missing <=", "protoPayload.count <= 10"),
        ("missing >", "protoPayload.count > 0"),
        ("missing >=", "protoPayload.count >= 0"),
        ("missing =~", "protoPayload.methodName =~ \".*\""),
        ("missing !~", "protoPayload.methodName !~ \"storage\""),
        ("missing =", "protoPayload.methodName = \"storage\""),
        ("missing :", "protoPayload.methodName : \"storage\""),
    ];

    for (label, expr) in missing_ops {
        // As inclusion -> definitely FALSE -> MUST FAIL (not Pass, not InsufficientEvidence).
        let mut inc_source = e8_compliant();
        inc_source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [
                { "name": "_Default", "disabled": true, "filter": "" },
                { "name": "missing-op-inc", "disabled": false, "filter": expr }
            ] })),
        );
        assert!(
            failed(
                &run_with(&inc_source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "inclusion '{label}' on missing field must fail (FALSE, not undecided)"
        );

        // As exclusion on `_Default` -> definitely FALSE -> MUST PASS (not Fail, not InsufficientEvidence).
        let mut exc_source = e8_compliant();
        exc_source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "_Default",
                "disabled": false,
                "filter": "",
                "exclusions": [{
                    "name": "missing-op-exc",
                    "disabled": false,
                    "filter": expr
                }]
            }] })),
        );
        assert!(
            passed(
                &run_with(&exc_source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "exclusion '{label}' on missing field must evaluate to FALSE and pass"
        );
    }

    // Ordering and regex-negation comparisons on absent `jsonPayload.Channel` (Linux fapolicyd probe)
    // evaluate to FALSE -> exclusion does not drop fapolicyd -> MUST PASS.
    for (label, exclusion) in [
        ("missing Channel < Z", "jsonPayload.Channel < \"Z\""),
        (
            "missing Channel !~ System",
            "jsonPayload.Channel !~ \"System\"",
        ),
    ] {
        let mut linux_source = e8_compliant();
        linux_source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "linux-siem",
                "disabled": false,
                "filter": "logName:\"fapolicyd\"",
                "exclusions": [{
                    "name": "drop-channel-cmp",
                    "disabled": false,
                    "filter": exclusion
                }]
            }] })),
        );
        assert!(
            passed(
                &run_with(&linux_source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "exclusion '{label}' on Linux fapolicyd probe lacking Channel must evaluate to FALSE and pass"
        );
    }
}

#[tokio::test]
async fn p1_281_23_unmodeled_defaulted_and_case_mismatched_fields_report_insufficient_evidence() {
    let params = full_parameters();

    // Unmodeled fields, Google LogEntry defaulted fields, protoPayload prefix/malformed boundaries,
    // and case-mismatched jsonPayload struct keys stay undecided -> InsufficientEvidence naming the
    // sink, never a pass.
    let undecided_inclusions: [(&str, &str, &str); 10] = [
        (
            "defaulted httpRequest.remoteIp !=",
            "defaulted-http-siem",
            "httpRequest.remoteIp != \"1.2.3.4\"",
        ),
        (
            "defaulted trace !=",
            "defaulted-trace-siem",
            "trace != \"projects/p/traces/1\"",
        ),
        (
            "defaulted operation.producer !=",
            "defaulted-op-siem",
            "operation.producer != \"compute.googleapis.com\"",
        ),
        (
            "unmodeled labels.env !=",
            "unmodeled-label-siem",
            "labels.env != \"dev\"",
        ),
        (
            "unmodeled jsonPayload field !=",
            "unmodeled-json-siem",
            "jsonPayload.nearest_store != \"sydney\"",
        ),
        (
            "protoPayload prefix boundary protoPayloadFoo !=",
            "prefix-boundary-siem",
            "protoPayloadFoo != \"bar\"",
        ),
        (
            "malformed trailing-dot protoPayload. !=",
            "trailing-dot-siem",
            "protoPayload. != \"bar\"",
        ),
        (
            "malformed empty-segment protoPayload..method !=",
            "double-dot-siem",
            "protoPayload..method != \"bar\"",
        ),
        (
            "wildcard segment protoPayload.* !=",
            "wildcard-proto-siem",
            "protoPayload.* != \"bar\"",
        ),
        (
            "lowercase jsonPayload.channel (struct key is case-sensitive)",
            "lowercase-channel-siem",
            "jsonPayload.channel = \"Microsoft-Windows-AppLocker/EXE and DLL\"",
        ),
    ];

    for (label, sink_name, filter) in undecided_inclusions {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [
                { "name": "_Default", "disabled": true, "filter": "" },
                { "name": sink_name, "disabled": false, "filter": filter }
            ] })),
        );
        let results = run_with(&source, project(), &params).await;
        assert!(
            insufficient(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS),
            "inclusion case '{label}' must report InsufficientEvidence (never pass or silent fail), got: {:?}",
            outcome_of(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS)
        );
        let result = result_of(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS);
        assert!(
            result
                .observations()
                .iter()
                .any(|obs| obs.detail.contains(sink_name)),
            "InsufficientEvidence observation for '{label}' must name sink '{sink_name}', got: {:?}",
            result.observations()
        );
    }

    // Same fields inside active exclusions on `_Default` must also report InsufficientEvidence
    // naming `_Default`, never a pass.
    let undecided_exclusions: [(&str, &str); 5] = [
        (
            "defaulted httpRequest.remoteIp != exclusion",
            "httpRequest.remoteIp != \"1.2.3.4\"",
        ),
        (
            "defaulted operation.producer != exclusion",
            "operation.producer != \"compute.googleapis.com\"",
        ),
        ("unmodeled labels.env != exclusion", "labels.env != \"dev\""),
        (
            "protoPayload prefix boundary exclusion",
            "protoPayloadFoo != \"bar\"",
        ),
        (
            "lowercase jsonPayload.channel != exclusion",
            "jsonPayload.channel != \"System\"",
        ),
    ];

    for (label, exclusion) in undecided_exclusions {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "_Default",
                "disabled": false,
                "filter": "",
                "exclusions": [{
                    "name": "undecided-exc",
                    "disabled": false,
                    "filter": exclusion
                }]
            }] })),
        );
        let results = run_with(&source, project(), &params).await;
        assert!(
            insufficient(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS),
            "exclusion case '{label}' must report InsufficientEvidence, got: {:?}",
            outcome_of(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS)
        );
        let result = result_of(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS);
        assert!(
            result
                .observations()
                .iter()
                .any(|obs| obs.detail.contains("_Default")),
            "InsufficientEvidence observation for '{label}' must name '_Default', got: {:?}",
            result.observations()
        );
    }

    // Undecidable inclusion paired with an active exclusion that definitely drops all GCE probes
    // evaluates to FALSE on every probe -> MUST FAIL.
    let mut undecidable_inc_dropped = e8_compliant();
    undecidable_inc_dropped.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [{
            "name": "dropped-undecided-siem",
            "disabled": false,
            "filter": "httpRequest.remoteIp != \"1.2.3.4\"",
            "exclusions": [{
                "name": "drop-gce",
                "disabled": false,
                "filter": "resource.type=\"gce_instance\""
            }]
        }] })),
    );
    assert!(
        failed(
            &run_with(&undecidable_inc_dropped, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "sink whose undecidable inclusion is overridden by an exclusion matching all probes must fail"
    );

    // If another enabled sink definitely routes app-control logs, an undecidable inclusion sink
    // must not block passing.
    let mut fallback_sink = e8_compliant();
    fallback_sink.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [
            {
                "name": "undecided-http-siem",
                "disabled": false,
                "filter": "httpRequest.remoteIp != \"1.2.3.4\""
            },
            {
                "name": "dedicated-fapolicyd-siem",
                "disabled": false,
                "filter": "logName:\"fapolicyd\""
            }
        ] })),
    );
    assert!(
        passed(
            &run_with(&fallback_sink, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "another definitely routing sink must satisfy ISM-1660 alongside an undecidable inclusion sink"
    );
}

// =========================================================================
// 7. Review r4 P2 regression tests (281-24)
// =========================================================================

#[tokio::test]
async fn p2_281_24_unquoted_exists_exclusions_drop_admitted_probes() {
    let params = full_parameters();

    // Catch-all unquoted `:*` exclusions on `_Default` drop every GCE VM app-control probe
    // because `logName` and `resource.type` are explicitly present -> MUST FAIL (not false pass).
    let default_catch_all_exclusions: [(&str, &str); 6] = [
        ("logName:*", "logName:*"),
        ("logName : * with whitespace", "logName : *"),
        ("resource.type:*", "resource.type:*"),
        ("resource.type : * with whitespace", "resource.type : *"),
        ("parenthesized value group logName:(*)", "logName:(*)"),
        (
            "value group logName:(* OR other)",
            "logName:(* OR \"other\")",
        ),
    ];

    for (label, exclusion) in default_catch_all_exclusions {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "_Default",
                "disabled": false,
                "filter": "",
                "exclusions": [{
                    "name": "drop-all-exists",
                    "disabled": false,
                    "filter": exclusion
                }]
            }] })),
        );
        assert!(
            failed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "_Default with active catch-all exclusion '{label}' must fail because :* evaluates to TRUE"
        );
    }

    // Active `jsonPayload.Channel:*` exclusion on a Windows-only Ops Agent sink drops every
    // admitted probe -> MUST FAIL (not false pass).
    for (label, exclusion) in [
        ("jsonPayload.Channel:*", "jsonPayload.Channel:*"),
        ("jsonPayload.Channel : *", "jsonPayload.Channel : *"),
    ] {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [
                { "name": "_Default", "disabled": true, "filter": "" },
                {
                    "name": "win-only-exists-excluded",
                    "disabled": false,
                    "filter": "logName:\"logs/windows_event_log\"",
                    "exclusions": [{
                        "name": "drop-windows-channels",
                        "disabled": false,
                        "filter": exclusion
                    }]
                }
            ] })),
        );
        assert!(
            failed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "Windows-only sink with active exclusion '{label}' must fail because Channel exists on Ops Agent probes"
        );
    }

    // Control: `_Default` excluding `jsonPayload.Channel:*` still routes Linux/direct probes
    // that lack `jsonPayload.Channel` -> MUST PASS.
    let mut default_channel_excluded = e8_compliant();
    default_channel_excluded.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [{
            "name": "_Default",
            "disabled": false,
            "filter": "",
            "exclusions": [{
                "name": "drop-ops-agent-windows",
                "disabled": false,
                "filter": "jsonPayload.Channel:*"
            }]
        }] })),
    );
    assert!(
        passed(
            &run_with(&default_channel_excluded, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "_Default excluding jsonPayload.Channel:* still routes Linux/direct probes lacking Channel"
    );
}

#[tokio::test]
async fn p2_281_24_unquoted_exists_inclusions_and_negated_exclusions_pass() {
    let params = full_parameters();

    // Unquoted `:*` in inclusion filters matches probes where the field exists -> MUST PASS.
    let routing_inclusions: [(&str, &str); 6] = [
        (
            "Ops Agent windows_event_log AND jsonPayload.Channel:*",
            "logName:\"logs/windows_event_log\" AND jsonPayload.Channel:*",
        ),
        (
            "Ops Agent windows_event_log AND jsonPayload.Channel : *",
            "logName:\"logs/windows_event_log\" AND jsonPayload.Channel : *",
        ),
        (
            "Ops Agent windows_event_log AND jsonPayload.Channel:(*)",
            "logName:\"logs/windows_event_log\" AND jsonPayload.Channel:(*)",
        ),
        (
            "Ops Agent windows_event_log AND jsonPayload.Channel:(* AND CodeIntegrity)",
            "logName:\"logs/windows_event_log\" AND jsonPayload.Channel:(* AND \"CodeIntegrity\")",
        ),
        (
            "logName:* AND resource.type:*",
            "logName:* AND resource.type:*",
        ),
        (
            "value group logName:(* OR other)",
            "logName:(* OR \"other\")",
        ),
    ];

    for (label, filter) in routing_inclusions {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [
                { "name": "_Default", "disabled": true, "filter": "" },
                { "name": "exists-inclusion-siem", "disabled": false, "filter": filter }
            ] })),
        );
        assert!(
            passed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "inclusion filter '{label}' must evaluate :* to TRUE and pass"
        );
    }

    // Active exclusion `NOT jsonPayload.Channel:*` (and `-` / value-group equivalents) on
    // `_Default` preserves Ops Agent Windows probes -> MUST PASS (not false fail).
    let preserving_exclusions: [(&str, &str); 4] = [
        ("NOT jsonPayload.Channel:*", "NOT jsonPayload.Channel:*"),
        ("-jsonPayload.Channel:*", "-jsonPayload.Channel:*"),
        (
            "value group jsonPayload.Channel:(NOT *)",
            "jsonPayload.Channel:(NOT *)",
        ),
        (
            "value group jsonPayload.Channel:(-*)",
            "jsonPayload.Channel:(-*)",
        ),
    ];

    for (label, exclusion) in preserving_exclusions {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "_Default",
                "disabled": false,
                "filter": "",
                "exclusions": [{
                    "name": "preserve-windows-channel",
                    "disabled": false,
                    "filter": exclusion
                }]
            }] })),
        );
        assert!(
            passed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "_Default with negated existence exclusion '{label}' preserves Ops Agent Windows logs and must pass"
        );
    }

    // Control: `jsonPayload.Channel:*` inclusion with active `logName:"windows"` exclusion drops
    // Windows probes and fails on Linux probes where `Channel` is absent -> MUST FAIL.
    let mut channel_exists_win_excluded = e8_compliant();
    channel_exists_win_excluded.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [
            { "name": "_Default", "disabled": true, "filter": "" },
            {
                "name": "win-channel-exists-dropped",
                "disabled": false,
                "filter": "jsonPayload.Channel:*",
                "exclusions": [{
                    "name": "drop-windows",
                    "disabled": false,
                    "filter": "logName:\"windows\""
                }]
            }
        ] })),
    );
    assert!(
        failed(
            &run_with(&channel_exists_win_excluded, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "jsonPayload.Channel:* inclusion with logName:\"windows\" exclusion must fail because Linux probes lack Channel"
    );
}

#[tokio::test]
async fn p2_281_24_missing_defaulted_and_unmodeled_field_existence_rules() {
    let params = full_parameters();

    // Missing `protoPayload` and `protoPayload.<subpath>` existence predicates evaluate to FALSE.
    let proto_exists: [(&str, &str); 3] = [
        ("bare protoPayload:*", "protoPayload:*"),
        ("protoPayload.methodName:*", "protoPayload.methodName:*"),
        ("protoPayload.serviceName:*", "protoPayload.serviceName:*"),
    ];

    for (label, expr) in proto_exists {
        // As inclusion -> FALSE -> MUST FAIL.
        let mut inc_source = e8_compliant();
        inc_source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [
                { "name": "_Default", "disabled": true, "filter": "" },
                { "name": "proto-exists-inc", "disabled": false, "filter": expr }
            ] })),
        );
        assert!(
            failed(
                &run_with(&inc_source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "inclusion '{label}' must evaluate to FALSE on GCE app-control probes and fail"
        );

        // As active exclusion on `_Default` -> FALSE -> MUST PASS.
        let mut exc_source = e8_compliant();
        exc_source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "_Default",
                "disabled": false,
                "filter": "",
                "exclusions": [{
                    "name": "drop-audit-exists",
                    "disabled": false,
                    "filter": expr
                }]
            }] })),
        );
        assert!(
            passed(
                &run_with(&exc_source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "exclusion '{label}' on _Default must evaluate to FALSE and pass"
        );

        // Negated as active exclusion `NOT protoPayload...:*` -> TRUE -> drops all probes -> MUST FAIL.
        let mut not_exc_source = e8_compliant();
        not_exc_source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "_Default",
                "disabled": false,
                "filter": "",
                "exclusions": [{
                    "name": "drop-non-audit",
                    "disabled": false,
                    "filter": format!("NOT {expr}")
                }]
            }] })),
        );
        assert!(
            failed(
                &run_with(&not_exc_source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "negated exclusion 'NOT {label}' on _Default must evaluate to TRUE and fail"
        );
    }

    // Defaulted LogEntry fields (including `severity:*`) and unmodeled/case-mismatched fields
    // stay undecided -> InsufficientEvidence naming the sink, never a pass.
    let undecided_exists: [(&str, &str, &str); 10] = [
        (
            "defaultable severity:*",
            "severity-exists-siem",
            "severity:*",
        ),
        (
            "defaulted operation.id:*",
            "op-exists-siem",
            "operation.id:*",
        ),
        ("defaulted trace:*", "trace-exists-siem", "trace:*"),
        (
            "defaulted httpRequest.remoteIp:*",
            "http-exists-siem",
            "httpRequest.remoteIp:*",
        ),
        (
            "unmodeled labels.env:*",
            "label-exists-siem",
            "labels.env:*",
        ),
        (
            "unmodeled jsonPayload.other:*",
            "json-other-exists-siem",
            "jsonPayload.other:*",
        ),
        (
            "unmodeled bare jsonPayload:*",
            "json-bare-exists-siem",
            "jsonPayload:*",
        ),
        (
            "lowercase jsonPayload.channel:*",
            "json-lower-exists-siem",
            "jsonPayload.channel:*",
        ),
        (
            "protoPayload prefix boundary protoPayloadFoo:*",
            "proto-prefix-exists-siem",
            "protoPayloadFoo:*",
        ),
        (
            "malformed protoPayload..method:*",
            "proto-double-dot-exists-siem",
            "protoPayload..method:*",
        ),
    ];

    for (label, sink_name, expr) in undecided_exists {
        // As inclusion -> InsufficientEvidence naming sink.
        let mut inc_source = e8_compliant();
        inc_source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [
                { "name": "_Default", "disabled": true, "filter": "" },
                { "name": sink_name, "disabled": false, "filter": expr }
            ] })),
        );
        let inc_results = run_with(&inc_source, project(), &params).await;
        assert!(
            insufficient(&inc_results, CLOUD_LOGGING_APP_CONTROL_EVENTS),
            "inclusion '{label}' must report InsufficientEvidence (never pass or silent fail), got: {:?}",
            outcome_of(&inc_results, CLOUD_LOGGING_APP_CONTROL_EVENTS)
        );
        let inc_result = result_of(&inc_results, CLOUD_LOGGING_APP_CONTROL_EVENTS);
        assert!(
            inc_result
                .observations()
                .iter()
                .any(|obs| obs.detail.contains(sink_name)),
            "InsufficientEvidence for inclusion '{label}' must name sink '{sink_name}', got: {:?}",
            inc_result.observations()
        );

        // As active exclusion on `_Default` -> InsufficientEvidence naming `_Default`.
        let mut exc_source = e8_compliant();
        exc_source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "_Default",
                "disabled": false,
                "filter": "",
                "exclusions": [{
                    "name": "undecided-exists-exc",
                    "disabled": false,
                    "filter": expr
                }]
            }] })),
        );
        let exc_results = run_with(&exc_source, project(), &params).await;
        assert!(
            insufficient(&exc_results, CLOUD_LOGGING_APP_CONTROL_EVENTS),
            "exclusion '{label}' on _Default must report InsufficientEvidence, got: {:?}",
            outcome_of(&exc_results, CLOUD_LOGGING_APP_CONTROL_EVENTS)
        );
        let exc_result = result_of(&exc_results, CLOUD_LOGGING_APP_CONTROL_EVENTS);
        assert!(
            exc_result
                .observations()
                .iter()
                .any(|obs| obs.detail.contains("_Default")),
            "InsufficientEvidence for exclusion '{label}' must name '_Default', got: {:?}",
            exc_result.observations()
        );
    }

    // Another enabled sink definitely routing via `logName:* AND resource.type:*` satisfies
    // ISM-1660 alongside an undecidable `operation.id:*` sink -> MUST PASS.
    let mut fallback_exists = e8_compliant();
    fallback_exists.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [
            {
                "name": "undecided-op-siem",
                "disabled": false,
                "filter": "operation.id:*"
            },
            {
                "name": "routing-exists-siem",
                "disabled": false,
                "filter": "logName:* AND resource.type:*"
            }
        ] })),
    );
    assert!(
        passed(
            &run_with(&fallback_exists, project(), &params).await,
            CLOUD_LOGGING_APP_CONTROL_EVENTS
        ),
        "sink definitely routing via logName:* AND resource.type:* must pass alongside an undecidable operation.id:* sink"
    );
}

#[tokio::test]
async fn p2_281_24_quoted_star_stays_literal_and_illegal_unquoted_star_fails_closed() {
    let params = full_parameters();

    // Quoted `:"*"` stays a literal substring search for `*` (NOT field existence).
    // As active exclusions on `_Default` / Windows sink -> FALSE -> MUST PASS.
    let quoted_star_exclusions: [(&str, &str, &str); 3] = [
        ("_Default exclusion logName:\"*\"", "", "logName:\"*\""),
        (
            "_Default exclusion resource.type:\"*\"",
            "",
            "resource.type:\"*\"",
        ),
        (
            "Windows sink exclusion jsonPayload.Channel:\"*\"",
            "logName:\"logs/windows_event_log\"",
            "jsonPayload.Channel:\"*\"",
        ),
    ];

    for (label, inclusion, exclusion) in quoted_star_exclusions {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "_Default",
                "disabled": false,
                "filter": inclusion,
                "exclusions": [{
                    "name": "literal-star-exc",
                    "disabled": false,
                    "filter": exclusion
                }]
            }] })),
        );
        assert!(
            passed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "quoted literal star exclusion '{label}' must stay a literal substring search (FALSE) and pass"
        );
    }

    // Quoted `:"*"` / `:"windows*"` as inclusions -> literal substring check -> FALSE -> MUST FAIL.
    let quoted_star_inclusions: [(&str, &str); 4] = [
        ("logName:\"*\"", "logName:\"*\""),
        (
            "logName:(\"*\" OR \"other\")",
            "logName:(\"*\" OR \"other\")",
        ),
        ("jsonPayload.Channel:\"*\"", "jsonPayload.Channel:\"*\""),
        ("logName:\"windows*\"", "logName:\"windows*\""),
    ];

    for (label, filter) in quoted_star_inclusions {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [
                { "name": "_Default", "disabled": true, "filter": "" },
                { "name": "quoted-star-inc", "disabled": false, "filter": filter }
            ] })),
        );
        assert!(
            failed(
                &run_with(&source, project(), &params).await,
                CLOUD_LOGGING_APP_CONTROL_EVENTS
            ),
            "quoted literal star inclusion '{label}' must stay a literal substring search (FALSE) and fail"
        );
    }

    // Unquoted `*` outside `:*` (non-`:` operators, partial unquoted `*`, or unquoted `*` in field
    // names) is invalid unquoted syntax per Google's Values and conversions -> fail closed to
    // InsufficientEvidence naming the sink (never a pass).
    let illegal_unquoted_star_inclusions: [(&str, &str, &str); 6] = [
        ("logName != *", "unquoted-ne-star-siem", "logName != *"),
        (
            "resource.type != *",
            "unquoted-res-ne-star-siem",
            "resource.type != *",
        ),
        ("logName = *", "unquoted-eq-star-siem", "logName = *"),
        (
            "value group logName = (*)",
            "unquoted-group-eq-star-siem",
            "logName = (*)",
        ),
        (
            "partial unquoted logName:windows*",
            "partial-glob-siem",
            "logName:windows*",
        ),
        (
            "unquoted wildcard field name protoPayload.*:*",
            "wildcard-field-exists-siem",
            "protoPayload.*:*",
        ),
    ];

    for (label, sink_name, filter) in illegal_unquoted_star_inclusions {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [
                { "name": "_Default", "disabled": true, "filter": "" },
                { "name": sink_name, "disabled": false, "filter": filter }
            ] })),
        );
        let results = run_with(&source, project(), &params).await;
        assert!(
            insufficient(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS),
            "illegal unquoted star inclusion '{label}' must fail closed to InsufficientEvidence, got: {:?}",
            outcome_of(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS)
        );
        let result = result_of(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS);
        assert!(
            result
                .observations()
                .iter()
                .any(|obs| obs.detail.contains(sink_name)),
            "InsufficientEvidence for '{label}' must name sink '{sink_name}', got: {:?}",
            result.observations()
        );
    }

    // Same illegal unquoted `*` forms in active exclusions on `_Default` -> InsufficientEvidence
    // naming `_Default`.
    for (label, exclusion) in [
        ("logName != * exclusion", "logName != *"),
        ("logName:windows* exclusion", "logName:windows*"),
        ("protoPayload.*:* exclusion", "protoPayload.*:*"),
    ] {
        let mut source = e8_compliant();
        source.set(
            format!("{LOGGING}/projects/{PROJECT}/sinks"),
            Ok(json!({ "sinks": [{
                "name": "_Default",
                "disabled": false,
                "filter": "",
                "exclusions": [{
                    "name": "illegal-star-exc",
                    "disabled": false,
                    "filter": exclusion
                }]
            }] })),
        );
        let results = run_with(&source, project(), &params).await;
        assert!(
            insufficient(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS),
            "illegal unquoted star exclusion '{label}' must fail closed to InsufficientEvidence, got: {:?}",
            outcome_of(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS)
        );
        let result = result_of(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS);
        assert!(
            result
                .observations()
                .iter()
                .any(|obs| obs.detail.contains("_Default")),
            "InsufficientEvidence for '{label}' must name '_Default', got: {:?}",
            result.observations()
        );
    }
}

// =========================================================================
// IAN-441 (DB-backed test settings, bounds, State::None, Judge replay)
// and IAN-442 (versioned lifecycle catalog + overrides + provenance)
// =========================================================================

fn verify_exported_bundle(result: &CheckResult) -> portable::Verification {
    assert!(
        portable::fits("northwind", result),
        "result for {} must fit portable export limit",
        result.collection().rule.id
    );
    let bundle = portable::export("northwind", result).expect("bundle must export");
    let bytes = serde_json::to_vec(&bundle).expect("bundle must serialize");
    let digest = open_compliance_google_workspace::portable::digest(&bytes);
    portable::verify_judged(bytes.as_slice(), &digest, RULES.iter().copied(), &JUDGES)
        .unwrap_or_else(|err| {
            panic!(
                "bundle for {} ({}) failed replay: {err}",
                result.collection().rule.id,
                result.collection().rule.version
            )
        })
}

fn readdress_and_verify(
    mut bundle: portable::Bundle,
    rule: RuleIdentity,
) -> std::io::Result<portable::Verification> {
    let mut doc = bundle.record.clone();
    doc.sort_all_objects();
    let record_bytes = serde_json::to_vec(&doc).expect("record must serialize");
    let record_digest = open_compliance_google_workspace::portable::digest(&record_bytes);
    let hex = record_digest
        .strip_prefix("sha256:")
        .expect("digest must have sha256: prefix");
    bundle.check_id = format!("{}-{hex}", rule.check_prefix);
    let bytes = serde_json::to_vec(&bundle).expect("bundle must serialize");
    let bundle_digest = open_compliance_google_workspace::portable::digest(&bytes);
    portable::verify_judged(
        bytes.as_slice(),
        &bundle_digest,
        RULES.iter().copied(),
        &JUDGES,
    )
}

#[test]
fn ian_441_catalog_versions_parameters_and_scrubbed_descriptions() {
    assert_eq!(PARAMETERS.len(), 14);
    assert_eq!(JUDGES.len(), 14);
    assert_eq!(V1_RULES.len(), 10);

    for rp in &PARAMETERS {
        for param in rp.parameters {
            assert!(
                param.default.is_none(),
                "{}.{} must have default: None",
                rp.rule_id,
                param.key
            );
        }
    }

    for (rp, judge) in PARAMETERS.iter().zip(JUDGES.iter()) {
        assert_eq!(rp.rule_id, judge.rule_id);
        let expected_suffix = if V1_RULES.iter().any(|v1| v1.id == rp.rule_id) {
            "@2"
        } else {
            "@1"
        };
        assert!(
            judge.rule_version.ends_with(expected_suffix),
            "{} must end with {expected_suffix}",
            judge.rule_version
        );
    }

    for entry in ESSENTIAL_EIGHT_CATALOG {
        assert!(
            !entry.how_to_fix.contains("OPEN_COMPLIANCE_GCP_"),
            "{} how_to_fix must not mention removed env vars",
            entry.rule.id
        );
        let current = &entry.versions[0];
        for text in [
            current.checks,
            current.passes_when,
            current.fails_when,
            current.insufficient_when,
        ] {
            assert!(
                !text.contains("OPEN_COMPLIANCE_GCP_"),
                "{} current version text must not mention removed env vars",
                entry.rule.id
            );
        }
        if V1_RULES.iter().any(|v1| v1.id == entry.rule.id) {
            assert_eq!(
                entry.versions.len(),
                2,
                "{} must keep @2 and @1",
                entry.rule.id
            );
            assert!(entry.versions[0].version.ends_with("@2"));
            assert!(entry.versions[1].version.ends_with("@1"));
            assert!(
                V1_RULES
                    .iter()
                    .any(|v1| v1.id == entry.rule.id && v1.version == entry.versions[1].version),
                "{} @1 identity must be exported in V1_RULES",
                entry.rule.id
            );
        }
    }
}

#[test]
fn ian_441_parameter_validators_enforce_provider_documented_bounds() {
    // BackupDR retention days: 1..=36135
    for param in [
        &PLAN_MIN_BACKUP_RETENTION_DAYS,
        &VAULT_MIN_BACKUP_RETENTION_DAYS,
    ] {
        assert!(param.accepts(&SettingValue::Days { days: 1 }));
        assert!(param.accepts(&SettingValue::Days { days: 36_135 }));
        assert!(!param.accepts(&SettingValue::Days { days: 0 }));
        assert!(!param.accepts(&SettingValue::Days { days: 36_136 }));
    }

    // Cloud Storage bucket retention days: 1..=36525
    assert!(BUCKET_MIN_BACKUP_RETENTION_DAYS.accepts(&SettingValue::Days { days: 1 }));
    assert!(BUCKET_MIN_BACKUP_RETENTION_DAYS.accepts(&SettingValue::Days { days: 36_525 }));
    assert!(!BUCKET_MIN_BACKUP_RETENTION_DAYS.accepts(&SettingValue::Days { days: 0 }));
    assert!(!BUCKET_MIN_BACKUP_RETENTION_DAYS.accepts(&SettingValue::Days { days: 36_526 }));

    // Restore test interval days: positive u16 (1..=65535)
    assert!(RESTORE_TEST_INTERVAL_DAYS.accepts(&SettingValue::Days { days: 1 }));
    assert!(RESTORE_TEST_INTERVAL_DAYS.accepts(&SettingValue::Days { days: u16::MAX }));
    assert!(!RESTORE_TEST_INTERVAL_DAYS.accepts(&SettingValue::Days { days: 0 }));

    // Positive hours labels
    for param in [&MAX_BACKUP_AGE_HOURS, &APP_CONTROL_LOG_WINDOW_HOURS] {
        assert!(param.accepts(&SettingValue::Label {
            label: "1".to_owned()
        }));
        assert!(param.accepts(&SettingValue::Label {
            label: "24".to_owned()
        }));
        for bad in ["0", "01", "-1", "24h", ""] {
            assert!(
                !param.accepts(&SettingValue::Label {
                    label: bad.to_owned()
                }),
                "{} must reject {bad:?}",
                param.key
            );
        }
    }

    // Boolean label for CMEK
    for ok in ["true", "false", "TRUE", "False"] {
        assert!(REQUIRE_BACKUP_VAULT_CMEK.accepts(&SettingValue::Label {
            label: ok.to_owned()
        }));
    }
    for bad in ["yes", "no", "1", "0", "maybe", ""] {
        assert!(!REQUIRE_BACKUP_VAULT_CMEK.accepts(&SettingValue::Label {
            label: bad.to_owned()
        }));
    }

    // GCP IAM principal identifiers
    for ok in [
        "user:alice@northwind.example",
        "group:backup-admins@northwind.example",
        "serviceAccount:backup@northwind-prod-421.iam.gserviceaccount.com",
        "domain:northwind.example",
        "principal://iam.googleapis.com/locations/global/workforcePools/p/subject/alice",
        "principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/*",
    ] {
        assert!(
            APPROVED_BACKUP_ADMIN_PRINCIPALS.accepts(&SettingValue::Names {
                names: vec![ok.to_owned()]
            }),
            "IAM principal {ok:?} must be accepted"
        );
    }
    for bad in [
        "allUsers",
        "allAuthenticatedUsers",
        "alice@northwind.example",
        "user:",
        "user:bad space@northwind.example",
    ] {
        assert!(
            !APPROVED_BACKUP_ADMIN_PRINCIPALS.accepts(&SettingValue::Names {
                names: vec![bad.to_owned()]
            }),
            "IAM principal {bad:?} must be rejected"
        );
    }

    // OS Policy Assignment RFC 1035 ID or full path
    for ok in [
        "e8-app-control",
        "A1-policy",
        "projects/northwind-prod-421/locations/australia-southeast1-a/osPolicyAssignments/E8-App-Control",
    ] {
        assert!(
            APP_CONTROL_POLICY_ASSIGNMENT_IDS.accepts(&SettingValue::Names {
                names: vec![ok.to_owned()]
            }),
            "assignment {ok:?} must be accepted"
        );
    }
    for bad in [
        "1starts-with-digit",
        "ends-with-hyphen-",
        "has_underscore",
        &"a".repeat(64),
        "projects/p/locations/us-central1-a/wrongType/app-control",
        "projects/p/locations/us-central1-a/osPolicyAssignments/1bad",
    ] {
        assert!(
            !APP_CONTROL_POLICY_ASSIGNMENT_IDS.accepts(&SettingValue::Names {
                names: vec![bad.to_owned()]
            }),
            "assignment {bad:?} must be rejected"
        );
    }

    // GCP location IDs
    for ok in ["australia-southeast1", "us-central1", "us"] {
        assert!(
            ALLOWED_BACKUP_VAULT_LOCATIONS.accepts(&SettingValue::Names {
                names: vec![ok.to_owned()]
            })
        );
    }
    for bad in ["-bad", "bad-", "has_underscore", &"a".repeat(64)] {
        assert!(
            !ALLOWED_BACKUP_VAULT_LOCATIONS.accepts(&SettingValue::Names {
                names: vec![bad.to_owned()]
            })
        );
    }

    // Cloud Storage bucket names
    let long_dotted = format!("{}.{}.{}.a", "a".repeat(63), "b".repeat(63), "c".repeat(63));
    for ok in ["abc", "northwind-backups", "backups_2026", &long_dotted] {
        assert!(
            BACKUP_BUCKETS.accepts(&SettingValue::Names {
                names: vec![ok.to_owned()]
            }),
            "bucket {ok:?} must be accepted"
        );
    }
    let too_long_undotted = "a".repeat(64);
    let too_long_label = format!("{}.b", "a".repeat(64));
    let too_long_dotted = format!(
        "{}.{}.{}.{}",
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(60)
    );
    for bad in [
        "ab",
        "-bad",
        "bad-",
        "two..dots",
        "192.168.5.4",
        "goog-backups",
        "my-google-backups",
        "my-g00gle-backups",
        too_long_undotted.as_str(),
        too_long_label.as_str(),
        too_long_dotted.as_str(),
    ] {
        assert!(
            !BACKUP_BUCKETS.accepts(&SettingValue::Names {
                names: vec![bad.to_owned()]
            }),
            "bucket {bad:?} must be rejected"
        );
    }

    // Lifecycle support_date_overrides (GCP-specific VM and runtime validators)
    for ok in [
        "debian:10=2028-12-31",
        "ubuntu:22.04=2030-04-30",
        "ubuntu-pro-2204-lts=2035-05-31",
        "windows:2012 r2=2028-01-01",
    ] {
        assert!(
            VM_OS_SUPPORT_DATE_OVERRIDES.accepts(&SettingValue::Names {
                names: vec![ok.to_owned()]
            }),
            "VM override {ok:?} must be accepted"
        );
    }
    for bad in [
        "debian:10=2026-02-30",
        "debian:10 = 2028-12-31",
        "ubuntu:22.04:extra=2028-01-01",
        "ubuntu pro=2028-01-01",
        "ubuntu linux:22.04=2028-01-01",
    ] {
        assert!(
            !VM_OS_SUPPORT_DATE_OVERRIDES.accepts(&SettingValue::Names {
                names: vec![bad.to_owned()]
            }),
            "VM override {bad:?} must be rejected"
        );
    }
    assert!(!VM_OS_SUPPORT_DATE_OVERRIDES.accepts(&SettingValue::Names {
        names: vec![
            "debian:10=2028-12-31".to_owned(),
            "DEBIAN:10=2027-01-01".to_owned()
        ]
    }));

    for ok in [
        "cos:125=previous",
        "ubuntu:22.04=Previous",
        "ubuntu-pro-2204-lts=older",
        "windows:2012 r2=older",
    ] {
        assert!(
            VM_OS_RELEASE_CURRENCY_OVERRIDES.accepts(&SettingValue::Names {
                names: vec![ok.to_owned()]
            }),
            "VM currency override {ok:?} must be accepted"
        );
    }
    for bad in [
        "debian:10=current",
        "debian:10 = previous",
        "ubuntu:22.04:extra=older",
        "ubuntu pro=previous",
        "ubuntu linux:22.04=older",
    ] {
        assert!(
            !VM_OS_RELEASE_CURRENCY_OVERRIDES.accepts(&SettingValue::Names {
                names: vec![bad.to_owned()]
            }),
            "VM currency override {bad:?} must be rejected"
        );
    }
    assert!(
        !VM_OS_RELEASE_CURRENCY_OVERRIDES.accepts(&SettingValue::Names {
            names: vec![
                "debian:10=previous".to_owned(),
                "DEBIAN:10=older".to_owned()
            ]
        })
    );

    for ok in [
        "cloud-functions:python310=2028-01-01",
        "app-engine:python=2028-01-01",
        "gke:1.33=2027-08-12",
        "gke:1.35.2-gke.1100=2027-08-12",
        "python310=2028-01-01",
    ] {
        assert!(
            RUNTIME_SUPPORT_DATE_OVERRIDES.accepts(&SettingValue::Names {
                names: vec![ok.to_owned()]
            }),
            "runtime override {ok:?} must be accepted"
        );
    }
    for bad in [
        "python310=2026-02-30",
        "python310 = 2028-12-31",
        "cloud-functions:python 310=2028-01-01",
        "python 310=2028-01-01",
        "cloudfunctions:python310=2028-01-01",
        "appengine:python310=2028-01-01",
        "gke:1.33:extra=2028-01-01",
        "debian:10=2028-12-31",
    ] {
        assert!(
            !RUNTIME_SUPPORT_DATE_OVERRIDES.accepts(&SettingValue::Names {
                names: vec![bad.to_owned()]
            }),
            "runtime override {bad:?} must be rejected"
        );
    }
    assert!(
        !RUNTIME_SUPPORT_DATE_OVERRIDES.accepts(&SettingValue::Names {
            names: vec![
                "gke:1.33=2028-12-31".to_owned(),
                "GKE:1.33=2027-01-01".to_owned()
            ]
        })
    );
}

#[tokio::test]
async fn ian_441_unset_settings_return_insufficient_with_settings_page_guidance() {
    let source = e8_compliant();
    let results = run_with(&source, project(), &EssentialEightSettings::defaults()).await;

    let expected_missing: [(RuleIdentity, &[&str]); 8] = [
        (
            BACKUPDR_VAULT_IAM_CONTROLS,
            &[APPROVED_BACKUP_ADMIN_PRINCIPALS.key],
        ),
        (
            OSCONFIG_APP_CONTROL_POLICIES,
            &[APP_CONTROL_POLICY_ASSIGNMENT_IDS.key],
        ),
        (
            BACKUPDR_PLAN_COVERAGE_AND_JOBS,
            &[PLAN_MIN_BACKUP_RETENTION_DAYS.key, MAX_BACKUP_AGE_HOURS.key],
        ),
        (
            BACKUPDR_RESTORE_OPERATIONS,
            &[RESTORE_TEST_INTERVAL_DAYS.key],
        ),
        (
            BACKUPDR_VAULT_IMMUTABILITY_LOCK,
            &[VAULT_MIN_BACKUP_RETENTION_DAYS.key],
        ),
        (
            BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
            &[
                REQUIRE_BACKUP_VAULT_CMEK.key,
                ALLOWED_BACKUP_VAULT_LOCATIONS.key,
            ],
        ),
        (
            CLOUD_LOGGING_APP_CONTROL_EVENTS,
            &[APP_CONTROL_LOG_WINDOW_HOURS.key],
        ),
        (STORAGE_BUCKET_LOCK_IMMUTABILITY, &[BACKUP_BUCKETS.key]),
    ];

    for (rule, param_keys) in expected_missing {
        let result = result_of(&results, rule);
        assert_eq!(
            result.outcome(),
            Outcome::InsufficientEvidence,
            "{}",
            rule.id
        );
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::SettingNotSet],
            "{}",
            rule.id
        );
        assert!(
            !result
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::UnconfirmedRoster),
            "{}",
            rule.id
        );
        assert_eq!(result.blocking_settings(), param_keys, "{}", rule.id);
        for param_key in param_keys {
            assert!(
                result
                    .observations()
                    .iter()
                    .any(|obs| obs.detail.contains(param_key)
                        && obs.detail.contains("Settings page")),
                "{} must mention {param_key} and Settings page: {:?}",
                rule.id,
                result.observations()
            );
        }
        verify_exported_bundle(result);
    }

    // Setting backup_buckets while leaving min_backup_retention_days unset still returns
    // InsufficientEvidence naming min_backup_retention_days (unless a structural failure exists).
    let bucket_no_days =
        EssentialEightSettings::defaults().with_backup_buckets(&["northwind-backups"]);
    let bucket_results = run_with(&source, project(), &bucket_no_days).await;
    let bucket_res = result_of(&bucket_results, STORAGE_BUCKET_LOCK_IMMUTABILITY);
    assert_eq!(bucket_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        bucket_res.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert!(
        !bucket_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(
        bucket_res.blocking_settings(),
        [BUCKET_MIN_BACKUP_RETENTION_DAYS.key]
    );
    assert!(
        bucket_res
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("min_backup_retention_days")
                && obs.detail.contains("Settings page"))
    );
    verify_exported_bundle(bucket_res);

    // Setting only allowed_backup_vault_locations while leaving require_backup_vault_cmek unset
    // still returns InsufficientEvidence naming require_backup_vault_cmek (no default!).
    let vault_no_cmek =
        EssentialEightSettings::defaults().with_allowed_backup_vault_locations(&[LOCATION]);
    let vault_results = run_with(&source, project(), &vault_no_cmek).await;
    let vault_res = result_of(&vault_results, BACKUPDR_VAULT_SECURITY_AND_RESILIENCE);
    assert_eq!(vault_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        vault_res.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert!(
        !vault_res
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(
        vault_res.blocking_settings(),
        [REQUIRE_BACKUP_VAULT_CMEK.key]
    );
    assert!(
        vault_res
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("require_backup_vault_cmek")
                && obs.detail.contains("Settings page"))
    );
    verify_exported_bundle(vault_res);
}

#[tokio::test]
async fn ian_441_state_none_semantics_across_all_names_parameters() {
    let source = e8_compliant();

    // 1. approved_backup_admin_principals == State::None -> 0 approved:
    //    any human/service-account grant fails; only BackupDR service agent passes.
    let none_admins = EssentialEightSettings::defaults().with_no_approved_backup_admins();
    let failed_res = run_with(&source, project(), &none_admins).await;
    assert!(failed(&failed_res, BACKUPDR_VAULT_IAM_CONTROLS));
    verify_exported_bundle(result_of(&failed_res, BACKUPDR_VAULT_IAM_CONTROLS));

    let mut sa_only = e8_compliant();
    sa_only.set(
        format!("{RESOURCE_MANAGER}/projects/{PROJECT}:getIamPolicy"),
        Ok(json!({ "bindings": [{
            "role": "roles/backupdr.backupVaultAdmin",
            "members": ["serviceAccount:service-123456@gcp-sa-backupdr.iam.gserviceaccount.com"]
        }] })),
    );
    let passed_res = run_with(&sa_only, project(), &none_admins).await;
    assert!(passed(&passed_res, BACKUPDR_VAULT_IAM_CONTROLS));
    verify_exported_bundle(result_of(&passed_res, BACKUPDR_VAULT_IAM_CONTROLS));

    // 2. app_control_policy_assignment_ids == State::None -> InsufficientEvidence
    let none_app_ctrl =
        EssentialEightSettings::defaults().with_no_app_control_policy_assignment_ids();
    let app_ctrl_res = run_with(&source, project(), &none_app_ctrl).await;
    assert!(insufficient(&app_ctrl_res, OSCONFIG_APP_CONTROL_POLICIES));
    verify_exported_bundle(result_of(&app_ctrl_res, OSCONFIG_APP_CONTROL_POLICIES));

    // 3. allowed_backup_vault_locations == State::None -> InsufficientEvidence
    let none_locs = EssentialEightSettings::defaults()
        .with_require_backup_vault_cmek(true)
        .with_no_allowed_backup_vault_locations();
    let loc_res = run_with(&source, project(), &none_locs).await;
    assert!(insufficient(
        &loc_res,
        BACKUPDR_VAULT_SECURITY_AND_RESILIENCE
    ));
    verify_exported_bundle(result_of(&loc_res, BACKUPDR_VAULT_SECURITY_AND_RESILIENCE));

    // 4. backup_buckets == State::None -> NotApplicable EVEN WHEN min_backup_retention_days is Unset
    let none_buckets = EssentialEightSettings::defaults().with_no_backup_buckets();
    let bucket_results = run_with(&source, project(), &none_buckets).await;
    let bucket_res = result_of(&bucket_results, STORAGE_BUCKET_LOCK_IMMUTABILITY);
    assert_eq!(bucket_res.outcome(), Outcome::NotApplicable);
    assert_eq!(
        bucket_res.collection().coverage.state(),
        CoverageState::Complete
    );
    let verified = verify_exported_bundle(bucket_res);
    assert_eq!(verified.outcome, Outcome::NotApplicable);

    // 5, 6 & 7. support_date_overrides / release_currency_overrides == State::None -> 0 overrides, uses catalog
    let none_overrides = EssentialEightSettings::defaults()
        .with_no_vm_os_support_date_overrides()
        .with_no_vm_os_release_currency_overrides()
        .with_no_runtime_support_date_overrides();
    let eol_results = run_with(&source, project(), &none_overrides).await;
    assert!(passed(&eol_results, VM_OS_VERSION_AND_EOL));
    assert!(passed(&eol_results, VM_OS_RELEASE_CURRENCY));
    assert!(passed(&eol_results, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));
    verify_exported_bundle(result_of(&eol_results, VM_OS_VERSION_AND_EOL));
    verify_exported_bundle(result_of(&eol_results, VM_OS_RELEASE_CURRENCY));
    verify_exported_bundle(result_of(&eol_results, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));
}

#[tokio::test]
async fn ian_441_c4_mixed_case_full_os_policy_assignment_path_matches_and_replays() {
    let source = e8_compliant();
    let full_path =
        format!("projects/{PROJECT}/locations/{ZONE}/osPolicyAssignments/E8-App-Control");
    let settings =
        EssentialEightSettings::defaults().with_app_control_policy_assignment_ids(&[&full_path]);
    let results = run_with(&source, project(), &settings).await;
    let result = result_of(&results, OSCONFIG_APP_CONTROL_POLICIES);
    assert!(passed(&results, OSCONFIG_APP_CONTROL_POLICIES));
    let verified = verify_exported_bundle(result);
    assert_eq!(verified.outcome, Outcome::Passed);
}

#[tokio::test]
async fn ian_442_vm_os_catalog_boundaries_ubuntu_pro_overrides_and_large_fleet() {
    // 1. Exact catalog EOS boundary: ubuntu:22.04 ends 2027-05-31
    let mut ubuntu22 = e8_compliant();
    ubuntu22.set(
        format!(
            "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"
        ),
        Ok(json!({ "inventories": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/inventory"),
                "osInfo": { "shortName": "ubuntu", "version": "22.04" },
                "items": {}
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/inventory"),
                "osInfo": { "shortName": "windows", "version": "2022" },
                "items": {}
            }
        ] })),
    );

    let on_eos = Utc.with_ymd_and_hms(2027, 5, 31, 12, 0, 0).unwrap();
    let day_after = Utc.with_ymd_and_hms(2027, 6, 1, 0, 0, 1).unwrap();
    let defaults = EssentialEightSettings::defaults();

    let pass_on_eos = run_with_times(&ubuntu22, project(), &defaults, on_eos, on_eos).await;
    let pass_res = result_of(&pass_on_eos, VM_OS_VERSION_AND_EOL);
    assert!(passed(&pass_on_eos, VM_OS_VERSION_AND_EOL));
    assert!(
        pass_res
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("lifecycle catalog")
                && obs.detail.contains("gcp-vm-ubuntu-22-04")),
        "expected lifecycle catalog provenance: {:?}",
        pass_res.observations()
    );
    verify_exported_bundle(pass_res);

    let fail_after = run_with_times(&ubuntu22, project(), &defaults, day_after, day_after).await;
    assert!(failed(&fail_after, VM_OS_VERSION_AND_EOL));
    verify_exported_bundle(result_of(&fail_after, VM_OS_VERSION_AND_EOL));

    // 2. Ubuntu Pro boot-disk license precedence: passes on 2028-01-01 (EOS 2032-05-31)
    let make_ubuntu_pro = |ubuntu_version: &str| {
        let mut source = e8_compliant();
        source.set(
            format!("{COMPUTE}/projects/{PROJECT}/aggregated/instances"),
            Ok(json!({ "items": {
                format!("zones/{ZONE}"): { "instances": [
                    {
                        "id": "1001",
                        "name": "web-pro",
                        "status": "RUNNING",
                        "zone": format!("projects/{PROJECT}/zones/{ZONE}"),
                        "disks": [{
                            "boot": true,
                            "licenses": [
                                "https://www.googleapis.com/compute/v1/projects/ubuntu-os-pro-cloud/global/licenses/ubuntu-pro-2204-lts"
                            ]
                        }]
                    },
                    {
                        "id": "1002",
                        "name": "win-1",
                        "status": "RUNNING",
                        "zone": format!("projects/{PROJECT}/zones/{ZONE}")
                    }
                ] }
            } })),
        );
        source.set(
            format!(
                "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"
            ),
            Ok(json!({ "inventories": [
                {
                    "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/inventory"),
                    "osInfo": { "shortName": "ubuntu", "version": ubuntu_version },
                    "items": {}
                },
                {
                    "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/inventory"),
                    "osInfo": { "shortName": "windows", "version": "2022" },
                    "items": {}
                }
            ] })),
        );
        source
    };
    let ubuntu_pro = make_ubuntu_pro("22.04");
    let in_2028 = Utc.with_ymd_and_hms(2028, 1, 1, 0, 0, 0).unwrap();
    let pro_res = run_with_times(&ubuntu_pro, project(), &defaults, in_2028, in_2028).await;
    let pro_check = result_of(&pro_res, VM_OS_VERSION_AND_EOL);
    assert!(passed(&pro_res, VM_OS_VERSION_AND_EOL));
    assert!(
        pro_check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("[license: ubuntu-pro-2204-lts]")),
        "expected Ubuntu Pro license provenance: {:?}",
        pro_check.observations()
    );
    verify_exported_bundle(pro_check);

    // Boot-disk license override tightens Ubuntu Pro -> Fails
    let tighten_pro = EssentialEightSettings::defaults()
        .with_vm_os_support_date_overrides(&["ubuntu-pro-2204-lts=2026-01-01"]);
    let tightened = run_with_times(&ubuntu_pro, project(), &tighten_pro, in_2028, in_2028).await;
    assert!(failed(&tightened, VM_OS_VERSION_AND_EOL));
    verify_exported_bundle(result_of(&tightened, VM_OS_VERSION_AND_EOL));

    // 3. In-place upgrade safety: ubuntu:24.04 + stale ubuntu-pro-2204-lts license uses standard
    //    ubuntu:24.04 EOS (2029-05-31), NOT Ubuntu Pro 22.04's 2032-05-31 -> fails on 2029-06-01.
    let upgraded = make_ubuntu_pro("24.04");
    let after_2404 = Utc.with_ymd_and_hms(2029, 6, 1, 0, 0, 0).unwrap();
    let upgraded_res =
        run_with_times(&upgraded, project(), &defaults, after_2404, after_2404).await;
    assert!(failed(&upgraded_res, VM_OS_VERSION_AND_EOL));
    verify_exported_bundle(result_of(&upgraded_res, VM_OS_VERSION_AND_EOL));

    // 4. Workspace override extends EOL debian:10 -> Passes with workspace override provenance;
    //    tightening active debian:12 -> Fails.
    let mut deb10 = e8_compliant();
    deb10.set(
        format!(
            "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"
        ),
        Ok(json!({ "inventories": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/inventory"),
                "osInfo": { "shortName": "debian", "version": "10" },
                "items": {}
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/inventory"),
                "osInfo": { "shortName": "windows", "version": "2022" },
                "items": {}
            }
        ] })),
    );
    let extend_deb10 = EssentialEightSettings::defaults()
        .with_vm_os_support_date_overrides(&["debian:10=2028-12-31"]);
    let extended = run_with(&deb10, project(), &extend_deb10).await;
    let ext_check = result_of(&extended, VM_OS_VERSION_AND_EOL);
    assert!(passed(&extended, VM_OS_VERSION_AND_EOL));
    assert!(
        ext_check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("workspace override"))
    );
    verify_exported_bundle(ext_check);

    let tighten_deb12 = EssentialEightSettings::defaults()
        .with_vm_os_support_date_overrides(&["debian:12=2026-01-01"]);
    let tightened_deb12 = run_with(&e8_compliant(), project(), &tighten_deb12).await;
    assert!(failed(&tightened_deb12, VM_OS_VERSION_AND_EOL));
    verify_exported_bundle(result_of(&tightened_deb12, VM_OS_VERSION_AND_EOL));

    // 5. NoPublishedEndDate (fedora-coreos:41) -> InsufficientEvidence unless overridden
    let mut fcos = e8_compliant();
    fcos.set(
        format!(
            "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"
        ),
        Ok(json!({ "inventories": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/inventory"),
                "osInfo": { "shortName": "fedora-coreos", "version": "41" },
                "items": {}
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/inventory"),
                "osInfo": { "shortName": "windows", "version": "2022" },
                "items": {}
            }
        ] })),
    );
    let fcos_default = run_with(&fcos, project(), &defaults).await;
    assert!(insufficient(&fcos_default, VM_OS_VERSION_AND_EOL));
    verify_exported_bundle(result_of(&fcos_default, VM_OS_VERSION_AND_EOL));

    let fcos_override = EssentialEightSettings::defaults()
        .with_vm_os_support_date_overrides(&["fedora-coreos:41=2028-01-01"]);
    let fcos_pass = run_with(&fcos, project(), &fcos_override).await;
    assert!(passed(&fcos_pass, VM_OS_VERSION_AND_EOL));
    verify_exported_bundle(result_of(&fcos_pass, VM_OS_VERSION_AND_EOL));

    // 6. Missing OS Config inventory stays InsufficientEvidence even when boot disk has a license;
    //    real Unsupported takes precedence over missing inventory / NoPublishedEndDate.
    let mut missing_inv = make_ubuntu_pro("22.04");
    missing_inv.set(
        format!(
            "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"
        ),
        Ok(json!({ "inventories": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/inventory"),
                "osInfo": { "shortName": "windows", "version": "2022" },
                "items": {}
            }
        ] })),
    );
    let missing_res = run_with(&missing_inv, project(), &defaults).await;
    assert!(insufficient(&missing_res, VM_OS_VERSION_AND_EOL));
    verify_exported_bundle(result_of(&missing_res, VM_OS_VERSION_AND_EOL));

    let mut unsupported_and_missing = make_ubuntu_pro("22.04");
    unsupported_and_missing.set(
        format!(
            "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"
        ),
        Ok(json!({ "inventories": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/inventory"),
                "osInfo": { "shortName": "debian", "version": "10" },
                "items": {}
            }
        ] })),
    );
    let failed_over_missing = run_with(&unsupported_and_missing, project(), &defaults).await;
    assert!(failed(&failed_over_missing, VM_OS_VERSION_AND_EOL));
    verify_exported_bundle(result_of(&failed_over_missing, VM_OS_VERSION_AND_EOL));

    // 7. Large fleet (250 VMs) stays under portable::MAX_BYTES and replays cleanly
    let mut large_fleet = e8_compliant();
    let instances: Vec<Value> = (0..250)
        .map(|i| {
            json!({
                "id": format!("{}", 2000 + i),
                "name": format!("fleet-vm-{i:03}"),
                "status": "RUNNING",
                "zone": format!("projects/{PROJECT}/zones/{ZONE}")
            })
        })
        .collect();
    let inventories: Vec<Value> = (0..250)
        .map(|i| {
            json!({
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/{}/inventory", 2000 + i),
                "osInfo": { "shortName": "debian", "version": "12" },
                "items": {}
            })
        })
        .collect();
    large_fleet.set(
        format!("{COMPUTE}/projects/{PROJECT}/aggregated/instances"),
        Ok(json!({ "items": { format!("zones/{ZONE}"): { "instances": instances } } })),
    );
    large_fleet.set(
        format!(
            "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"
        ),
        Ok(json!({ "inventories": inventories })),
    );
    let fleet_results = run_with(&large_fleet, project(), &defaults).await;
    let fleet_check = result_of(&fleet_results, VM_OS_VERSION_AND_EOL);
    assert!(passed(&fleet_results, VM_OS_VERSION_AND_EOL));
    verify_exported_bundle(fleet_check);
}

#[tokio::test]
async fn ian_442_online_runtimes_catalog_disambiguation_gke_and_no_published_end_date() {
    let defaults = EssentialEightSettings::defaults();

    // 1. Exact catalog EOS boundary: cloud-functions python310 ends 2026-10-04
    let mut cf_py310 = e8_compliant();
    cf_py310.set(
        format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
        Ok(json!({ "functions": [{
            "name": "fn-py310",
            "state": "ACTIVE",
            "buildConfig": { "runtime": "python310" }
        }] })),
    );
    let on_eos = Utc.with_ymd_and_hms(2026, 10, 4, 23, 59, 0).unwrap();
    let day_after = Utc.with_ymd_and_hms(2026, 10, 5, 0, 0, 1).unwrap();

    let pass_on_eos = run_with_times(&cf_py310, project(), &defaults, on_eos, on_eos).await;
    let pass_check = result_of(&pass_on_eos, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES);
    assert!(passed(&pass_on_eos, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));
    assert!(
        pass_check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("lifecycle catalog"))
    );
    verify_exported_bundle(pass_check);

    let fail_after = run_with_times(&cf_py310, project(), &defaults, day_after, day_after).await;
    assert!(failed(&fail_after, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));
    verify_exported_bundle(result_of(&fail_after, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));

    // 2. Cloud Functions vs App Engine same runtime ID disambiguation
    let mut both_py310 = cf_py310;
    both_py310.set(
        format!("{APP_ENGINE}/apps/{PROJECT}/services/default/versions"),
        Ok(json!({ "versions": [{
            "id": "v1",
            "runtime": "python310",
            "servingStatus": "SERVING"
        }] })),
    );
    // Extending only cloud-functions:python310 leaves app-engine python310 failing
    let cf_only_override = EssentialEightSettings::defaults()
        .with_runtime_support_date_overrides(&["cloud-functions:python310=2028-01-01"]);
    let cf_only_res = run_with(&both_py310, project(), &cf_only_override).await;
    assert!(failed(&cf_only_res, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));
    verify_exported_bundle(result_of(&cf_only_res, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));

    // Service-qualified app-engine:python310 overrides unqualified python310
    let precedence_override = EssentialEightSettings::defaults()
        .with_runtime_support_date_overrides(&[
            "python310=2028-01-01",
            "app-engine:python310=2026-01-01",
        ]);
    let prec_res = run_with(&both_py310, project(), &precedence_override).await;
    assert!(failed(&prec_res, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));
    verify_exported_bundle(result_of(&prec_res, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));

    // Unqualified python310 extends both services -> Passes
    let both_override = EssentialEightSettings::defaults()
        .with_runtime_support_date_overrides(&["python310=2028-01-01"]);
    let both_pass = run_with(&both_py310, project(), &both_override).await;
    assert!(passed(&both_pass, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));
    verify_exported_bundle(result_of(&both_pass, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));

    // 3. GKE override makes 1.33.2-gke.1100 pass with workspace override provenance
    let mut gke_133 = e8_compliant();
    gke_133.set(
        format!("{CONTAINER}/projects/{PROJECT}/locations/-/clusters"),
        Ok(json!({ "clusters": [{
            "name": "gke-133",
            "currentMasterVersion": "1.33.2-gke.1100",
            "nodePools": [{
                "name": "pool-1",
                "status": "RUNNING",
                "version": "1.33.2-gke.1100"
            }]
        }] })),
    );
    let gke_override = EssentialEightSettings::defaults()
        .with_runtime_support_date_overrides(&["gke:1.33=2027-08-12"]);
    let gke_pass = run_with(&gke_133, project(), &gke_override).await;
    let gke_check = result_of(&gke_pass, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES);
    assert!(passed(&gke_pass, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));
    assert!(
        gke_check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("workspace override"))
    );
    verify_exported_bundle(gke_check);

    // 4. App Engine Flexible custom / unversioned python -> NoPublishedEndDate -> InsufficientEvidence
    for flex_runtime in ["custom", "python"] {
        let mut flex = e8_compliant();
        flex.set(
            format!("{APP_ENGINE}/apps/{PROJECT}/services/default/versions"),
            Ok(json!({ "versions": [{
                "id": "v-flex",
                "runtime": flex_runtime,
                "servingStatus": "SERVING"
            }] })),
        );
        let flex_res = run_with(&flex, project(), &defaults).await;
        assert!(
            insufficient(&flex_res, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES),
            "App Engine {flex_runtime} must return InsufficientEvidence, never Passed"
        );
        verify_exported_bundle(result_of(&flex_res, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES));
    }
}

#[tokio::test]
async fn ian_441_all_judges_verify_unread_and_refuse_tampering() {
    let settings = full_parameters();
    let results = run_with(&e8_compliant(), project(), &settings).await;

    let judged_rules: [RuleIdentity; 14] = [
        BACKUPDR_VAULT_IAM_CONTROLS,
        OSCONFIG_APP_CONTROL_POLICIES,
        VM_OS_VERSION_AND_EOL,
        VM_OS_RELEASE_CURRENCY,
        BACKUPDR_PLAN_COVERAGE_AND_JOBS,
        BACKUPDR_RESTORE_OPERATIONS,
        BACKUPDR_VAULT_IMMUTABILITY_LOCK,
        BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
        CLOUD_LOGGING_APP_CONTROL_EVENTS,
        STORAGE_BUCKET_LOCK_IMMUTABILITY,
        UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
        SCC_THREAT_FINDINGS_TRIAGED,
        LOGGING_SINKS_AND_ALERTS,
        LOGGING_BUCKET_AND_SINK_IMMUTABILITY,
    ];

    // 1. All 14 passing judged rules replay cleanly, and tampering `outcome` is rejected by every Judge
    for rule in judged_rules {
        let result = result_of(&results, rule);
        assert_eq!(result.outcome(), Outcome::Passed, "{}", rule.id);
        let verified = verify_exported_bundle(result);
        assert_eq!(verified.outcome, Outcome::Passed);

        let mut tampered = portable::export("northwind", result).unwrap();
        tampered.record["outcome"] = json!("failed");
        assert!(
            readdress_and_verify(tampered, rule).is_err(),
            "{} Judge must refuse tampered outcome",
            rule.id
        );
    }

    // 2. All unread_with_settings records for the 14 judged rules replay cleanly via verify_judged
    let unread = rules::unread_with_settings(
        &project(),
        SourceError::Unauthenticated,
        &settings,
        now(),
        now(),
    );
    for rule in judged_rules {
        let result = result_of(&unread, rule);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        let verified = verify_exported_bundle(result);
        assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
    }

    // 3. cloud-logging-app-control-events Judge rejects referenceTime > finishedAt
    let logging_result = result_of(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS);
    let mut bad_ref_time = portable::export("northwind", logging_result).unwrap();
    bad_ref_time.record["judged"]["data"]["referenceTime"] =
        json!((now() + Duration::hours(1)).to_rfc3339());
    assert!(
        readdress_and_verify(bad_ref_time, CLOUD_LOGGING_APP_CONTROL_EVENTS).is_err(),
        "cloud-logging Judge must reject referenceTime > finishedAt"
    );
}

// =========================================================================
// Gate 2 regression tests: priority trimming, whole-second replay, judge
// tampering closures, Unix-epoch log window clamping, GCP override hygiene
// =========================================================================

#[tokio::test]
async fn gate2_f1_vm_os_eol_200_vms_trims_supported_before_failing_and_fits_64kib() {
    let mut source = e8_compliant();
    let instances: Vec<Value> = (0..200)
        .map(|i| {
            json!({
                "id": format!("{}", 3000 + i),
                "name": format!("fleet-vm-{i:03}"),
                "status": "RUNNING",
                "zone": format!("projects/{PROJECT}/zones/{ZONE}")
            })
        })
        .collect();
    let inventories: Vec<Value> = (0..200)
        .map(|i| {
            let version = if i == 199 { "20.04" } else { "24.04" };
            json!({
                "name": format!(
                    "projects/{PROJECT}/locations/{ZONE}/instances/{}/inventory",
                    3000 + i
                ),
                "osInfo": { "shortName": "ubuntu", "version": version },
                "items": {}
            })
        })
        .collect();
    source.set(
        format!("{COMPUTE}/projects/{PROJECT}/aggregated/instances"),
        Ok(json!({ "items": { format!("zones/{ZONE}"): { "instances": instances } } })),
    );
    source.set(
        format!(
            "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"
        ),
        Ok(json!({ "inventories": inventories })),
    );

    let defaults = EssentialEightSettings::defaults();
    let results = run_with(&source, project(), &defaults).await;
    let res = result_of(&results, VM_OS_VERSION_AND_EOL);
    assert_eq!(res.outcome(), Outcome::Failed);
    let max_ws = "w".repeat(64);
    assert!(portable::fits(&max_ws, res));
    let verified = verify_exported_bundle(res);
    assert_eq!(verified.outcome, Outcome::Failed);
    assert!(
        res.observations()
            .iter()
            .any(|o| o.key == "unsupported-os-199" && o.detail.contains("lifecycle catalog")),
        "failing VM observation and provenance must survive trimming: {:?}",
        res.observations()
            .iter()
            .take(5)
            .map(|o| &o.key)
            .collect::<Vec<_>>()
    );
    assert!(
        res.observations()
            .iter()
            .any(|o| o.key == "omitted-observations"),
        "expected trimming to omit informational supported observations"
    );
}

#[tokio::test]
async fn gate2_f1_online_runtimes_200_functions_and_eol_gke_keeps_gke_failure_and_fits_64kib() {
    let mut source = e8_compliant();
    let functions: Vec<Value> = (0..200)
        .map(|i| {
            json!({
                "name": format!("projects/{PROJECT}/locations/{LOCATION}/functions/fn-{i:03}"),
                "state": "ACTIVE",
                "buildConfig": { "runtime": "python312" }
            })
        })
        .collect();
    source.set(
        format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
        Ok(json!({ "functions": functions })),
    );
    source.set(
        format!("{CONTAINER}/projects/{PROJECT}/locations/-/clusters"),
        Ok(json!({ "clusters": [{
            "name": "eol-gke",
            "currentMasterVersion": "1.32.2-gke.100"
        }] })),
    );

    let defaults = EssentialEightSettings::defaults();
    let results = run_with(&source, project(), &defaults).await;
    let res = result_of(&results, UNSUPPORTED_ONLINE_SERVICE_RUNTIMES);
    assert_eq!(res.outcome(), Outcome::Failed);
    let max_ws = "w".repeat(64);
    assert!(portable::fits(&max_ws, res));
    let verified = verify_exported_bundle(res);
    assert_eq!(verified.outcome, Outcome::Failed);
    assert!(
        res.observations()
            .iter()
            .any(|o| o.key == "gke-unsupported-0" && o.detail.contains("lifecycle catalog")),
        "failing GKE observation and provenance must survive trimming: {:?}",
        res.observations()
            .iter()
            .take(5)
            .map(|o| &o.key)
            .collect::<Vec<_>>()
    );
    assert!(
        res.observations()
            .iter()
            .any(|o| o.key == "omitted-observations"),
        "expected trimming to omit informational supported runtime observations"
    );
}

#[tokio::test]
async fn gate2_r2_f1_whole_second_timestamp_consistency_in_backupdr_plan_and_restore_judges() {
    let finished_at =
        Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap() + Duration::milliseconds(100);
    let same_sec_later = "2026-12-06T12:00:00.500Z";

    let mut source = e8_compliant();
    let plan_name = format!("projects/{PROJECT}/locations/{LOCATION}/backupPlans/daily-prod-plan");
    source.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupPlanAssociations"),
        Ok(json!({ "backupPlanAssociations": [{
            "name": "assoc-1",
            "state": "ACTIVE",
            "resource": "vm-1",
            "backupPlan": plan_name,
            "rulesConfigInfo": [{
                "ruleId": "daily-rule",
                "lastBackupState": "SUCCEEDED",
                "lastSuccessfulBackupConsistencyTime": same_sec_later
            }]
        }] })),
    );
    source.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/{LOCATION}/operations"),
        Ok(json!({ "operations": [{
            "name": "op-same-sec",
            "done": true,
            "metadata": {
                "verb": "restore",
                "endTime": same_sec_later
            }
        }] })),
    );

    let params = full_parameters();
    let results = run_with_times(&source, project(), &params, finished_at, finished_at).await;

    let plan_res = result_of(&results, BACKUPDR_PLAN_COVERAGE_AND_JOBS);
    assert_eq!(plan_res.outcome(), Outcome::Passed);
    assert_eq!(verify_exported_bundle(plan_res).outcome, Outcome::Passed);

    let restore_res = result_of(&results, BACKUPDR_RESTORE_OPERATIONS);
    assert_eq!(restore_res.outcome(), Outcome::Passed);
    assert_eq!(verify_exported_bundle(restore_res).outcome, Outcome::Passed);
}

#[tokio::test]
async fn gate2_r2_f3_backupdr_plan_coverage_empty_associations_with_gap_records_no_associations() {
    let mut source = e8_compliant();
    source.set(
        format!("{BACKUP_DR}/projects/{PROJECT}/locations/-/backupPlanAssociations"),
        Err(SourceError::PermissionDenied),
    );

    let params = full_parameters();
    let results = run_with(&source, project(), &params).await;
    let plan_res = result_of(&results, BACKUPDR_PLAN_COVERAGE_AND_JOBS);
    assert_eq!(plan_res.outcome(), Outcome::InsufficientEvidence);
    let verified = verify_exported_bundle(plan_res);
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence);

    let mut bundle = portable::export("northwind", plan_res).unwrap();
    assert_eq!(
        bundle.record["judged"]["data"]["noAssociations"],
        json!(true)
    );

    // Even if coverage were tampered to Complete, the Judge still evaluates InsufficientEvidence.
    bundle.record["coverage"] = json!({ "state": "complete", "reasons": [] });
    bundle.record["outcome"] = json!("passed");
    assert!(
        readdress_and_verify(bundle, BACKUPDR_PLAN_COVERAGE_AND_JOBS).is_err(),
        "empty associations with read gap must never replay as Passed"
    );
}

#[tokio::test]
async fn gate2_c1_b1_cloud_logging_judge_refuses_unreadable_sinks_or_entries_as_passed() {
    let params = full_parameters();
    let results = run_with(&e8_compliant(), project(), &params).await;
    let pass_res = result_of(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS);
    assert_eq!(pass_res.outcome(), Outcome::Passed);

    // 1. Tampered Complete record claiming sinksReadable=false and entriesReadable=false -> Err
    let mut both_unreadable = portable::export("northwind", pass_res).unwrap();
    both_unreadable.record["judged"]["data"] = json!({
        "referenceTime": now().to_rfc3339(),
        "sinksReadable": false,
        "activeRoutingSinks": 0,
        "undecidableSinks": 0,
        "entriesReadable": false,
        "entryTimeInvalid": false
    });
    assert!(
        readdress_and_verify(both_unreadable, CLOUD_LOGGING_APP_CONTROL_EVENTS).is_err(),
        "sinksReadable=false and entriesReadable=false must not replay as Passed"
    );

    // 2. Tampered Complete record claiming sinksReadable=true (1 sink) + entriesReadable=false -> Err
    let mut entries_unreadable = portable::export("northwind", pass_res).unwrap();
    entries_unreadable.record["judged"]["data"] = json!({
        "referenceTime": now().to_rfc3339(),
        "sinksReadable": true,
        "activeRoutingSinks": 1,
        "undecidableSinks": 0,
        "entriesReadable": false,
        "entryTimeInvalid": false
    });
    assert!(
        readdress_and_verify(entries_unreadable, CLOUD_LOGGING_APP_CONTROL_EVENTS).is_err(),
        "entriesReadable=false must not replay as Passed"
    );

    // 3. Inconsistent unreadable flags (sinksReadable=false with activeRoutingSinks=1;
    //    entriesReadable=false with latestAllowedEntryAt present) rejected even for InsufficientEvidence
    let mut inconsistent_sinks = portable::export("northwind", pass_res).unwrap();
    inconsistent_sinks.record["outcome"] = json!("insufficient_evidence");
    inconsistent_sinks.record["judged"]["data"] = json!({
        "referenceTime": now().to_rfc3339(),
        "sinksReadable": false,
        "activeRoutingSinks": 1,
        "undecidableSinks": 0,
        "entriesReadable": true,
        "entryTimeInvalid": false
    });
    assert!(
        readdress_and_verify(inconsistent_sinks, CLOUD_LOGGING_APP_CONTROL_EVENTS).is_err(),
        "sinksReadable=false with non-zero routing sink count must be rejected"
    );

    let mut inconsistent_entries = portable::export("northwind", pass_res).unwrap();
    inconsistent_entries.record["outcome"] = json!("insufficient_evidence");
    inconsistent_entries.record["judged"]["data"] = json!({
        "referenceTime": now().to_rfc3339(),
        "sinksReadable": true,
        "activeRoutingSinks": 1,
        "undecidableSinks": 0,
        "entriesReadable": false,
        "entryTimeInvalid": false,
        "latestAllowedEntryAt": (now() - Duration::hours(1)).to_rfc3339()
    });
    assert!(
        readdress_and_verify(inconsistent_entries, CLOUD_LOGGING_APP_CONTROL_EVENTS).is_err(),
        "entriesReadable=false with populated entry timestamp must be rejected"
    );

    // 4. Live partial pagination gap on entries:list produces a consistent record that replays
    //    cleanly to InsufficientEvidence.
    let mut partial = e8_compliant();
    partial.set_post(
        format!("{LOGGING}/entries:list"),
        None,
        Ok(json!({
            "entries": [{
                "logName": format!("projects/{PROJECT}/logs/windows_event_log"),
                "timestamp": (now() - Duration::hours(1)).to_rfc3339(),
                "jsonPayload": {
                    "Channel": "Microsoft-Windows-AppLocker/EXE and DLL",
                    "EventID": 8002
                }
            }],
            "nextPageToken": "page-2"
        })),
    );
    partial.set_post(
        format!("{LOGGING}/entries:list"),
        Some("page-2"),
        Err(SourceError::RateLimited),
    );
    let partial_results = run_with(&partial, project(), &params).await;
    let partial_res = result_of(&partial_results, CLOUD_LOGGING_APP_CONTROL_EVENTS);
    assert_eq!(partial_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        verify_exported_bundle(partial_res).outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn gate2_c1_b2_b3_b4_backupdr_judges_refuse_stripped_judged_fields() {
    let params = full_parameters();
    let results = run_with(&e8_compliant(), project(), &params).await;

    // B-2: backupdr-plan-coverage-and-jobs rejects stripping minObservedRetentionDays or
    // oldestSucceededBackupTime (individually or together).
    let plan_res = result_of(&results, BACKUPDR_PLAN_COVERAGE_AND_JOBS);
    for stripped_fields in [
        &["minObservedRetentionDays"][..],
        &["oldestSucceededBackupTime"][..],
        &["minObservedRetentionDays", "oldestSucceededBackupTime"][..],
    ] {
        let mut tampered = portable::export("northwind", plan_res).unwrap();
        let data = tampered.record["judged"]["data"].as_object_mut().unwrap();
        for field in stripped_fields {
            data.remove(*field);
        }
        assert!(
            readdress_and_verify(tampered, BACKUPDR_PLAN_COVERAGE_AND_JOBS).is_err(),
            "B-2: omitting {stripped_fields:?} must be rejected"
        );
    }

    // B-3: backupdr-vault-immutability-lock rejects stripping minEnforcedRetentionSeconds or
    // latestEffectiveTime (individually or together).
    let lock_res = result_of(&results, BACKUPDR_VAULT_IMMUTABILITY_LOCK);
    for stripped_fields in [
        &["minEnforcedRetentionSeconds"][..],
        &["latestEffectiveTime"][..],
        &["minEnforcedRetentionSeconds", "latestEffectiveTime"][..],
    ] {
        let mut tampered = portable::export("northwind", lock_res).unwrap();
        let data = tampered.record["judged"]["data"].as_object_mut().unwrap();
        for field in stripped_fields {
            data.remove(*field);
        }
        assert!(
            readdress_and_verify(tampered, BACKUPDR_VAULT_IMMUTABILITY_LOCK).is_err(),
            "B-3: omitting {stripped_fields:?} must be rejected"
        );
    }

    // B-4: backupdr-vault-security-and-resilience rejects stripping vaultLocations.
    let resilience_res = result_of(&results, BACKUPDR_VAULT_SECURITY_AND_RESILIENCE);
    let mut tampered_resilience = portable::export("northwind", resilience_res).unwrap();
    tampered_resilience.record["judged"]["data"]
        .as_object_mut()
        .unwrap()
        .remove("vaultLocations");
    assert!(
        readdress_and_verify(tampered_resilience, BACKUPDR_VAULT_SECURITY_AND_RESILIENCE).is_err(),
        "B-4: omitting vaultLocations must be rejected"
    );
}

#[tokio::test]
async fn gate2_c1_m3_large_app_control_log_window_hours_clamps_cutoff_to_unix_epoch() {
    for large_hours in [20_000_000u32, u32::MAX] {
        let source = e8_compliant();
        let settings =
            EssentialEightSettings::defaults().with_app_control_log_window_hours(large_hours);
        let results = run_with(&source, project(), &settings).await;
        let res = result_of(&results, CLOUD_LOGGING_APP_CONTROL_EVENTS);
        assert_eq!(
            res.outcome(),
            Outcome::Passed,
            "large window {large_hours}h must pass without underflow"
        );
        assert_eq!(verify_exported_bundle(res).outcome, Outcome::Passed);

        let sent = source.sent();
        let filter = sent
            .iter()
            .find_map(|req| match req {
                Request::Read { url, body, .. } if url.ends_with("/entries:list") => {
                    body["filter"].as_str().map(str::to_owned)
                }
                _ => None,
            })
            .expect("expected entries:list request");
        assert!(
            filter.contains("timestamp >= \"1970-01-01T00:00:00Z\""),
            "large window {large_hours}h must clamp cutoff to Unix epoch, got filter: {filter}"
        );
    }
}

#[tokio::test]
async fn osconfig_app_control_multiple_policies_in_one_report_use_unique_keys_and_replay() {
    use std::collections::BTreeSet;

    let params = full_parameters();
    let reports_url = format!(
        "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/osPolicyAssignments/-/reports"
    );
    let assignment =
        format!("projects/{PROJECT}/locations/{ZONE}/osPolicyAssignments/e8-app-control@rev1");

    // Two NON_COMPLIANT policies in one report must produce distinct observation keys and replay.
    let mut non_compliant = e8_compliant();
    non_compliant.set(
        reports_url.clone(),
        Ok(json!({ "osPolicyAssignmentReports": [
            {
                "instance": "1001",
                "osPolicyAssignment": assignment,
                "osPolicyCompliances": [
                    { "osPolicyId": "wdac-enforce", "complianceState": "NON_COMPLIANT" },
                    { "osPolicyId": "applocker-enforce", "complianceState": "NON_COMPLIANT" }
                ]
            },
            {
                "instance": "1002",
                "osPolicyAssignment": assignment,
                "osPolicyCompliances": [
                    { "osPolicyId": "wdac-enforce", "complianceState": "COMPLIANT" }
                ]
            }
        ] })),
    );
    let results = run_with(&non_compliant, project(), &params).await;
    let result = result_of(&results, OSCONFIG_APP_CONTROL_POLICIES);
    assert_eq!(result.outcome(), Outcome::Failed);

    let obs_keys: BTreeSet<&str> = result
        .observations()
        .iter()
        .map(|obs| obs.key.as_str())
        .collect();
    assert_eq!(
        obs_keys.len(),
        result.observations().len(),
        "every observation key must be unique: {:?}",
        result.observations()
    );
    let wdac = result
        .observations()
        .iter()
        .find(|obs| obs.detail.contains("wdac-enforce"))
        .expect("wdac-enforce non-compliant observation must be recorded");
    let applocker = result
        .observations()
        .iter()
        .find(|obs| obs.detail.contains("applocker-enforce"))
        .expect("applocker-enforce non-compliant observation must be recorded");
    assert_ne!(
        wdac.key, applocker.key,
        "distinct observation keys required"
    );
    let verified = verify_exported_bundle(result);
    assert_eq!(verified.outcome, Outcome::Failed);

    // Two unknown-state policies in one report must also produce distinct keys and replay.
    let mut unknown_states = e8_compliant();
    unknown_states.set(
        reports_url,
        Ok(json!({ "osPolicyAssignmentReports": [
            {
                "instance": "1001",
                "osPolicyAssignment": assignment,
                "osPolicyCompliances": [
                    { "osPolicyId": "wdac-audit", "complianceState": "UNKNOWN" },
                    { "osPolicyId": "applocker-audit", "complianceState": "UNSPECIFIED" }
                ]
            },
            {
                "instance": "1002",
                "osPolicyAssignment": assignment,
                "osPolicyCompliances": [
                    { "osPolicyId": "wdac-enforce", "complianceState": "COMPLIANT" }
                ]
            }
        ] })),
    );
    let unknown_results = run_with(&unknown_states, project(), &params).await;
    let unknown_result = result_of(&unknown_results, OSCONFIG_APP_CONTROL_POLICIES);
    assert_eq!(unknown_result.outcome(), Outcome::InsufficientEvidence);

    let unknown_keys: BTreeSet<&str> = unknown_result
        .observations()
        .iter()
        .map(|obs| obs.key.as_str())
        .collect();
    assert_eq!(
        unknown_keys.len(),
        unknown_result.observations().len(),
        "every unknown-state observation key must be unique: {:?}",
        unknown_result.observations()
    );
    let wdac_unknown = unknown_result
        .observations()
        .iter()
        .find(|obs| obs.detail.contains("wdac-audit"))
        .expect("wdac-audit unknown-state observation must be recorded");
    let applocker_unknown = unknown_result
        .observations()
        .iter()
        .find(|obs| obs.detail.contains("applocker-audit"))
        .expect("applocker-audit unknown-state observation must be recorded");
    assert_ne!(
        wdac_unknown.key, applocker_unknown.key,
        "distinct keys required"
    );
    let verified_unknown = verify_exported_bundle(unknown_result);
    assert_eq!(verified_unknown.outcome, Outcome::InsufficientEvidence);
}

#[tokio::test]
async fn vm_os_version_and_eol_blank_or_omitted_version_with_ubuntu_pro_license_is_insufficient() {
    let pro_license = "https://www.googleapis.com/compute/v1/projects/ubuntu-os-pro-cloud/global/licenses/ubuntu-pro-2204-lts";
    let in_2028 = Utc.with_ymd_and_hms(2028, 1, 1, 0, 0, 0).unwrap();
    let defaults = EssentialEightSettings::defaults();
    let with_license_override = EssentialEightSettings::defaults()
        .with_vm_os_support_date_overrides(&["ubuntu-pro-2204-lts=2035-05-31"]);

    let make_source = |os_info: Value, license: &str| {
        let mut source = e8_compliant();
        source.set(
            format!("{COMPUTE}/projects/{PROJECT}/aggregated/instances"),
            Ok(json!({ "items": {
                format!("zones/{ZONE}"): { "instances": [
                    {
                        "id": "1001",
                        "name": "web-pro",
                        "status": "RUNNING",
                        "zone": format!("projects/{PROJECT}/zones/{ZONE}"),
                        "disks": [{
                            "boot": true,
                            "licenses": [license]
                        }]
                    },
                    {
                        "id": "1002",
                        "name": "win-1",
                        "status": "RUNNING",
                        "zone": format!("projects/{PROJECT}/zones/{ZONE}")
                    }
                ] }
            } })),
        );
        source.set(
            format!(
                "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"
            ),
            Ok(json!({ "inventories": [
                {
                    "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/inventory"),
                    "osInfo": os_info,
                    "items": {}
                },
                {
                    "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/inventory"),
                    "osInfo": { "shortName": "windows", "version": "2022" },
                    "items": {}
                }
            ] })),
        );
        source
    };

    // Blank and omitted osInfo.version must read as InsufficientEvidence even with Ubuntu Pro
    // boot-disk license (and even with a workspace license override), and replay identically.
    for os_info in [
        json!({ "shortName": "ubuntu", "version": "" }),
        json!({ "shortName": "ubuntu", "version": "   " }),
        json!({ "shortName": "ubuntu" }),
    ] {
        let source = make_source(os_info.clone(), pro_license);
        for settings in [&defaults, &with_license_override] {
            let results = run_with_times(&source, project(), settings, in_2028, in_2028).await;
            let result = result_of(&results, VM_OS_VERSION_AND_EOL);
            assert_eq!(
                result.outcome(),
                Outcome::InsufficientEvidence,
                "osInfo {os_info} with Ubuntu Pro license must not pass"
            );
            assert!(
                result
                    .observations()
                    .iter()
                    .any(|obs| obs.key == "missing-os-info-0"),
                "expected unreadable osInfo observation: {:?}",
                result.observations()
            );
            let verified = verify_exported_bundle(result);
            assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
        }
    }

    // Offline replay judge rejects a tampered judged VM item carrying an empty version.
    let valid_pro = make_source(
        json!({ "shortName": "ubuntu", "version": "22.04" }),
        pro_license,
    );
    let valid_results = run_with_times(&valid_pro, project(), &defaults, in_2028, in_2028).await;
    let valid_res = result_of(&valid_results, VM_OS_VERSION_AND_EOL);
    assert_eq!(valid_res.outcome(), Outcome::Passed);
    let mut tampered = portable::export("northwind", valid_res).unwrap();
    let items = tampered.record["judged"]["data"]["items"]
        .as_array_mut()
        .unwrap();
    let ubuntu_item = items
        .iter_mut()
        .find(|item| item["shortName"] == "ubuntu")
        .expect("ubuntu judged item present");
    ubuntu_item["version"] = json!("");
    assert!(
        readdress_and_verify(tampered, VM_OS_VERSION_AND_EOL).is_err(),
        "offline replay must reject a judged VM item with blank version"
    );

    // Rolling no-end-date Fedora CoreOS stream stays InsufficientEvidence and replays identically.
    let fedora_coreos = make_source(
        json!({ "shortName": "fedora", "version": "43.20261115.3.0" }),
        "https://www.googleapis.com/compute/v1/projects/fedora-coreos-cloud/global/licenses/fedora-coreos-stable",
    );
    let fcos_results = run_with(&fedora_coreos, project(), &defaults).await;
    let fcos_res = result_of(&fcos_results, VM_OS_VERSION_AND_EOL);
    assert_eq!(fcos_res.outcome(), Outcome::InsufficientEvidence);
    let verified_fcos = verify_exported_bundle(fcos_res);
    assert_eq!(verified_fcos.outcome, Outcome::InsufficientEvidence);
}

#[tokio::test]
async fn ian_546_vm_os_release_currency_judges_ism_1407_apart_from_ism_1501() {
    let pro_license = "https://www.googleapis.com/compute/v1/projects/ubuntu-os-pro-cloud/global/licenses/ubuntu-pro-2204-lts";
    let make_vm_source = |short: &str, version: &str, license: Option<&str>| {
        let mut source = e8_compliant();
        let disks = match license {
            Some(lic) => json!([{ "boot": true, "licenses": [lic] }]),
            None => json!([]),
        };
        source.set(
            format!("{COMPUTE}/projects/{PROJECT}/aggregated/instances"),
            Ok(json!({ "items": {
                format!("zones/{ZONE}"): { "instances": [{
                    "id": "1001",
                    "name": "app-1",
                    "status": "RUNNING",
                    "zone": format!("projects/{PROJECT}/zones/{ZONE}"),
                    "disks": disks
                }] }
            } })),
        );
        source.set(
            format!(
                "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"
            ),
            Ok(json!({ "inventories": [{
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/inventory"),
                "osInfo": { "shortName": short, "version": version },
                "items": {}
            }] })),
        );
        source
    };

    let defaults = EssentialEightSettings::defaults();
    let run_time = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();

    // 1. Ubuntu Pro 22.04 is vendor-supported through 2032-05-31 (ISM-1501 PASS)
    //    yet older than N / N-1 (Ubuntu 26.04 / 24.04) -> ISM-1407 FAIL.
    let pro22 = make_vm_source("ubuntu", "22.04", Some(pro_license));
    let pro_results = run_with_times(&pro22, project(), &defaults, run_time, run_time).await;
    assert!(passed(&pro_results, VM_OS_VERSION_AND_EOL));
    let currency_res = result_of(&pro_results, VM_OS_RELEASE_CURRENCY);
    assert!(failed(&pro_results, VM_OS_RELEASE_CURRENCY));
    assert!(
        currency_res
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("gcp-vm-ubuntu-pro-22-04")
                && obs.detail.contains("ISM-1407")),
        "expected ISM-1407 provenance: {:?}",
        currency_res.observations()
    );
    assert_eq!(
        verify_exported_bundle(currency_res).outcome,
        Outcome::Failed
    );

    // 2. COS 125 (supported through 2028-02-29) passes ISM-1501 but fails ISM-1407,
    //    whereas COS 129 (Previous) passes both.
    let cos125 = make_vm_source("cos", "125", None);
    let cos125_results = run_with_times(&cos125, project(), &defaults, run_time, run_time).await;
    assert!(passed(&cos125_results, VM_OS_VERSION_AND_EOL));
    assert!(failed(&cos125_results, VM_OS_RELEASE_CURRENCY));
    assert_eq!(
        verify_exported_bundle(result_of(&cos125_results, VM_OS_RELEASE_CURRENCY)).outcome,
        Outcome::Failed
    );

    let cos129 = make_vm_source("cos", "129", None);
    let cos129_results = run_with_times(&cos129, project(), &defaults, run_time, run_time).await;
    assert!(passed(&cos129_results, VM_OS_VERSION_AND_EOL));
    assert!(passed(&cos129_results, VM_OS_RELEASE_CURRENCY));
    assert_eq!(
        verify_exported_bundle(result_of(&cos129_results, VM_OS_RELEASE_CURRENCY)).outcome,
        Outcome::Passed
    );

    // 3. License and platform release_currency_overrides override the catalog, replay cleanly,
    //    and reject override tampering.
    let lic_ovr = EssentialEightSettings::defaults()
        .with_vm_os_release_currency_overrides(&["ubuntu-pro-2204-lts=previous"]);
    let ovr_results = run_with_times(&pro22, project(), &lic_ovr, run_time, run_time).await;
    let ovr_res = result_of(&ovr_results, VM_OS_RELEASE_CURRENCY);
    assert!(passed(&ovr_results, VM_OS_RELEASE_CURRENCY));
    assert!(
        ovr_res
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("release_currency_overrides")),
        "expected override provenance"
    );
    assert_eq!(verify_exported_bundle(ovr_res).outcome, Outcome::Passed);
    let mut tampered_lic = portable::export("northwind", ovr_res).unwrap();
    tampered_lic.record["settings"][0]["value"]["names"] = json!(["ubuntu-pro-2204-lts=older"]);
    assert!(
        readdress_and_verify(tampered_lic, VM_OS_RELEASE_CURRENCY).is_err(),
        "tampering license release_currency_overrides must fail replay"
    );

    let plat_ovr = EssentialEightSettings::defaults()
        .with_vm_os_release_currency_overrides(&["cos:125=previous"]);
    let plat_results = run_with_times(&cos125, project(), &plat_ovr, run_time, run_time).await;
    let plat_res = result_of(&plat_results, VM_OS_RELEASE_CURRENCY);
    assert!(passed(&plat_results, VM_OS_RELEASE_CURRENCY));
    assert!(
        plat_res
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("release_currency_overrides")),
        "expected platform override provenance"
    );
    assert_eq!(verify_exported_bundle(plat_res).outcome, Outcome::Passed);
    let mut tampered_plat = portable::export("northwind", plat_res).unwrap();
    tampered_plat.record["settings"][0]["value"]["names"] = json!(["cos:125=older"]);
    assert!(
        readdress_and_verify(tampered_plat, VM_OS_RELEASE_CURRENCY).is_err(),
        "tampering platform release_currency_overrides must fail replay"
    );

    // 4. Rolling Fedora CoreOS stream stays InsufficientEvidence under ISM-1407.
    let fcos = make_vm_source(
        "fedora",
        "43.20261115.3.0",
        Some(
            "https://www.googleapis.com/compute/v1/projects/fedora-coreos-cloud/global/licenses/fedora-coreos-stable",
        ),
    );
    let fcos_results = run_with_times(&fcos, project(), &defaults, run_time, run_time).await;
    let fcos_res = result_of(&fcos_results, VM_OS_RELEASE_CURRENCY);
    assert_eq!(fcos_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        verify_exported_bundle(fcos_res).outcome,
        Outcome::InsufficientEvidence
    );

    // 5. Blank osInfo.version with Ubuntu Pro license stays InsufficientEvidence (never passes).
    let blank_ver = make_vm_source("ubuntu", "", Some(pro_license));
    let blank_results = run_with_times(&blank_ver, project(), &lic_ovr, run_time, run_time).await;
    let blank_res = result_of(&blank_results, VM_OS_RELEASE_CURRENCY);
    assert_eq!(blank_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        verify_exported_bundle(blank_res).outcome,
        Outcome::InsufficientEvidence
    );

    // 6. 349-4: Versioned boot-disk license overrides do not apply after an in-place upgrade or
    //    on an unrelated/unmapped OS, in both live evaluation and offline replay.
    let pro_2004_license = "https://www.googleapis.com/compute/v1/projects/ubuntu-os-pro-cloud/global/licenses/ubuntu-pro-2004-lts";
    let upgraded_vm = make_vm_source("ubuntu", "24.04", Some(pro_2004_license));
    let stale_older_ovr = EssentialEightSettings::defaults()
        .with_vm_os_release_currency_overrides(&["ubuntu-pro-2004-lts=older"]);
    let upg_results = run_with_times(
        &upgraded_vm,
        project(),
        &stale_older_ovr,
        run_time,
        run_time,
    )
    .await;
    let upg_curr = result_of(&upg_results, VM_OS_RELEASE_CURRENCY);
    assert_eq!(upg_curr.outcome(), Outcome::Passed);
    assert_eq!(verify_exported_bundle(upg_curr).outcome, Outcome::Passed);

    let unmapped_with_stale_lic = make_vm_source("custom-os", "1.0", Some(pro_2004_license));
    let stale_pass_ovr = EssentialEightSettings::defaults()
        .with_vm_os_support_date_overrides(&["ubuntu-pro-2004-lts=2035-01-01"])
        .with_vm_os_release_currency_overrides(&["ubuntu-pro-2004-lts=latest"]);
    let unmapped_results = run_with_times(
        &unmapped_with_stale_lic,
        project(),
        &stale_pass_ovr,
        run_time,
        run_time,
    )
    .await;
    let unmapped_eol = result_of(&unmapped_results, VM_OS_VERSION_AND_EOL);
    let unmapped_curr = result_of(&unmapped_results, VM_OS_RELEASE_CURRENCY);
    assert_eq!(unmapped_eol.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(unmapped_curr.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        verify_exported_bundle(unmapped_eol).outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        verify_exported_bundle(unmapped_curr).outcome,
        Outcome::InsufficientEvidence
    );

    // 7. 349-21: Live evaluation and offline replay enforce the same gate for oracle-linux-*,
    //    cos, major-only opensuse-leap-*, platform aliases ("redhat"), and unrecognised licenses.
    let ol8_license = "https://www.googleapis.com/compute/v1/projects/oracle-linux-cloud/global/licenses/oracle-linux-8";
    let ol9_upgraded_vm = make_vm_source("ol", "9.4", Some(ol8_license));
    let ol8_stale_ovr = EssentialEightSettings::defaults()
        .with_vm_os_release_currency_overrides(&["oracle-linux-8=older"]);
    let ol9_results = run_with_times(
        &ol9_upgraded_vm,
        project(),
        &ol8_stale_ovr,
        run_time,
        run_time,
    )
    .await;
    let ol9_curr = result_of(&ol9_results, VM_OS_RELEASE_CURRENCY);
    assert_eq!(ol9_curr.outcome(), Outcome::Passed);
    assert_eq!(verify_exported_bundle(ol9_curr).outcome, Outcome::Passed);

    let rhel_lic =
        "https://www.googleapis.com/compute/v1/projects/rhel-cloud/global/licenses/rhel-8-byos";
    let rhel_alias_vm = make_vm_source("redhat", "8.9", Some(rhel_lic));
    let rhel_ovr = EssentialEightSettings::defaults()
        .with_vm_os_release_currency_overrides(&["rhel-8-byos=previous"]);
    let rhel_results =
        run_with_times(&rhel_alias_vm, project(), &rhel_ovr, run_time, run_time).await;
    let rhel_curr = result_of(&rhel_results, VM_OS_RELEASE_CURRENCY);
    assert_eq!(rhel_curr.outcome(), Outcome::Passed);
    assert_eq!(verify_exported_bundle(rhel_curr).outcome, Outcome::Passed);

    let unknown_lic = "https://www.googleapis.com/compute/v1/projects/vendor-cloud/global/licenses/custom-vendor-lic";
    let unknown_lic_vm = make_vm_source("custom-os", "1.0", Some(unknown_lic));
    let unknown_lic_ovr = EssentialEightSettings::defaults()
        .with_vm_os_support_date_overrides(&["custom-vendor-lic=2035-01-01"])
        .with_vm_os_release_currency_overrides(&["custom-vendor-lic=latest"]);
    let unknown_lic_results = run_with_times(
        &unknown_lic_vm,
        project(),
        &unknown_lic_ovr,
        run_time,
        run_time,
    )
    .await;
    let unknown_eol = result_of(&unknown_lic_results, VM_OS_VERSION_AND_EOL);
    let unknown_curr = result_of(&unknown_lic_results, VM_OS_RELEASE_CURRENCY);
    assert_eq!(unknown_eol.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(unknown_curr.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        verify_exported_bundle(unknown_eol).outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        verify_exported_bundle(unknown_curr).outcome,
        Outcome::InsufficientEvidence
    );
}
