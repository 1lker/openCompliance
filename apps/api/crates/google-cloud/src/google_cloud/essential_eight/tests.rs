//! TDD unit tests for the 15 Google Cloud Essential Eight tests, error classification,
//! SSRF/URL validation, pagination/incompleteness, checked arithmetic, and normalization.

use std::{collections::HashMap, sync::Mutex};

use chrono::{Duration, TimeZone, Utc};
use serde_json::{Value, json};

use super::{
    BACKUPDR_RESTORE_OPERATIONS, EssentialEightSettings, OSCONFIG_WINDOWS_INVENTORY,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES, VULNERABILITY_SCANNING_CADENCE,
};
use crate::{
    connector_contract::{CheckResult, CoverageReason, CoverageState, Outcome, RuleIdentity},
    google_cloud::{
        Parameters,
        collect::{
            self, APP_CONTROL_LOG_FILTER, AncestorPolicies, Project, SCC_THREAT_FILTER_QUERY,
            SCC_VULNERABILITY_FILTER_QUERY,
        },
        rules::{self},
        source::{
            APP_ENGINE, BACKUP_DR, CLOUD_FUNCTIONS, COMPUTE, CONTAINER, Fetch, IAM, LOGGING,
            MONITORING, OS_CONFIG, RESOURCE_MANAGER, Request, SECURITY_CENTER,
            SECURITY_CENTER_MANAGEMENT, SERVICE_USAGE, SQL_ADMIN, STORAGE, SourceError, TokenScope,
            WEB_SECURITY_SCANNER, is_allowed_url,
        },
    },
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
        format!(
            "{COMPUTE}/projects/{PROJECT}/aggregated/firewallPolicies?returnPartialSuccess=true"
        ),
        Ok(json!({})),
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
        format!("{SECURITY_CENTER}/projects/{PROJECT}/sources/-/locations/global/findings?{SCC_VULNERABILITY_FILTER_QUERY}"),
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
        format!("{SECURITY_CENTER}/projects/{PROJECT}/sources/-/locations/global/findings?{SCC_THREAT_FILTER_QUERY}"),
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

// =========================================================================
// 2. Per-rule pass, fail, insufficient-evidence & error-classification tests
// =========================================================================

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
    let account = format!("reader@{PROJECT}.iam.gserviceaccount.com");
    source.set(
        format!("{IAM}/projects/{PROJECT}/serviceAccounts"),
        Ok(json!({"accounts":[{"email":account}]})),
    );
    let key_path = format!("projects/{PROJECT}/serviceAccounts/{account}/keys");
    source.set(format!("{IAM}/{key_path}?keyTypes=USER_MANAGED"),Ok(json!({"keys":[{"name":format!("{key_path}/old-key"),"validAfterTime":"2020-01-01T00:00:00Z"}]})));
    let firewalls = format!("{COMPUTE}/projects/{PROJECT}/global/firewalls");
    let open = |name: Value| json!({"name":name,"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]});
    source.set(
        &firewalls,
        Ok(json!({"items":[open(json!("ssh-b")),open(json!("ssh-a"))]})),
    );
    let results = run_with(&source, project(), &full_parameters()).await;
    let keys = result_of(&results, rules::KEYS_ROTATED);
    assert_eq!(keys.failing_resources().len(), 1);
    assert_eq!(
        keys.failing_resources()[0].id,
        format!("{key_path}/old-key")
    );
    let ssh = result_of(&results, rules::NO_PUBLIC_SSH);
    assert_eq!(
        ssh.failing_resources()
            .iter()
            .map(|r| r.id.clone())
            .collect::<Vec<_>>(),
        ["ssh-a", "ssh-b"].map(|name| format!("projects/{PROJECT}/global/firewalls/{name}"))
    );
    for invalid in [Value::Null, json!("../other"), json!("a".repeat(256))] {
        source.set(
            &firewalls,
            Ok(json!({"items":[open(json!("ssh-a")),open(invalid)]})),
        );
        let mixed = run_with(&source, project(), &full_parameters()).await;
        let ssh = result_of(&mixed, rules::NO_PUBLIC_SSH);
        assert_eq!(ssh.outcome(), Outcome::Failed);
        assert!(ssh.failing_resources().is_empty());
    }
    let many: Vec<_> = (0..101).map(|i| open(json!(format!("rule-{i}")))).collect();
    source.set(&firewalls, Ok(json!({"items":many})));
    let oversized = run_with(&source, project(), &full_parameters()).await;
    let ssh = result_of(&oversized, rules::NO_PUBLIC_SSH);
    assert_eq!(ssh.outcome(), Outcome::Failed);
    assert!(ssh.failing_resources().is_empty());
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
    // A VM whose inventory names no operating system may run Windows, and the inventory of a
    // Windows VM does not list Windows features.
    for os_info in [
        Value::Null,
        json!({ "shortName": "windows", "longName": "Microsoft Windows Server 2022", "version": "2022" }),
    ] {
        let inventories = ["1001", "1002"].map(|vm| {
            json!({
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/{vm}/inventory"),
                "osInfo": os_info,
                "updateTime": now().to_rfc3339(),
                "items": {}
            })
        });
        source.set(
            format!(
                "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/inventories?view=FULL"
            ),
            Ok(json!({ "inventories": inventories })),
        );
        let undecided = run_with(&source, project(), &full_parameters()).await;
        assert_eq!(
            result_of(&undecided, OSCONFIG_WINDOWS_INVENTORY).outcome(),
            Outcome::InsufficientEvidence,
            "{os_info}"
        );
    }
    assert!(!source.sent().iter().any(|req| {
        req.url().contains("other-proj")
            || req.url().contains("..")
            || req.url().contains("inject=1")
    }));
}

// =========================================================================
// 3. Review r2 P1 regression tests (281-5, 281-6, 281-7)
// =========================================================================

// =========================================================================
// 4. Review r2 P2 & edge-case tests (281-5, 281-6, 281-8 seam, 281-16)
// =========================================================================

// =========================================================================
// 5. Review r3 P1 regression tests (281-19, 281-20)
// =========================================================================

// =========================================================================
// 6. Review r4 P1 regression tests (281-23)
// =========================================================================

// =========================================================================
// 7. Review r4 P2 regression tests (281-24)
// =========================================================================

// =========================================================================
// IAN-441 (DB-backed test settings, bounds, State::None, Judge replay)
// and IAN-442 (versioned lifecycle catalog + overrides + provenance)
// =========================================================================

// =========================================================================
// Gate 2 regression tests: priority trimming, whole-second replay, judge
// tampering closures, Unix-epoch log window clamping, GCP override hygiene
// =========================================================================
