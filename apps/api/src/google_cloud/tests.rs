//! Contract tests on hand-written Google responses: pass, fail and insufficient evidence for
//! every test, paging, permission and API-disabled cases. No test calls Google.

use std::{collections::HashMap, sync::Mutex};

use chrono::{Duration, TimeZone, Utc};
use serde_json::{Value, json};

use super::{
    Parameters, Scope,
    collect::{self, AncestorPolicies, Project},
    routes::{verified_health, verify_with, verify_with_parameters},
    rules::{self, RULES},
    source::{Fetch, Request, SourceError, TokenScope, list_all},
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, RuleIdentity,
        health::{HealthChange, HealthState},
    },
};

const PROJECT: &str = "northwind-prod-421";
const ZONE: &str = "australia-southeast1-a";
const LOCATION: &str = "australia-southeast1";
const RM: &str = "https://cloudresourcemanager.googleapis.com/v3";
const IAM: &str = "https://iam.googleapis.com/v1";
const STORAGE: &str = "https://storage.googleapis.com/storage/v1";
const COMPUTE: &str = "https://compute.googleapis.com/compute/v1";
const SQL: &str = "https://sqladmin.googleapis.com/v1";
const BACKUP_DR: &str = "https://backupdr.googleapis.com/v1";
const OS_CONFIG: &str = "https://osconfig.googleapis.com/v1";
const SERVICE_USAGE: &str = "https://serviceusage.googleapis.com/v1";
const WEB_SECURITY_SCANNER: &str = "https://websecurityscanner.googleapis.com/v1";
const SECURITY_CENTER: &str = "https://securitycenter.googleapis.com/v2";
const LOGGING: &str = "https://logging.googleapis.com/v2";
const CLOUD_FUNCTIONS: &str = "https://cloudfunctions.googleapis.com/v2";
const APP_ENGINE: &str = "https://appengine.googleapis.com/v1";
const CONTAINER: &str = "https://container.googleapis.com/v1";
const SCC_VULNERABILITY_FILTER_QUERY: &str = "filter=state%3D%22ACTIVE%22%20AND%20NOT%20mute%3D%22MUTED%22%20AND%20findingClass%3D%22VULNERABILITY%22";
const ACCOUNT: &str = "deploy@northwind-prod-421.iam.gserviceaccount.com";

#[derive(Default)]
struct Recorded {
    responses: HashMap<String, Result<Value, SourceError>>,
    post_by_resource: HashMap<(String, String), Result<Value, SourceError>>,
    requests: Mutex<Vec<Request>>,
}

impl Recorded {
    fn set(&mut self, url: impl Into<String>, response: Result<Value, SourceError>) {
        self.responses.insert(url.into(), response);
    }

    fn set_post_resource(
        &mut self,
        url: impl Into<String>,
        resource: impl Into<String>,
        response: Result<Value, SourceError>,
    ) {
        self.post_by_resource
            .insert((url.into(), resource.into()), response);
    }

    fn sent(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }
}

impl Fetch for Recorded {
    async fn fetch(&self, request: Request) -> Result<Value, SourceError> {
        let response = match &request {
            Request::Read { url, body, .. } => body["resourceNames"]
                .as_array()
                .and_then(|names| names.first())
                .and_then(Value::as_str)
                .and_then(|resource| {
                    self.post_by_resource
                        .get(&(url.clone(), resource.to_owned()))
                })
                .or_else(|| self.responses.get(url))
                .cloned()
                .unwrap_or(Err(SourceError::NotFound)),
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

fn url(kind: &str) -> String {
    match kind {
        "project" => format!("{RM}/projects/{PROJECT}"),
        "policy" => format!("{RM}/projects/{PROJECT}:getIamPolicy"),
        "accounts" => format!("{IAM}/projects/{PROJECT}/serviceAccounts"),
        "keys" => {
            format!("{IAM}/projects/{PROJECT}/serviceAccounts/{ACCOUNT}/keys?keyTypes=USER_MANAGED")
        }
        "buckets" => format!("{STORAGE}/b?project={PROJECT}&projection=full"),
        "networks" => format!("{COMPUTE}/projects/{PROJECT}/global/networks"),
        "firewalls" => format!("{COMPUTE}/projects/{PROJECT}/global/firewalls"),
        "sql" => format!("{SQL}/projects/{PROJECT}/instances"),
        other => panic!("unknown fixture {other}"),
    }
}

fn bucket_policy(bucket: &str) -> String {
    format!("{STORAGE}/b/{bucket}/iam?optionsRequestedPolicyVersion=3")
}

fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap()
}

fn full_parameters() -> Parameters {
    Parameters {
        approved_backup_admin_principals: Some(vec![
            "group:backup-admins@northwind.example".to_owned(),
        ]),
        app_control_policy_assignment_ids: Some(vec!["e8-app-control".to_owned()]),
        supported_os_releases: Some(vec!["debian:12".to_owned(), "windows:2022".to_owned()]),
        unsupported_os_releases: Some(vec!["debian:10".to_owned(), "windows:2012-r2".to_owned()]),
        min_backup_retention_days: Some(30),
        max_backup_age_hours: Some(24),
        restore_test_interval_days: Some(90),
        require_backup_vault_cmek: Some(true),
        allowed_backup_vault_locations: Some(vec![LOCATION.to_owned()]),
        app_control_log_window_hours: Some(24),
        backup_buckets: Some(vec!["northwind-invoices".to_owned()]),
        supported_online_service_runtimes: Some(vec![
            "python312".to_owned(),
            "nodejs22".to_owned(),
            "gke:1.33".to_owned(),
        ]),
        unsupported_online_service_runtimes: Some(vec![
            "python38".to_owned(),
            "nodejs16".to_owned(),
            "gke:1.29".to_owned(),
        ]),
        ..Parameters::default()
    }
}

/// A project where every test passes at `reference`.
fn compliant_at(reference: chrono::DateTime<Utc>) -> Recorded {
    let mut source = Recorded::default();
    let recent_2h = (reference - Duration::hours(2)).to_rfc3339();
    let recent_6h = (reference - Duration::hours(6)).to_rfc3339();
    let past_lock = (reference - Duration::days(60)).to_rfc3339();
    let restore_end = (reference - Duration::days(10)).to_rfc3339();
    source.set(
        url("project"),
        Ok(json!({ "projectId": PROJECT, "displayName": "Northwind production" })),
    );
    source.set(
        url("policy"),
        Ok(json!({ "bindings": [
            { "role": "roles/iam.securityReviewer", "members": ["serviceAccount:oc-reader@northwind-ops.iam.gserviceaccount.com"] },
            { "role": "roles/storage.admin", "members": ["user:priya.shah@northwind.example"] },
            { "role": "roles/backupdr.admin", "members": [
                "group:backup-admins@northwind.example",
                "serviceAccount:service-123456789@gcp-sa-backupdr.iam.gserviceaccount.com"
            ] }
        ] })),
    );
    source.set(
        url("accounts"),
        Ok(json!({ "accounts": [{ "email": ACCOUNT }] })),
    );
    let fresh = (reference - Duration::days(10)).to_rfc3339();
    source.set(
        url("keys"),
        Ok(json!({ "keys": [{ "name": format!("projects/{PROJECT}/serviceAccounts/{ACCOUNT}/keys/k1"), "validAfterTime": fresh }] })),
    );
    source.set(
        url("buckets"),
        Ok(json!({ "items": [{
            "name": "northwind-invoices",
            "iamConfiguration": { "uniformBucketLevelAccess": { "enabled": true } },
            "retentionPolicy": {
                "retentionPeriod": "2592000",
                "effectiveTime": past_lock,
                "isLocked": true
            }
        }] })),
    );
    source.set(
        bucket_policy("northwind-invoices"),
        Ok(json!({ "bindings": [{ "role": "roles/storage.objectViewer", "members": ["group:finance@northwind.example"] }] })),
    );
    source.set(
        url("networks"),
        Ok(json!({ "items": [{ "name": "production" }] })),
    );
    source.set(
        url("firewalls"),
        Ok(json!({ "items": [
            { "name": "allow-ssh-from-office", "network": "global/networks/production", "direction": "INGRESS",
              "sourceRanges": ["203.0.113.0/24"], "allowed": [{ "IPProtocol": "tcp", "ports": ["22"] }] },
            { "name": "allow-https", "network": "global/networks/production", "direction": "INGRESS",
              "sourceRanges": ["0.0.0.0/0"], "allowed": [{ "IPProtocol": "tcp", "ports": ["443"] }] }
        ] })),
    );
    source.set(
        url("sql"),
        Ok(
            json!({ "items": [{ "name": "orders", "settings": { "ipConfiguration": {
            "ipv4Enabled": true, "sslMode": "ENCRYPTED_ONLY",
            "authorizedNetworks": [{ "value": "203.0.113.10/32" }] } } }] }),
        ),
    );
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
            "backupRules": [{ "ruleId": "daily-rule", "backupRetentionDays": 35 }]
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
        Ok(json!({ "locations": [{ "name": format!("projects/{PROJECT}/locations/{LOCATION}") }] })),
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
                        "networkInterfaces": [{ "accessConfigs": [{ "natIP": "203.0.113.10" }] }]
                    },
                    {
                        "id": "1002",
                        "name": "win-app-1",
                        "status": "RUNNING",
                        "zone": format!("https://www.googleapis.com/compute/v1/projects/{PROJECT}/zones/{ZONE}"),
                        "networkInterfaces": [{}]
                    }
                ]
            }
        } })),
    );
    source.set(
        format!("{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/vulnerabilityReports"),
        Ok(json!({ "vulnerabilityReports": [
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/vulnerabilityReport"),
                "updateTime": recent_2h,
                "vulnerabilities": []
            },
            {
                "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/vulnerabilityReport"),
                "updateTime": recent_2h,
                "vulnerabilities": []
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
                "items": {}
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
    source.set(
        format!("{SERVICE_USAGE}/projects/{PROJECT}/services?filter=state:ENABLED"),
        Ok(json!({ "services": [
            {
                "name": format!("projects/{PROJECT}/services/containerscanning.googleapis.com"),
                "state": "ENABLED"
            },
            {
                "name": format!("projects/{PROJECT}/services/cloudfunctions.googleapis.com"),
                "state": "ENABLED"
            },
            {
                "name": format!("projects/{PROJECT}/services/appengine.googleapis.com"),
                "state": "ENABLED"
            },
            {
                "name": format!("projects/{PROJECT}/services/container.googleapis.com"),
                "state": "ENABLED"
            }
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
    source.set(
        format!("{SECURITY_CENTER}/projects/{PROJECT}/sources/-/locations/-/findings?{SCC_VULNERABILITY_FILTER_QUERY}"),
        Ok(json!({ "listFindingsResults": [] })),
    );
    source.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [{
            "name": "central-siem",
            "destination": "logging.googleapis.com/projects/northwind-siem/locations/global/buckets/security",
            "disabled": false
        }] })),
    );
    source.set_post_resource(
        format!("{LOGGING}/entries:list"),
        format!("projects/{PROJECT}"),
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
        Ok(json!({ "services": [{
            "id": "default",
            "name": format!("apps/{PROJECT}/services/default")
        }] })),
    );
    source.set(
        format!("{APP_ENGINE}/apps/{PROJECT}/services/default/versions"),
        Ok(json!({ "versions": [{
            "id": "v2",
            "runtime": "nodejs22",
            "servingStatus": "SERVING"
        }] })),
    );
    source.set(
        format!("{CONTAINER}/projects/{PROJECT}/locations/-/clusters"),
        Ok(json!({ "clusters": [{
            "name": "prod-gke",
            "currentMasterVersion": "1.33.2-gke.1100",
            "releaseChannel": { "channel": "REGULAR" }
        }] })),
    );
    source
}

/// A project where every test passes at the unit-test reference time.
fn compliant() -> Recorded {
    compliant_at(now())
}

/// A project where every test passes at the current wall-clock time, for DB runs.
fn compliant_now() -> Recorded {
    compliant_at(Utc::now())
}

fn project() -> Project {
    Project {
        id: PROJECT.into(),
        name: "Northwind production".into(),
        ancestors: None,
    }
}

fn observed(results: &[CheckResult], rule: RuleIdentity) -> Vec<(String, String)> {
    results
        .iter()
        .find(|result| result.collection().rule.id == rule.id)
        .unwrap()
        .observations()
        .iter()
        .map(|observation| (observation.key.clone(), observation.detail.clone()))
        .collect()
}

/// An organization `1234` whose walk finds the project in folder 77, with allow policies on
/// the organization and the folder that grant no basic role.
fn organization(source: &mut Recorded) {
    source.set(
        format!("{RM}/projects?parent=organizations/1234"),
        Ok(json!({})),
    );
    source.set(
        format!("{RM}/folders?parent=organizations/1234"),
        Ok(json!({ "folders": [{ "name": "folders/77", "state": "ACTIVE" }] })),
    );
    source.set(
        format!("{RM}/projects?parent=folders/77"),
        Ok(json!({ "projects": [{ "projectId": PROJECT, "displayName": "Northwind production", "state": "ACTIVE" }] })),
    );
    source.set(format!("{RM}/folders?parent=folders/77"), Ok(json!({})));
    source.set(
        format!("{RM}/organizations/1234:getIamPolicy"),
        Ok(json!({ "bindings": [{ "role": "roles/resourcemanager.organizationViewer", "members": ["group:security@northwind.example"] }] })),
    );
    source.set(
        format!("{RM}/folders/77:getIamPolicy"),
        Ok(json!({ "bindings": [{ "role": "roles/compute.viewer", "members": ["group:platform@northwind.example"] }] })),
    );
}

/// Every read of project `id` is refused: the service account has no permission on it.
fn unreadable(source: &mut Recorded, id: &str) {
    for url in [
        format!("{RM}/projects/{id}:getIamPolicy"),
        format!("{IAM}/projects/{id}/serviceAccounts"),
        format!("{STORAGE}/b?project={id}&projection=full"),
        format!("{COMPUTE}/projects/{id}/global/networks"),
        format!("{COMPUTE}/projects/{id}/global/firewalls"),
        format!("{SQL}/projects/{id}/instances"),
        format!("{BACKUP_DR}/projects/{id}/locations/-/backupVaults"),
        format!("{BACKUP_DR}/projects/{id}/locations/-/backupPlans"),
        format!("{BACKUP_DR}/projects/{id}/locations/-/backupPlanAssociations"),
        format!("{BACKUP_DR}/projects/{id}/locations"),
        format!("{COMPUTE}/projects/{id}/aggregated/instances"),
        format!("{SERVICE_USAGE}/projects/{id}/services?filter=state:ENABLED"),
        format!("{WEB_SECURITY_SCANNER}/projects/{id}/scanConfigs"),
        format!(
            "{SECURITY_CENTER}/projects/{id}/sources/-/locations/-/findings?{SCC_VULNERABILITY_FILTER_QUERY}"
        ),
        format!("{LOGGING}/projects/{id}/sinks"),
        format!("{CLOUD_FUNCTIONS}/projects/{id}/locations/-/functions"),
        format!("{APP_ENGINE}/apps/{id}/services"),
        format!("{CONTAINER}/projects/{id}/locations/-/clusters"),
    ] {
        source.set(url, Err(SourceError::PermissionDenied));
    }
    source.set_post_resource(
        format!("{LOGGING}/entries:list"),
        format!("projects/{id}"),
        Err(SourceError::PermissionDenied),
    );
}

async fn read_project(source: &Recorded, project: &Project) -> Vec<CheckResult> {
    let snapshot = collect::snapshot(
        source,
        project.clone(),
        &mut AncestorPolicies::default(),
        &Parameters::default(),
        now(),
    )
    .await;
    rules::results(&snapshot, &Parameters::default(), now(), now())
}

async fn run(source: &Recorded, parameters: &Parameters) -> Vec<CheckResult> {
    let snapshot = collect::snapshot(
        source,
        project(),
        &mut AncestorPolicies::default(),
        parameters,
        now(),
    )
    .await;
    rules::results(&snapshot, parameters, now(), now())
}

fn outcome_of(
    results: &[CheckResult],
    rule: RuleIdentity,
) -> (Outcome, CoverageState, Vec<CoverageReason>) {
    let result = results
        .iter()
        .find(|result| result.collection().rule.id == rule.id)
        .unwrap();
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

fn insufficient(results: &[CheckResult], rule: RuleIdentity, reason: CoverageReason) -> bool {
    let (outcome, coverage, reasons) = outcome_of(results, rule);
    outcome == Outcome::InsufficientEvidence
        && coverage != CoverageState::Complete
        && reasons.contains(&reason)
}

#[tokio::test]
async fn a_compliant_project_passes_every_test_with_one_check_per_test() {
    let results = run(&compliant(), &full_parameters()).await;
    assert_eq!(results.len(), RULES.len());
    for rule in RULES {
        assert!(passed(&results, *rule), "{} did not pass", rule.id);
        let result = results
            .iter()
            .find(|r| r.collection().rule.id == rule.id)
            .unwrap();
        assert_eq!(result.collection().target.id, PROJECT);
        assert_eq!(result.collection().target.name, "Northwind production");
    }
    // Under default parameters, org-specific Essential Eight parameters remain unset so
    // their rules read insufficient evidence rather than inventing defaults.
    let defaults = run(&compliant(), &Parameters::default()).await;
    for rule in [
        rules::BACKUPDR_VAULT_IAM_CONTROLS,
        rules::OSCONFIG_APP_CONTROL_POLICIES,
        rules::VM_OS_VERSION_AND_EOL,
        rules::BACKUPDR_PLAN_COVERAGE_AND_JOBS,
        rules::BACKUPDR_RESTORE_OPERATIONS,
        rules::BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
        rules::CLOUD_LOGGING_APP_CONTROL_EVENTS,
        rules::STORAGE_BUCKET_LOCK_IMMUTABILITY,
        rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    ] {
        assert_eq!(
            outcome_of(&defaults, rule).0,
            Outcome::InsufficientEvidence,
            "{} must read insufficient_evidence with unset default parameters",
            rule.id
        );
    }
}

#[tokio::test]
async fn every_request_is_a_read() {
    let source = compliant();
    run(&source, &Parameters::default()).await;
    let sent = source.sent();
    assert!(!sent.is_empty());
    assert!(sent.iter().all(Request::is_read));
    assert!(
        !Request::Read {
            url: format!("{RM}/projects/{PROJECT}:setIamPolicy"),
            body: json!({}),
            scope: TokenScope::ReadOnly,
        }
        .is_read()
    );
}

#[tokio::test]
async fn basic_roles_fail_and_unreadable_policy_is_insufficient() {
    let mut source = compliant();
    source.set(
        url("policy"),
        Ok(json!({ "bindings": [{ "role": "roles/editor", "members": ["serviceAccount:123-compute@developer.gserviceaccount.com"] }] })),
    );
    assert!(failed(
        &run(&source, &Parameters::default()).await,
        rules::BASIC_ROLES
    ));
    source.set(url("policy"), Err(SourceError::PermissionDenied));
    assert!(insufficient(
        &run(&source, &Parameters::default()).await,
        rules::BASIC_ROLES,
        CoverageReason::MissingPermission
    ));
}

#[tokio::test]
async fn a_basic_role_inherited_from_the_organization_fails_and_names_the_organization() {
    let mut source = compliant();
    organization(&mut source);
    let listed = collect::projects(&source, &Scope::Organization("1234".into())).await;
    assert_eq!(
        listed.projects[0].ancestors,
        Some(vec![
            "folders/77".to_owned(),
            "organizations/1234".to_owned()
        ])
    );
    let project = &listed.projects[0];
    assert!(passed(
        &read_project(&source, project).await,
        rules::BASIC_ROLES
    ));
    source.set(
        format!("{RM}/organizations/1234:getIamPolicy"),
        Ok(json!({ "bindings": [{ "role": "roles/owner", "members": ["user:former-admin@northwind.example"] }] })),
    );
    let read = read_project(&source, project).await;
    assert!(failed(&read, rules::BASIC_ROLES));
    assert!(
        observed(&read, rules::BASIC_ROLES)
            .iter()
            .any(|(_, detail)| detail.contains("organizations/1234"))
    );
    source.set(
        format!("{RM}/folders/77:getIamPolicy"),
        Err(SourceError::PermissionDenied),
    );
    source.set(
        format!("{RM}/organizations/1234:getIamPolicy"),
        Ok(json!({})),
    );
    assert!(insufficient(
        &read_project(&source, project).await,
        rules::BASIC_ROLES,
        CoverageReason::MissingPermission
    ));
}

#[tokio::test]
async fn with_a_list_of_projects_inherited_policies_are_not_read_and_the_result_says_so() {
    let source = compliant();
    let results = run(&source, &Parameters::default()).await;
    assert!(passed(&results, rules::BASIC_ROLES));
    assert!(
        observed(&results, rules::BASIC_ROLES)
            .iter()
            .any(|(key, _)| key == "inherited-not-read")
    );
    assert!(!source.sent().iter().any(|request| {
        request.url().contains(":getIamPolicy") && !request.url().contains("/projects/")
    }));
}

#[tokio::test]
async fn an_sql_listing_google_marks_incomplete_never_passes() {
    for code in ["REGION_UNREACHABLE", "MAX_RESULTS_EXCEEDS_LIMIT"] {
        let mut source = compliant();
        source.set(
            url("sql"),
            Ok(json!({
                "items": [{ "name": "orders", "settings": { "ipConfiguration": {
                    "sslMode": "ENCRYPTED_ONLY", "authorizedNetworks": [] } } }],
                "warnings": [{ "code": code, "message": "europe-west3 could not be reached", "region": "europe-west3" }]
            })),
        );
        let results = run(&source, &Parameters::default()).await;
        for rule in [rules::SQL_NOT_OPEN, rules::SQL_SSL_ENFORCED] {
            assert!(
                insufficient(&results, rule, CoverageReason::SourceUnavailable),
                "{code} let {} pass",
                rule.id
            );
        }
    }
}

#[tokio::test]
async fn keys_older_than_the_limit_fail_and_the_limit_is_a_parameter() {
    let mut source = compliant();
    let old = (now() - Duration::days(120)).to_rfc3339();
    source.set(
        url("keys"),
        Ok(json!({ "keys": [{ "name": "projects/p/serviceAccounts/a/keys/old", "validAfterTime": old }] })),
    );
    assert!(failed(
        &run(&source, &Parameters::default()).await,
        rules::KEYS_ROTATED
    ));
    let longer = Parameters {
        max_key_age_days: 180,
        ..Parameters::default()
    };
    assert!(passed(&run(&source, &longer).await, rules::KEYS_ROTATED));
    source.set(url("keys"), Err(SourceError::PermissionDenied));
    assert!(insufficient(
        &run(&source, &Parameters::default()).await,
        rules::KEYS_ROTATED,
        CoverageReason::MissingPermission
    ));
}

#[tokio::test]
async fn public_buckets_fail_unless_listed_and_an_unread_policy_never_passes() {
    let mut source = compliant();
    source.set(
        bucket_policy("northwind-invoices"),
        Ok(json!({ "bindings": [{ "role": "roles/storage.objectViewer", "members": ["allUsers"] }] })),
    );
    assert!(failed(
        &run(&source, &Parameters::default()).await,
        rules::BUCKET_NOT_PUBLIC
    ));
    let listed = Parameters {
        intentionally_public_buckets: vec!["northwind-invoices".into()],
        ..Parameters::default()
    };
    assert!(passed(
        &run(&source, &listed).await,
        rules::BUCKET_NOT_PUBLIC
    ));
    source.set(
        bucket_policy("northwind-invoices"),
        Err(SourceError::PermissionDenied),
    );
    let results = run(&source, &Parameters::default()).await;
    assert!(insufficient(
        &results,
        rules::BUCKET_NOT_PUBLIC,
        CoverageReason::MissingPermission
    ));
    assert_eq!(
        outcome_of(&results, rules::BUCKET_NOT_PUBLIC).1,
        CoverageState::Partial
    );
}

#[tokio::test]
async fn a_public_acl_fails_even_when_another_bucket_policy_is_unread() {
    let mut source = compliant();
    source.set(
        url("buckets"),
        Ok(json!({ "items": [
            { "name": "northwind-invoices", "iamConfiguration": { "uniformBucketLevelAccess": { "enabled": true } } },
            { "name": "northwind-site", "acl": [{ "entity": "allUsers", "role": "READER" }],
              "iamConfiguration": { "uniformBucketLevelAccess": { "enabled": false } } }
        ] })),
    );
    source.set(
        bucket_policy("northwind-invoices"),
        Err(SourceError::RateLimited),
    );
    source.set(
        bucket_policy("northwind-site"),
        Ok(json!({ "bindings": [] })),
    );
    let results = run(&source, &Parameters::default()).await;
    let (outcome, coverage, reasons) = outcome_of(&results, rules::BUCKET_NOT_PUBLIC);
    assert_eq!(outcome, Outcome::Failed);
    assert_eq!(coverage, CoverageState::Partial);
    assert_eq!(reasons, vec![CoverageReason::RateLimit]);
    assert!(failed(&results, rules::BUCKET_UNIFORM_ACCESS));
}

#[tokio::test]
async fn uniform_access_off_fails_and_an_unlisted_project_is_insufficient() {
    let mut source = compliant();
    source.set(
        url("buckets"),
        Ok(json!({ "items": [{ "name": "northwind-invoices" }] })),
    );
    assert!(failed(
        &run(&source, &Parameters::default()).await,
        rules::BUCKET_UNIFORM_ACCESS
    ));
    source.set(url("buckets"), Err(SourceError::ApiDisabled));
    let results = run(&source, &Parameters::default()).await;
    assert!(insufficient(
        &results,
        rules::BUCKET_UNIFORM_ACCESS,
        CoverageReason::SourceUnavailable
    ));
    assert!(insufficient(
        &results,
        rules::BUCKET_NOT_PUBLIC,
        CoverageReason::SourceUnavailable
    ));
}

#[tokio::test]
async fn the_default_network_fails_and_a_disabled_compute_api_is_insufficient() {
    let mut source = compliant();
    source.set(
        url("networks"),
        Ok(json!({ "items": [{ "name": "production" }, { "name": "default" }] })),
    );
    assert!(failed(
        &run(&source, &Parameters::default()).await,
        rules::NO_DEFAULT_NETWORK
    ));
    source.set(url("networks"), Err(SourceError::ApiDisabled));
    source.set(url("firewalls"), Err(SourceError::ApiDisabled));
    let results = run(&source, &Parameters::default()).await;
    for rule in [
        rules::NO_DEFAULT_NETWORK,
        rules::NO_PUBLIC_SSH,
        rules::NO_PUBLIC_RDP,
    ] {
        assert!(
            insufficient(&results, rule, CoverageReason::SourceUnavailable),
            "{}",
            rule.id
        );
    }
}

#[tokio::test]
async fn a_second_page_is_read_and_a_repeated_page_token_is_a_gap() {
    let mut source = compliant();
    source.set(
        url("networks"),
        Ok(json!({ "items": [{ "name": "production" }], "nextPageToken": "page-2" })),
    );
    source.set(
        format!("{}?pageToken=page-2", url("networks")),
        Ok(json!({ "items": [{ "name": "default" }] })),
    );
    assert!(failed(
        &run(&source, &Parameters::default()).await,
        rules::NO_DEFAULT_NETWORK
    ));
    source.set(
        format!("{}?pageToken=page-2", url("networks")),
        Ok(json!({ "items": [{ "name": "staging" }], "nextPageToken": "page-2" })),
    );
    assert!(insufficient(
        &run(&source, &Parameters::default()).await,
        rules::NO_DEFAULT_NETWORK,
        CoverageReason::PaginationGap
    ));
    let listing = list_all(&source, &url("networks"), "items", TokenScope::ReadOnly).await;
    assert_eq!(listing.items.len(), 2);
    assert_eq!(listing.gaps, vec![SourceError::PaginationGap]);
}

fn firewall(rule: Value) -> Recorded {
    let mut source = compliant();
    source.set(url("firewalls"), Ok(json!({ "items": [rule] })));
    source
}

#[tokio::test]
async fn ssh_and_rdp_open_to_the_internet_fail() {
    let ssh = firewall(
        json!({ "name": "allow-ssh", "network": "global/networks/production",
        "sourceRanges": ["0.0.0.0/0"], "allowed": [{ "IPProtocol": "tcp", "ports": ["20-25"] }] }),
    );
    let results = run(&ssh, &Parameters::default()).await;
    assert!(failed(&results, rules::NO_PUBLIC_SSH));
    assert!(passed(&results, rules::NO_PUBLIC_RDP));
    let rdp = firewall(json!({ "name": "allow-rdp", "direction": "INGRESS",
        "sourceRanges": ["0.0.0.0/0"], "allowed": [{ "IPProtocol": "17", "ports": ["3389"] }] }));
    assert!(failed(
        &run(&rdp, &Parameters::default()).await,
        rules::NO_PUBLIC_RDP
    ));
    let all = firewall(
        json!({ "name": "allow-all", "sourceRanges": ["0.0.0.0/0"], "allowed": [{ "IPProtocol": "all" }] }),
    );
    let results = run(&all, &Parameters::default()).await;
    assert!(failed(&results, rules::NO_PUBLIC_SSH));
    assert!(failed(&results, rules::NO_PUBLIC_RDP));
}

#[tokio::test]
async fn disabled_egress_and_private_rules_do_not_fail_and_ranges_are_a_parameter() {
    for rule in [
        json!({ "name": "off", "disabled": true, "sourceRanges": ["0.0.0.0/0"], "allowed": [{ "IPProtocol": "tcp", "ports": ["22"] }] }),
        json!({ "name": "out", "direction": "EGRESS", "sourceRanges": ["0.0.0.0/0"], "destinationRanges": ["0.0.0.0/0"], "allowed": [{ "IPProtocol": "tcp", "ports": ["22"] }] }),
        json!({ "name": "office", "sourceRanges": ["10.0.0.0/8"], "allowed": [{ "IPProtocol": "tcp" }] }),
    ] {
        assert!(passed(
            &run(&firewall(rule), &Parameters::default()).await,
            rules::NO_PUBLIC_SSH
        ));
    }
    let ipv6 = firewall(
        json!({ "name": "v6", "sourceRanges": ["::/0"], "allowed": [{ "IPProtocol": "tcp", "ports": ["22"] }] }),
    );
    assert!(passed(
        &run(&ipv6, &Parameters::default()).await,
        rules::NO_PUBLIC_SSH
    ));
    let both = Parameters {
        public_source_ranges: vec!["0.0.0.0/0".into(), "::/0".into()],
        ..Parameters::default()
    };
    assert!(failed(&run(&ipv6, &both).await, rules::NO_PUBLIC_SSH));
}

#[tokio::test]
async fn open_and_unencrypted_sql_instances_fail_and_a_missing_permission_is_insufficient() {
    let mut source = compliant();
    source.set(
        url("sql"),
        Ok(json!({ "items": [
            { "name": "orders", "settings": { "ipConfiguration": { "sslMode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED",
              "authorizedNetworks": [{ "value": "0.0.0.0/0" }] } } },
            { "name": "legacy", "settings": { "ipConfiguration": { "requireSsl": true } } }
        ] })),
    );
    let results = run(&source, &Parameters::default()).await;
    assert!(failed(&results, rules::SQL_NOT_OPEN));
    assert!(failed(&results, rules::SQL_SSL_ENFORCED));
    source.set(
        url("sql"),
        Ok(json!({ "items": [{ "name": "legacy", "settings": { "ipConfiguration": { "sslMode": "SSL_MODE_UNSPECIFIED", "requireSsl": true } } }] })),
    );
    assert!(passed(
        &run(&source, &Parameters::default()).await,
        rules::SQL_SSL_ENFORCED
    ));
    source.set(url("sql"), Err(SourceError::PermissionDenied));
    let results = run(&source, &Parameters::default()).await;
    assert!(insufficient(
        &results,
        rules::SQL_NOT_OPEN,
        CoverageReason::MissingPermission
    ));
    assert!(insufficient(
        &results,
        rules::SQL_SSL_ENFORCED,
        CoverageReason::MissingPermission
    ));
}

#[tokio::test]
async fn an_unreadable_project_leaves_every_test_unproven() {
    let source = Recorded::default();
    let results = run(&source, &Parameters::default()).await;
    assert_eq!(results.len(), RULES.len());
    for result in &results {
        assert_eq!(
            result.outcome(),
            Outcome::InsufficientEvidence,
            "{}",
            result.collection().rule.id
        );
        assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
    }
    let unread = rules::unread(&project(), SourceError::PermissionDenied, now(), now());
    assert!(
        unread
            .iter()
            .all(|result| result.outcome() == Outcome::InsufficientEvidence)
    );
}

#[tokio::test]
async fn the_organization_walk_reads_projects_in_folders_across_pages() {
    let mut source = Recorded::default();
    source.set(
        format!("{RM}/projects?parent=organizations/1234"),
        Ok(json!({ "projects": [{ "projectId": "northwind-ops-1", "displayName": "Ops", "state": "ACTIVE" }], "nextPageToken": "t" })),
    );
    source.set(
        format!("{RM}/projects?parent=organizations/1234&pageToken=t"),
        Ok(json!({ "projects": [{ "projectId": "northwind-old-2", "state": "DELETE_REQUESTED" }] })),
    );
    source.set(
        format!("{RM}/folders?parent=organizations/1234"),
        Ok(json!({ "folders": [{ "name": "folders/77", "state": "ACTIVE" }] })),
    );
    source.set(
        format!("{RM}/projects?parent=folders/77"),
        Ok(json!({ "projects": [{ "projectId": "northwind-prod-421", "displayName": "Northwind production" }] })),
    );
    source.set(format!("{RM}/folders?parent=folders/77"), Ok(json!({})));
    let listed = collect::projects(&source, &Scope::Organization("1234".into())).await;
    let ids: Vec<&str> = listed.projects.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, vec!["northwind-ops-1", "northwind-prod-421"]);
    assert!(listed.gaps.is_empty());
    source.set(
        format!("{RM}/folders?parent=folders/77"),
        Err(SourceError::PermissionDenied),
    );
    let listed = collect::projects(&source, &Scope::Organization("1234".into())).await;
    assert_eq!(listed.gaps, vec![SourceError::PermissionDenied]);
}

#[tokio::test]
async fn a_basic_role_on_a_middle_folder_of_a_nested_chain_fails_and_names_that_folder() {
    let mut source = compliant();
    source.set(
        format!("{RM}/projects?parent=organizations/1234"),
        Ok(json!({})),
    );
    source.set(
        format!("{RM}/folders?parent=organizations/1234"),
        Ok(json!({ "folders": [{ "name": "folders/77", "state": "ACTIVE" }] })),
    );
    source.set(format!("{RM}/projects?parent=folders/77"), Ok(json!({})));
    source.set(
        format!("{RM}/folders?parent=folders/77"),
        Ok(json!({ "folders": [{ "name": "folders/88", "state": "ACTIVE" }] })),
    );
    source.set(
        format!("{RM}/projects?parent=folders/88"),
        Ok(json!({ "projects": [{ "projectId": PROJECT, "displayName": "Northwind production", "state": "ACTIVE" }] })),
    );
    source.set(format!("{RM}/folders?parent=folders/88"), Ok(json!({})));
    source.set(
        format!("{RM}/organizations/1234:getIamPolicy"),
        Ok(json!({})),
    );
    source.set(format!("{RM}/folders/88:getIamPolicy"), Ok(json!({})));
    source.set(
        format!("{RM}/folders/77:getIamPolicy"),
        Ok(json!({ "bindings": [{ "role": "roles/editor", "members": ["user:contractor@northwind.example"] }] })),
    );
    let listed = collect::projects(&source, &Scope::Organization("1234".into())).await;
    assert!(listed.gaps.is_empty());
    assert_eq!(
        listed.projects[0].ancestors,
        Some(vec![
            "folders/88".to_owned(),
            "folders/77".to_owned(),
            "organizations/1234".to_owned()
        ])
    );
    let read = read_project(&source, &listed.projects[0]).await;
    assert!(failed(&read, rules::BASIC_ROLES));
    assert!(
        observed(&read, rules::BASIC_ROLES)
            .iter()
            .any(|(_, detail)| detail.contains("folders/77"))
    );
}

#[tokio::test]
async fn a_folder_listing_split_over_two_pages_finds_the_project_in_the_second_page_folder() {
    let mut source = compliant();
    source.set(
        format!("{RM}/projects?parent=organizations/1234"),
        Ok(json!({})),
    );
    source.set(
        format!("{RM}/folders?parent=organizations/1234"),
        Ok(json!({ "folders": [{ "name": "folders/77", "state": "ACTIVE" }], "nextPageToken": "f" })),
    );
    source.set(
        format!("{RM}/folders?parent=organizations/1234&pageToken=f"),
        Ok(json!({ "folders": [{ "name": "folders/88", "state": "ACTIVE" }] })),
    );
    for folder in ["77", "88"] {
        source.set(
            format!("{RM}/folders?parent=folders/{folder}"),
            Ok(json!({})),
        );
    }
    source.set(format!("{RM}/projects?parent=folders/77"), Ok(json!({})));
    source.set(
        format!("{RM}/projects?parent=folders/88"),
        Ok(json!({ "projects": [{ "projectId": PROJECT, "state": "ACTIVE" }] })),
    );
    let listed = collect::projects(&source, &Scope::Organization("1234".into())).await;
    assert!(listed.gaps.is_empty());
    assert_eq!(listed.projects.len(), 1);
    assert_eq!(
        listed.projects[0].ancestors,
        Some(vec![
            "folders/88".to_owned(),
            "organizations/1234".to_owned()
        ])
    );
}

#[tokio::test]
async fn the_policy_of_each_folder_and_the_organization_is_read_once_however_many_projects_sit_below()
 {
    let mut source = compliant();
    organization(&mut source);
    source.set(
        format!("{RM}/projects?parent=folders/77"),
        Ok(json!({ "projects": [
            { "projectId": PROJECT, "displayName": "Northwind production", "state": "ACTIVE" },
            { "projectId": "northwind-ops-1", "displayName": "Northwind operations", "state": "ACTIVE" }
        ] })),
    );
    let listed = collect::projects(&source, &Scope::Organization("1234".into())).await;
    assert_eq!(listed.projects.len(), 2);
    let mut ancestors = AncestorPolicies::default();
    for project in listed.projects {
        collect::snapshot(
            &source,
            project,
            &mut ancestors,
            &Parameters::default(),
            now(),
        )
        .await;
    }
    let reads = |resource: &str| {
        source
            .sent()
            .iter()
            .filter(|request| request.url() == format!("{RM}/{resource}:getIamPolicy"))
            .count()
    };
    assert_eq!(reads("organizations/1234"), 1);
    assert_eq!(reads("folders/77"), 1);

    // A denied policy is read once as well, and every project below it carries the gap.
    let mut source = compliant();
    organization(&mut source);
    source.set(
        format!("{RM}/projects?parent=folders/77"),
        Ok(json!({ "projects": [
            { "projectId": PROJECT, "state": "ACTIVE" },
            { "projectId": "northwind-ops-1", "state": "ACTIVE" }
        ] })),
    );
    source.set(
        format!("{RM}/projects/northwind-ops-1:getIamPolicy"),
        Ok(json!({})),
    );
    source.set(
        format!("{RM}/folders/77:getIamPolicy"),
        Err(SourceError::PermissionDenied),
    );
    let listed = collect::projects(&source, &Scope::Organization("1234".into())).await;
    let mut ancestors = AncestorPolicies::default();
    for project in listed.projects {
        let snapshot = collect::snapshot(
            &source,
            project,
            &mut ancestors,
            &Parameters::default(),
            now(),
        )
        .await;
        let results = rules::results(&snapshot, &Parameters::default(), now(), now());
        assert!(insufficient(
            &results,
            rules::BASIC_ROLES,
            CoverageReason::MissingPermission
        ));
    }
    assert_eq!(
        source
            .sent()
            .iter()
            .filter(|request| request.url() == format!("{RM}/folders/77:getIamPolicy"))
            .count(),
        1
    );
}

#[tokio::test]
async fn verify_names_each_missing_permission_per_project() {
    let mut source = compliant();
    let granted: Vec<&str> = rules::permissions(&Scope::Projects(vec![PROJECT.into()]))
        .into_iter()
        .filter(|permission| *permission != "cloudsql.instances.list")
        .collect();
    source.set(
        format!("{RM}/projects/{PROJECT}:testIamPermissions"),
        Ok(json!({ "permissions": granted })),
    );
    let (projects, complete) = verify_with(&source, &Scope::Projects(vec![PROJECT.into()])).await;
    assert!(complete);
    let value = serde_json::to_value(&projects).unwrap();
    assert_eq!(value[0]["reachable"], true);
    assert_eq!(
        value[0]["missingPermissions"],
        json!(["cloudsql.instances.list"])
    );
    assert_eq!(value[0]["projectName"], "Northwind production");
    assert!(source.sent().iter().all(Request::is_read));
}

#[tokio::test]
async fn in_organization_scope_verify_checks_the_policy_permissions_on_each_folder_and_the_organization()
 {
    let organization_scope = Scope::Organization("1234".into());
    let projects_scope = Scope::Projects(vec![PROJECT.into()]);
    // The basic-roles rule names the three permissions; a list of projects reads only its own.
    for permission in [
        rules::FOLDER_POLICY_PERMISSION,
        rules::ORGANIZATION_POLICY_PERMISSION,
    ] {
        assert!(rules::BASIC_ROLES.permissions.contains(&permission));
        assert!(rules::permissions(&organization_scope).contains(&permission));
        assert!(!rules::permissions(&projects_scope).contains(&permission));
    }
    let on_project: Vec<&str> = rules::permissions(&organization_scope)
        .into_iter()
        .filter(|permission| !rules::is_inherited(permission))
        .collect();
    let mut source = compliant();
    organization(&mut source);
    source.set(
        format!("{RM}/projects/{PROJECT}:testIamPermissions"),
        Ok(json!({ "permissions": on_project })),
    );
    source.set(
        format!("{RM}/organizations/1234:testIamPermissions"),
        Ok(json!({ "permissions": [rules::ORGANIZATION_POLICY_PERMISSION] })),
    );
    source.set(format!("{RM}/folders/77:testIamPermissions"), Ok(json!({})));
    let (projects, complete) = verify_with(&source, &organization_scope).await;
    assert!(complete);
    let value = serde_json::to_value(&projects).unwrap();
    assert_eq!(value[0]["reachable"], true);
    assert_eq!(
        value[0]["missingPermissions"],
        json!([rules::FOLDER_POLICY_PERMISSION])
    );
    assert!(source.sent().iter().all(Request::is_read));

    source.set(
        format!("{RM}/folders/77:testIamPermissions"),
        Ok(json!({ "permissions": [rules::FOLDER_POLICY_PERMISSION] })),
    );
    let (projects, _) = verify_with(&source, &organization_scope).await;
    let value = serde_json::to_value(&projects).unwrap();
    assert_eq!(value[0]["missingPermissions"], json!([]));

    // A folder Google cannot answer for makes the project unreachable, not granted.
    source.set(
        format!("{RM}/folders/77:testIamPermissions"),
        Err(SourceError::Unavailable),
    );
    let (projects, _) = verify_with(&source, &organization_scope).await;
    assert_eq!(
        serde_json::to_value(&projects).unwrap()[0]["reachable"],
        false
    );

    // With a list of projects no folder or organization is asked.
    let mut listed = compliant();
    listed.set(
        format!("{RM}/projects/{PROJECT}:testIamPermissions"),
        Ok(json!({ "permissions": rules::permissions(&projects_scope) })),
    );
    let (projects, _) = verify_with(&listed, &projects_scope).await;
    assert_eq!(
        serde_json::to_value(&projects).unwrap()[0]["missingPermissions"],
        json!([])
    );
    assert!(
        !listed
            .sent()
            .iter()
            .any(|request| request.url().contains("/folders/")
                || request.url().contains("/organizations/"))
    );
}

fn parse_gcp_setup_script_grants(
    script: &str,
) -> (
    std::collections::BTreeSet<String>,
    std::collections::BTreeSet<String>,
) {
    let mut predefined_roles = std::collections::BTreeSet::new();
    let mut custom_permissions = std::collections::BTreeSet::new();
    for line in script.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let code = trimmed.split(" #").next().unwrap_or(trimmed);
        for token in code.split(|ch: char| {
            ch.is_whitespace() || matches!(ch, '"' | '\'' | '(' | ')' | ',' | '=' | ';')
        }) {
            if token.starts_with("roles/") {
                if token != "roles/iam.serviceAccountTokenCreator" {
                    predefined_roles.insert(token.to_owned());
                }
                continue;
            }
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() == 3
                && parts
                    .iter()
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
                && !matches!(
                    parts[2],
                    "com" | "sh" | "json" | "org" | "net" | "example" | "name"
                )
            {
                custom_permissions.insert(token.to_owned());
            }
        }
    }
    (predefined_roles, custom_permissions)
}

fn documented_non_data_gcp_role_permissions(role: &str) -> Option<&'static [&'static str]> {
    Some(match role {
        "roles/iam.securityReviewer" => &[
            "resourcemanager.projects.getIamPolicy",
            "resourcemanager.folders.getIamPolicy",
            "resourcemanager.organizations.getIamPolicy",
            "resourcemanager.projects.list",
            "resourcemanager.folders.list",
            "iam.serviceAccounts.list",
            "iam.serviceAccountKeys.list",
            "storage.buckets.list",
            "storage.buckets.getIamPolicy",
            "compute.networks.list",
            "compute.firewalls.list",
            "cloudsql.instances.list",
        ],
        "roles/osconfig.viewer" => &[
            "osconfig.vulnerabilityReports.list",
            "osconfig.inventories.list",
            "osconfig.osPolicyAssignments.list",
            "osconfig.osPolicyAssignmentReports.list",
        ],
        "roles/securitycenter.findingsViewer" => &["securitycenter.findings.list"],
        "roles/serviceusage.serviceUsageViewer" => &["serviceusage.services.list"],
        "roles/cloudfunctions.viewer" => &["cloudfunctions.functions.list"],
        "roles/appengine.appViewer" => &["appengine.services.list", "appengine.versions.list"],
        "roles/container.clusterViewer" => &["container.clusters.list"],
        _ => return None,
    })
}

struct DefaultRoleIamFetch {
    inner: Recorded,
    granted: std::collections::BTreeSet<String>,
}

impl Fetch for DefaultRoleIamFetch {
    async fn fetch(&self, request: Request) -> Result<Value, SourceError> {
        if let Request::Read { url, body, .. } = &request
            && url.ends_with(":testIamPermissions")
        {
            let permitted: Vec<String> = body["permissions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|perm| self.granted.contains(*perm))
                .map(str::to_owned)
                .collect();
            self.inner.requests.lock().unwrap().push(request);
            return Ok(json!({ "permissions": permitted }));
        }
        self.inner.fetch(request).await
    }
}

#[tokio::test]
async fn p1_281_8_gcp_default_setup_script_verifies_healthy_without_opt_in_log_entries() {
    let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root");
    let script = std::fs::read_to_string(repo_root.join("deploy/gcp/setup-read-only.sh"))
        .expect("read deploy/gcp/setup-read-only.sh");
    let (predefined_roles, custom_permissions) = parse_gcp_setup_script_grants(&script);
    assert!(
        !predefined_roles.is_empty(),
        "setup script must grant predefined read-only roles"
    );
    assert!(
        !custom_permissions.contains("logging.logEntries.list"),
        "default setup script must keep opt-in logging.logEntries.list out"
    );

    let mut granted = custom_permissions;
    for role in &predefined_roles {
        let perms = documented_non_data_gcp_role_permissions(role).unwrap_or_else(|| {
            panic!("unexpected or data-access role in setup-read-only.sh: {role}")
        });
        granted.extend(perms.iter().map(|perm| (*perm).to_owned()));
    }

    // Project scope verification with default unset opt-in settings.
    let project_scope = Scope::Projects(vec![PROJECT.into()]);
    let fetch = DefaultRoleIamFetch {
        inner: compliant(),
        granted: granted.clone(),
    };
    let (projects, complete) = verify_with(&fetch, &project_scope).await;
    assert!(complete);
    let value = serde_json::to_value(&projects).unwrap();
    assert_eq!(value[0]["reachable"], true);
    assert_eq!(
        value[0]["missingPermissions"],
        json!([]),
        "default setup-read-only.sh roles must satisfy Verify in project scope"
    );
    assert_eq!(
        verified_health(&projects, complete),
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
        "default setup-read-only.sh roles must verify as Healthy in project scope"
    );
    let probed_log_entries = fetch.inner.sent().into_iter().any(|request| {
        matches!(
            request,
            Request::Read { url, body, .. }
                if url.ends_with(":testIamPermissions")
                    && body["permissions"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|p| p.as_str() == Some("logging.logEntries.list"))
        )
    });
    assert!(
        !probed_log_entries,
        "Verify must not probe opt-in logging.logEntries.list when window setting is unset"
    );

    // Organization scope verification with default unset opt-in settings.
    let org_scope = Scope::Organization("1234".into());
    let mut org_inner = compliant();
    organization(&mut org_inner);
    let org_fetch = DefaultRoleIamFetch {
        inner: org_inner,
        granted: granted.clone(),
    };
    let (org_projects, org_complete) = verify_with(&org_fetch, &org_scope).await;
    assert!(org_complete);
    let org_value = serde_json::to_value(&org_projects).unwrap();
    assert_eq!(org_value[0]["reachable"], true);
    assert_eq!(
        org_value[0]["missingPermissions"],
        json!([]),
        "default setup-read-only.sh roles must satisfy Verify in organization scope"
    );
    assert_eq!(
        verified_health(&org_projects, org_complete),
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
        "default setup-read-only.sh roles must verify as Healthy in organization scope"
    );

    // When opt-in app_control_log_window_hours IS configured but logging.logEntries.list is not
    // granted on the default role, Verify probes and reports the opt-in permission as missing,
    // yet connector health remains Verified (never Degraded).
    let opt_in_params = Parameters {
        app_control_log_window_hours: Some(24),
        ..Parameters::default()
    };
    let opt_in_fetch = DefaultRoleIamFetch {
        inner: compliant(),
        granted: granted.clone(),
    };
    let (opt_in_projects, opt_in_complete) =
        verify_with_parameters(&opt_in_fetch, &project_scope, &opt_in_params).await;
    assert!(opt_in_complete);
    let opt_in_value = serde_json::to_value(&opt_in_projects).unwrap();
    assert_eq!(opt_in_value[0]["reachable"], true);
    assert_eq!(
        opt_in_value[0]["missingPermissions"],
        json!(["logging.logEntries.list"]),
        "Verify must probe and report missing opt-in logging.logEntries.list when configured"
    );
    assert_eq!(
        verified_health(&opt_in_projects, opt_in_complete),
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
        "missing opt-in logging.logEntries.list must never degrade Verify health"
    );

    // During a run with opt-in window configured and logging.logEntries.list denied, ONLY
    // google-cloud.cloud-logging-app-control-events becomes insufficient_evidence while every
    // other test still passes.
    let mut log_entries_denied = compliant();
    log_entries_denied.set_post_resource(
        format!("{LOGGING}/entries:list"),
        format!("projects/{PROJECT}"),
        Err(SourceError::PermissionDenied),
    );
    let denied_results = run(&log_entries_denied, &full_parameters()).await;
    assert!(insufficient(
        &denied_results,
        rules::CLOUD_LOGGING_APP_CONTROL_EVENTS,
        CoverageReason::MissingPermission
    ));
    for rule in RULES {
        if rule.id != rules::CLOUD_LOGGING_APP_CONTROL_EVENTS.id {
            assert!(
                passed(&denied_results, *rule),
                "{} must still pass when only opt-in logging.logEntries.list is denied",
                rule.id
            );
        }
    }

    // Removing a required permission degrades Verify health.
    let mut missing_required = granted;
    assert!(missing_required.remove("backupdr.backupVaults.list"));
    let missing_required_fetch = DefaultRoleIamFetch {
        inner: compliant(),
        granted: missing_required,
    };
    let (degraded_projects, degraded_complete) =
        verify_with(&missing_required_fetch, &project_scope).await;
    assert_eq!(
        verified_health(&degraded_projects, degraded_complete),
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        }
    );
}

#[test]
fn every_rule_is_read_only_and_in_the_catalog() {
    for rule in RULES {
        assert!(
            rule.permissions
                .iter()
                .all(|permission| permission.ends_with(".list")
                    || permission.ends_with(".getIamPolicy")),
            "{} asks for more than a read",
            rule.id
        );
        assert!(
            crate::test_catalog::rule_of(rule.version).is_some(),
            "{}",
            rule.id
        );
    }
}

fn configure(
    pairs: &[(&str, &str)],
    shared_oidc: bool,
    public_demo: bool,
) -> std::io::Result<bool> {
    let policy = AccessPolicy::new("http://localhost:3000", public_demo, public_demo).unwrap();
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    super::Config::from_settings(&policy, shared_oidc, |key| map.get(key).cloned())
        .map(|config| config.is_some())
}

fn settings(pairs: &[(&str, &str)]) -> std::io::Result<bool> {
    configure(pairs, true, false)
}

#[test]
fn google_cloud_refuses_to_configure_without_shared_sign_in_or_in_public_demo_mode() {
    let pairs = [
        ("WORKSPACE", "northwind"),
        ("PROJECTS", "northwind-prod-421"),
        (
            "SERVICE_ACCOUNT",
            "oc-reader@northwind-ops.iam.gserviceaccount.com",
        ),
    ];
    assert!(configure(&pairs, true, false).unwrap());
    assert!(configure(&pairs, false, false).is_err());
    assert!(configure(&pairs, true, true).is_err());
    assert!(!configure(&[], false, true).unwrap());
}

#[test]
fn settings_need_one_scope_and_one_credential() {
    let base = [
        ("WORKSPACE", "northwind"),
        (
            "SERVICE_ACCOUNT",
            "oc-reader@northwind-ops.iam.gserviceaccount.com",
        ),
    ];
    assert!(!settings(&[]).unwrap());
    let with = |extra: &[(&'static str, &'static str)]| {
        let mut pairs = base.to_vec();
        pairs.extend_from_slice(extra);
        settings(&pairs)
    };
    assert!(with(&[("PROJECTS", "northwind-prod-421, northwind-ops-1")]).unwrap());
    assert!(with(&[("ORGANIZATION_ID", "1234567890")]).unwrap());
    assert!(with(&[("PROJECTS", "northwind-prod-421"), ("ORGANIZATION_ID", "1")]).is_err());
    assert!(with(&[("PROJECTS", "Not_A_Project")]).is_err());
    assert!(with(&[]).is_err());
    assert!(
        with(&[
            ("PROJECTS", "northwind-prod-421"),
            ("CREDENTIALS_FILE", "/run/secrets/gcp.json")
        ])
        .is_err()
    );
    assert!(
        settings(&[
            ("WORKSPACE", "demo"),
            ("PROJECTS", "northwind-prod-421"),
            (
                "SERVICE_ACCOUNT",
                "oc-reader@northwind-ops.iam.gserviceaccount.com"
            ),
        ])
        .is_err()
    );
}

#[test]
fn each_refusal_names_its_setting_or_reason() {
    let account = (
        "SERVICE_ACCOUNT",
        "oc-reader@northwind-ops.iam.gserviceaccount.com",
    );
    let good = [
        ("WORKSPACE", "northwind"),
        ("PROJECTS", "northwind-prod-421"),
        account,
    ];
    let refusal = |pairs: &[(&str, &str)], shared_oidc, public_demo| {
        configure(pairs, shared_oidc, public_demo)
            .unwrap_err()
            .to_string()
    };
    let cases = [
        refusal(&good, true, true),
        refusal(&good, false, false),
        refusal(
            &[
                ("WORKSPACE", "demo"),
                ("PROJECTS", "northwind-prod-421"),
                account,
            ],
            true,
            false,
        ),
        refusal(
            &[("WORKSPACE", "northwind"), ("PROJECTS", "Bad_Id"), account],
            true,
            false,
        ),
        refusal(
            &[
                ("WORKSPACE", "northwind"),
                ("ORGANIZATION_ID", "org-12"),
                account,
            ],
            true,
            false,
        ),
        refusal(&[("WORKSPACE", "northwind"), account], true, false),
        refusal(
            &[
                ("WORKSPACE", "northwind"),
                ("PROJECTS", "northwind-prod-421"),
                ("SERVICE_ACCOUNT", "reader"),
            ],
            true,
            false,
        ),
        refusal(
            &[
                ("WORKSPACE", "northwind"),
                ("PROJECTS", "northwind-prod-421"),
            ],
            true,
            false,
        ),
        refusal(
            &[
                ("WORKSPACE", "northwind"),
                ("PROJECTS", "northwind-prod-421"),
                account,
                ("MAX_KEY_AGE_DAYS", "0"),
            ],
            true,
            false,
        ),
        refusal(
            &[
                ("WORKSPACE", "northwind"),
                ("PROJECTS", "northwind-prod-421"),
                account,
                ("PUBLIC_SOURCE_RANGES", " , "),
            ],
            true,
            false,
        ),
    ];
    for (index, message) in cases.iter().enumerate() {
        assert!(
            cases[..index].iter().all(|earlier| earlier != message),
            "refusal {index} reads like an earlier one: {message}"
        );
    }
    let named =
        |message: &str, setting: &str| message.contains(&format!("OPEN_COMPLIANCE_GCP_{setting}"));
    assert!(named(&cases[2], "WORKSPACE"));
    assert!(named(&cases[3], "PROJECTS"));
    assert!(named(&cases[4], "ORGANIZATION_ID"));
    assert!(named(&cases[6], "SERVICE_ACCOUNT"));
    assert!(named(&cases[8], "MAX_KEY_AGE_DAYS"));
    assert!(named(&cases[9], "PUBLIC_SOURCE_RANGES"));
}

mod routes {
    use std::sync::Arc;

    use axum::{
        Extension,
        extract::State,
        http::{HeaderMap, StatusCode, header},
    };
    use sqlx::PgPool;

    use axum::Json;
    use serde_json::json;

    use super::{PROJECT, RM, Recorded, compliant_now, full_parameters, organization, unreadable};
    use crate::{
        AppState,
        access::{self, AccessPolicy, Role},
        google_cloud::{
            Config, Parameters, Scope,
            auth::Credentials,
            routes::{ScheduleRequest, configure_schedule, read, run_now, verify},
            run, schedule,
            source::SourceError,
        },
    };

    const DATABASE: &str = "OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL";
    const ORIGIN: &str = "http://localhost:3000";

    async fn session(pool: &PgPool, workspace: &str, member: &str, role: Role) -> HeaderMap {
        let mut tx = pool.begin().await.unwrap();
        access::grant(&mut tx, workspace, member, role, None)
            .await
            .unwrap();
        let token = access::random_token().unwrap();
        let digest = access::digest_token(&token).unwrap();
        sqlx::query("INSERT INTO sessions(digest, workspace_id, member_id) VALUES ($1, $2, $3)")
            .bind(digest.as_slice())
            .bind(workspace)
            .bind(member)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("oc_loopback_session={token}").parse().unwrap(),
        );
        headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
        headers
    }

    fn without_origin(headers: &HeaderMap) -> HeaderMap {
        let mut headers = headers.clone();
        headers.remove(header::ORIGIN);
        headers
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn only_the_workspace_operator_reads_verifies_and_runs_and_results_show_per_project() {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let state = AppState {
            pool: pool.clone(),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            github: None,
            oidc: None,
            evidence_store: None,
        };
        let workspace = access::random_token().unwrap();
        let other = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let reviewer = session(&pool, &workspace, "omar", Role::Reviewer).await;
        let tester = session(&pool, &workspace, "lena", Role::Tester).await;
        let foreign = session(&pool, &other, "sam", Role::Operator).await;
        let config = Arc::new(Config {
            workspace: workspace.clone(),
            scope: Scope::Projects(vec![PROJECT.into()]),
            credentials: Credentials::KeyFile("/nonexistent/open-compliance-gcp.json".into()),
            parameters: full_parameters(),
        });
        let with = || Some(Extension(config.clone()));
        let schedule_body = |interval_hours: i32| {
            Ok(Json(
                serde_json::from_value::<ScheduleRequest>(
                    json!({ "intervalHours": interval_hours, "enabled": true }),
                )
                .unwrap(),
            ))
        };

        // The handlers are called directly, as the routes the guard admits an operator to.
        crate::route_guard_app::serving(
            &state.access,
            axum::http::Method::PUT,
            "/connectors/google-cloud/schedule",
            async {
                // A role the routes do not admit gets the guard's refusal.
                for refused in [&reviewer, &tester] {
                    let status =
                        |result: Result<_, (StatusCode, _)>| result.err().map(|(status, _)| status);
                    assert_eq!(
                        status(
                            read(State(state.clone()), with(), refused.clone())
                                .await
                                .map(|_| ())
                        ),
                        Some(crate::route_guard::WRONG_ROLE)
                    );
                    assert_eq!(
                        status(
                            verify(State(state.clone()), with(), refused.clone())
                                .await
                                .map(|_| ())
                        ),
                        Some(crate::route_guard::WRONG_ROLE)
                    );
                    assert_eq!(
                        status(
                            run_now(State(state.clone()), with(), refused.clone())
                                .await
                                .map(|_| ())
                        ),
                        Some(crate::route_guard::WRONG_ROLE)
                    );
                    assert_eq!(
                        status(
                            configure_schedule(
                                State(state.clone()),
                                with(),
                                refused.clone(),
                                schedule_body(24)
                            )
                            .await
                            .map(|_| ())
                        ),
                        Some(crate::route_guard::WRONG_ROLE)
                    );
                }
                // Another workspace's operator sees no connection and cannot act on it.
                let seen = read(State(state.clone()), with(), foreign.clone())
                    .await
                    .ok()
                    .unwrap()
                    .0;
                let seen = serde_json::to_value(&seen).unwrap();
                assert_eq!(seen["configured"], false);
                assert!(
                    verify(State(state.clone()), with(), foreign.clone())
                        .await
                        .is_err_and(|(status, _)| status == StatusCode::NOT_FOUND)
                );
                assert!(
                    run_now(State(state.clone()), with(), foreign.clone())
                        .await
                        .is_err_and(|(status, _)| status == StatusCode::NOT_FOUND)
                );
                assert!(
                    configure_schedule(
                        State(state.clone()),
                        with(),
                        foreign.clone(),
                        schedule_body(24)
                    )
                    .await
                    .is_err_and(|(status, _)| status == StatusCode::NOT_FOUND)
                );
                // Writes need the application origin.
                assert!(
                    configure_schedule(
                        State(state.clone()),
                        with(),
                        without_origin(&operator),
                        schedule_body(24)
                    )
                    .await
                    .is_err_and(|(status, _)| status == StatusCode::FORBIDDEN)
                );
                assert!(
                    verify(State(state.clone()), with(), without_origin(&operator))
                        .await
                        .is_err_and(|(status, _)| status == StatusCode::FORBIDDEN)
                );
                assert!(
                    run_now(State(state.clone()), with(), without_origin(&operator))
                        .await
                        .is_err_and(|(status, _)| status == StatusCode::FORBIDDEN)
                );
                // Not configured for this deployment.
                let unconfigured = serde_json::to_value(
                    read(State(state.clone()), None, operator.clone())
                        .await
                        .ok()
                        .unwrap()
                        .0,
                )
                .unwrap();
                assert_eq!(unconfigured["configured"], false);

                // Nothing runs on a schedule until the operator saves one, inside the bounds.
                assert_eq!(schedule::claim_due(&pool, &config).await.unwrap(), None);
                for out_of_bounds in [0, 169] {
                    assert!(
                        configure_schedule(
                            State(state.clone()),
                            with(),
                            operator.clone(),
                            schedule_body(out_of_bounds)
                        )
                        .await
                        .is_err_and(|(status, _)| status == StatusCode::BAD_REQUEST)
                    );
                }
                let saved = configure_schedule(
                    State(state.clone()),
                    with(),
                    operator.clone(),
                    schedule_body(24),
                )
                .await
                .ok()
                .unwrap()
                .0;
                let saved = serde_json::to_value(&saved).unwrap();
                assert_eq!(saved["schedule"]["intervalHours"], 24);
                assert_eq!(saved["schedule"]["enabled"], true);
                // The first scheduled run is one interval after the save.
                assert_eq!(schedule::claim_due(&pool, &config).await.unwrap(), None);
                sqlx::query("UPDATE google_cloud_schedules SET next_due_at = statement_timestamp() WHERE workspace_id = $1")
                    .bind(&workspace)
                    .execute(&pool)
                    .await
                    .unwrap();

                // A scheduled run records one check per test for the project.
                let id = schedule::claim_due(&pool, &config).await.unwrap().unwrap();
                assert_eq!(schedule::claim_due(&pool, &config).await.unwrap(), None);
                let summary = run::collect_and_record(&pool, &config, &compliant_now(), None)
                    .await
                    .unwrap();
                assert!(summary.complete());
                run::finish(&pool, &config, id, &summary).await.unwrap();
                let view = serde_json::to_value(
                    read(State(state.clone()), with(), operator.clone())
                        .await
                        .ok()
                        .unwrap()
                        .0,
                )
                .unwrap();
                assert_eq!(view["configured"], true);
                assert_eq!(view["health"], "verified");
                assert_eq!(view["lastRun"]["complete"], true);
                assert_eq!(view["projects"][0]["projectId"], PROJECT);
                let tests = view["projects"][0]["tests"].as_array().unwrap();
                assert_eq!(tests.len(), crate::google_cloud::rules::RULES.len());
                assert!(tests.iter().all(|test| test["result"] == "passed"));

                // A credential that cannot be read leaves every test unproven and revokes health.
                let mut tx = pool.begin().await.unwrap();
                let id = schedule::claim_requested(&mut tx, &config, "priya")
                    .await
                    .unwrap()
                    .unwrap();
                tx.commit().await.unwrap();
                let client = schedule::client().unwrap();
                let summary = run::execute(&pool, &config, &client, id).await.unwrap();
                assert!(summary.refused);
                let view = serde_json::to_value(
                    read(State(state.clone()), with(), operator.clone())
                        .await
                        .ok()
                        .unwrap()
                        .0,
                )
                .unwrap();
                assert_eq!(view["health"], "revoked");
                assert_eq!(view["lastRun"]["requested"], true);
                let tests = view["projects"][0]["tests"].as_array().unwrap();
                assert!(
                    tests
                        .iter()
                        .all(|test| test["result"] == "insufficient_evidence")
                );
                assert!(
                    tests
                        .iter()
                        .all(|test| test["coverageReasons"] == serde_json::json!(["missing_permission"]))
                );

                // A project dropped from the configured list no longer shows.
                let wider = Config {
                    workspace: workspace.clone(),
                    scope: Scope::Projects(vec![PROJECT.into(), "northwind-retired-9".into()]),
                    credentials: Credentials::KeyFile("/nonexistent/open-compliance-gcp.json".into()),
                    parameters: full_parameters(),
                };
                run::collect_and_record(&pool, &wider, &compliant_now(), None)
                    .await
                    .unwrap();
                let view = serde_json::to_value(
                    read(State(state.clone()), with(), operator.clone())
                        .await
                        .ok()
                        .unwrap()
                        .0,
                )
                .unwrap();
                let shown: Vec<&str> = view["projects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|project| project["projectId"].as_str().unwrap())
                    .collect();
                assert_eq!(shown, vec![PROJECT]);

                // A run whose lease ran out is not in progress: Run now closes it and starts a run.
                sqlx::query("INSERT INTO google_cloud_runs (workspace_id, started_at, lease_expires_at) VALUES ($1, statement_timestamp() - interval '23 hours', statement_timestamp() - interval '23 hours')")
                    .bind(&workspace)
                    .execute(&pool)
                    .await
                    .unwrap();
                assert_eq!(
                    run_now(State(state.clone()), with(), operator.clone())
                        .await
                        .ok()
                        .map(|(status, _)| status),
                    Some(StatusCode::ACCEPTED)
                );
            },
        )
        .await;
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn an_organization_run_that_cannot_read_leaves_every_earlier_result_unproven() {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let state = AppState {
            pool: pool.clone(),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            github: None,
            oidc: None,
            evidence_store: None,
        };
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let config = Arc::new(Config {
            workspace: workspace.clone(),
            scope: Scope::Organization("1234".into()),
            credentials: Credentials::KeyFile("/nonexistent/open-compliance-gcp.json".into()),
            parameters: full_parameters(),
        });
        let results = || async {
            let view = serde_json::to_value(
                crate::route_guard_app::serving(
                    &state.access,
                    axum::http::Method::GET,
                    "/connectors/google-cloud",
                    read(
                        State(state.clone()),
                        Some(Extension(config.clone())),
                        operator.clone(),
                    ),
                )
                .await
                .ok()
                .unwrap()
                .0,
            )
            .unwrap();
            view["projects"][0]["tests"]
                .as_array()
                .unwrap()
                .iter()
                .map(|test| test["result"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let mut readable = compliant_now();
        organization(&mut readable);
        let complete = run::collect_and_record(&pool, &config, &readable, None)
            .await
            .unwrap();
        assert!(complete.complete());
        let tests = results().await;
        assert_eq!(tests.len(), crate::google_cloud::rules::RULES.len());
        assert!(tests.iter().all(|result| result == "passed"));

        // The walk loses Resource Manager access: the project it no longer finds is unproven.
        let mut walk_refused = Recorded::default();
        walk_refused.set(
            format!("{RM}/projects?parent=organizations/1234"),
            Err(SourceError::PermissionDenied),
        );
        let summary = run::collect_and_record(&pool, &config, &walk_refused, None)
            .await
            .unwrap();
        assert!(!summary.complete());
        assert!(
            results()
                .await
                .iter()
                .all(|result| result == "insufficient_evidence")
        );

        run::collect_and_record(&pool, &config, &readable, None)
            .await
            .unwrap();
        assert!(results().await.iter().all(|result| result == "passed"));
        // No token can be minted: every recorded project is unproven.
        let mut tx = pool.begin().await.unwrap();
        let id = schedule::claim_requested(&mut tx, &config, "priya")
            .await
            .unwrap()
            .unwrap();
        tx.commit().await.unwrap();
        let client = schedule::client().unwrap();
        let summary = run::execute(&pool, &config, &client, id).await.unwrap();
        assert!(summary.refused);
        assert_eq!(summary.projects, 1);
        assert!(
            results()
                .await
                .iter()
                .all(|result| result == "insufficient_evidence")
        );
    }

    fn app_state(pool: &PgPool) -> AppState {
        AppState {
            pool: pool.clone(),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            github: None,
            oidc: None,
            evidence_store: None,
        }
    }

    fn organization_config(workspace: &str) -> Arc<Config> {
        Arc::new(Config {
            workspace: workspace.to_owned(),
            scope: Scope::Organization("1234".into()),
            credentials: Credentials::KeyFile("/nonexistent/open-compliance-gcp.json".into()),
            parameters: full_parameters(),
        })
    }

    /// The connection as the operator reads it.
    async fn shown(
        state: &AppState,
        config: &Arc<Config>,
        operator: &HeaderMap,
    ) -> serde_json::Value {
        serde_json::to_value(
            crate::route_guard_app::serving(
                &state.access,
                axum::http::Method::GET,
                "/connectors/google-cloud",
                read(
                    State(state.clone()),
                    Some(Extension(config.clone())),
                    operator.clone(),
                ),
            )
            .await
            .ok()
            .unwrap()
            .0,
        )
        .unwrap()
    }

    fn results_of(view: &serde_json::Value, project: usize) -> Vec<String> {
        view["projects"][project]["tests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|test| test["result"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Starts and ends a run the way a schedule would, recording the summary the run produced.
    async fn finished_run(pool: &PgPool, config: &Config, summary: &run::Summary) {
        let mut tx = pool.begin().await.unwrap();
        let id = schedule::claim_requested(&mut tx, config, "priya")
            .await
            .unwrap()
            .unwrap();
        tx.commit().await.unwrap();
        run::finish(pool, config, id, summary).await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn an_empty_organization_walk_leaves_every_earlier_result_unproven() {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let config = organization_config(&workspace);
        let mut readable = compliant_now();
        organization(&mut readable);
        assert!(
            run::collect_and_record(&pool, &config, &readable, None)
                .await
                .unwrap()
                .complete()
        );
        assert!(
            results_of(&shown(&state, &config, &operator).await, 0)
                .iter()
                .all(|result| result == "passed")
        );

        // The walk lists nothing and reports no gap: that is no evidence the project is gone.
        let mut empty = Recorded::default();
        empty.set(
            format!("{RM}/projects?parent=organizations/1234"),
            Ok(json!({})),
        );
        empty.set(
            format!("{RM}/folders?parent=organizations/1234"),
            Ok(json!({})),
        );
        let summary = run::collect_and_record(&pool, &config, &empty, None)
            .await
            .unwrap();
        assert!(!summary.complete());
        let tests = results_of(&shown(&state, &config, &operator).await, 0);
        assert_eq!(tests.len(), crate::google_cloud::rules::RULES.len());
        assert!(tests.iter().all(|result| result == "insufficient_evidence"));
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn an_organization_project_the_latest_complete_walk_no_longer_lists_stops_showing_its_last_result()
     {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let config = organization_config(&workspace);
        let shown_ids = |view: &serde_json::Value| -> Vec<String> {
            view["projects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|project| project["projectId"].as_str().unwrap().to_owned())
                .collect()
        };

        let mut readable = compliant_now();
        organization(&mut readable);
        let summary = run::collect_and_record(&pool, &config, &readable, None)
            .await
            .unwrap();
        assert_eq!(summary.listed, Some(vec![PROJECT.to_owned()]));
        finished_run(&pool, &config, &summary).await;
        assert_eq!(
            shown_ids(&shown(&state, &config, &operator).await),
            vec![PROJECT]
        );

        // The project is deleted or moved out: the next complete walk lists another one.
        let mut moved = Recorded::default();
        moved.set(
            format!("{RM}/projects?parent=organizations/1234"),
            Ok(json!({ "projects": [{ "projectId": "northwind-ops-1", "displayName": "Northwind operations", "state": "ACTIVE" }] })),
        );
        moved.set(
            format!("{RM}/folders?parent=organizations/1234"),
            Ok(json!({})),
        );
        let summary = run::collect_and_record(&pool, &config, &moved, None)
            .await
            .unwrap();
        assert_eq!(summary.listed, Some(vec!["northwind-ops-1".to_owned()]));
        finished_run(&pool, &config, &summary).await;
        assert_eq!(
            shown_ids(&shown(&state, &config, &operator).await),
            vec!["northwind-ops-1"]
        );
        // Its earlier results are still recorded; they are just no longer the latest in scope.
        let kept: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND target_id = $2",
        )
        .bind(&workspace)
        .bind(PROJECT)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(kept > 0);

        // A walk with gaps lists no project as the latest, so the earlier list stands.
        let mut gap = Recorded::default();
        gap.set(
            format!("{RM}/projects?parent=organizations/1234"),
            Err(SourceError::PermissionDenied),
        );
        let summary = run::collect_and_record(&pool, &config, &gap, None)
            .await
            .unwrap();
        assert_eq!(summary.listed, None);
        finished_run(&pool, &config, &summary).await;
        assert_eq!(
            shown_ids(&shown(&state, &config, &operator).await),
            vec!["northwind-ops-1"]
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_restart_closes_only_runs_whose_lease_has_expired() {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let config = organization_config(&workspace);
        let in_progress = || async {
            crate::route_guard_app::serving(
                &state.access,
                axum::http::Method::POST,
                "/connectors/google-cloud/runs",
                run_now(
                    State(state.clone()),
                    Some(Extension(config.clone())),
                    operator.clone(),
                ),
            )
            .await
            .is_err_and(|(status, _)| status == StatusCode::CONFLICT)
        };

        // Another server instance is reading: its run holds a lease, so a starting instance
        // leaves it open and Run now still refuses.
        let mut tx = pool.begin().await.unwrap();
        let id = schedule::claim_requested(&mut tx, &config, "priya")
            .await
            .unwrap()
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(
            schedule::close_interrupted(&pool, &config).await.unwrap(),
            0
        );
        assert!(in_progress().await);

        // A run keeps its lease while it reads each project.
        let expire = || async {
            sqlx::query(
                "UPDATE google_cloud_runs SET lease_expires_at = statement_timestamp() WHERE id = $1",
            )
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        };
        expire().await;
        let mut readable = compliant_now();
        organization(&mut readable);
        run::collect_and_record(&pool, &config, &readable, Some(id))
            .await
            .unwrap();
        assert_eq!(
            schedule::close_interrupted(&pool, &config).await.unwrap(),
            0
        );

        // Nobody renews it any more: the run was cut off, so a start closes it.
        expire().await;
        assert_eq!(
            schedule::close_interrupted(&pool, &config).await.unwrap(),
            1
        );
        let mut tx = pool.begin().await.unwrap();
        assert!(
            schedule::claim_requested(&mut tx, &config, "priya")
                .await
                .unwrap()
                .is_some()
        );
        tx.commit().await.unwrap();
    }

    /// Starts a run the way Run now does and leaves it open, as a server cut off mid-read does.
    async fn claim_run(pool: &PgPool, config: &Config) -> i64 {
        let mut tx = pool.begin().await.unwrap();
        let id = schedule::claim_requested(&mut tx, config, "priya")
            .await
            .unwrap()
            .unwrap();
        tx.commit().await.unwrap();
        id
    }

    async fn expire_lease(pool: &PgPool, run: i64) {
        sqlx::query(
            "UPDATE google_cloud_runs SET lease_expires_at = statement_timestamp() WHERE id = $1",
        )
        .bind(run)
        .execute(pool)
        .await
        .unwrap();
    }

    /// Whether the run was closed as incomplete, with the projects it recorded left empty.
    async fn closed_as_incomplete(pool: &PgPool, run: i64) -> bool {
        sqlx::query_scalar(
            "SELECT finished_at IS NOT NULL AND complete = false AND projects = 0
             FROM google_cloud_runs WHERE id = $1",
        )
        .bind(run)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn run_now_closes_a_run_whose_lease_expired_after_a_restart_and_starts_a_new_one() {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let config = organization_config(&workspace);
        let refused = || async {
            crate::route_guard_app::serving(
                &state.access,
                axum::http::Method::POST,
                "/connectors/google-cloud/runs",
                run_now(
                    State(state.clone()),
                    Some(Extension(config.clone())),
                    operator.clone(),
                ),
            )
            .await
            .is_err_and(|(status, _)| status == StatusCode::CONFLICT)
        };

        // The server restarted while a run was reading, before its lease ran out: the start-up
        // close leaves the run open, and Run now is refused while the lease holds.
        let cut_off = claim_run(&pool, &config).await;
        assert_eq!(
            schedule::close_interrupted(&pool, &config).await.unwrap(),
            0
        );
        assert!(refused().await);

        // Nobody renews the lease. Once it has expired, Run now closes the run as incomplete
        // and starts a new one.
        expire_lease(&pool, cut_off).await;
        let mut tx = pool.begin().await.unwrap();
        let started = schedule::claim_requested(&mut tx, &config, "priya")
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert!(started.is_some_and(|id| id != cut_off));
        assert!(closed_as_incomplete(&pool, cut_off).await);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_scheduled_run_closes_a_run_whose_lease_expired_after_a_restart_and_starts_a_new_one()
    {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let workspace = access::random_token().unwrap();
        session(&pool, &workspace, "priya", Role::Operator).await;
        let config = organization_config(&workspace);
        let mut connection = pool.acquire().await.unwrap();
        schedule::save(&mut connection, &workspace, "priya", 24, true)
            .await
            .unwrap();
        sqlx::query("UPDATE google_cloud_schedules SET next_due_at = statement_timestamp() WHERE workspace_id = $1")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();

        // The run a restart cut off still holds its lease: the due schedule waits for it.
        let cut_off = claim_run(&pool, &config).await;
        assert_eq!(schedule::claim_due(&pool, &config).await.unwrap(), None);

        // Once the lease has expired, the due schedule closes the run as incomplete and starts
        // its own.
        expire_lease(&pool, cut_off).await;
        let started = schedule::claim_due(&pool, &config).await.unwrap();
        assert!(started.is_some_and(|id| id != cut_off));
        assert!(closed_as_incomplete(&pool, cut_off).await);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_run_that_was_closed_while_it_read_records_nothing_and_cannot_renew_its_lease() {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let workspace = access::random_token().unwrap();
        session(&pool, &workspace, "priya", Role::Operator).await;
        let config = organization_config(&workspace);
        let count = |table: &'static str| {
            let (pool, workspace) = (pool.clone(), workspace.clone());
            async move {
                sqlx::query_scalar::<_, i64>(&format!(
                    "SELECT count(*) FROM {table} WHERE workspace_id = $1"
                ))
                .bind(workspace)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };

        // A slow project outlasted the lease; the next run's claim closed the run.
        let slow = claim_run(&pool, &config).await;
        expire_lease(&pool, slow).await;
        let replacement = claim_run(&pool, &config).await;
        assert!(closed_as_incomplete(&pool, slow).await);

        // It cannot renew its lease, and it stops without recording the project it read.
        let mut connection = pool.acquire().await.unwrap();
        assert!(
            !schedule::renew_lease(&mut connection, &workspace, slow)
                .await
                .unwrap()
        );
        let mut readable = compliant_now();
        organization(&mut readable);
        assert!(matches!(
            run::collect_and_record(&pool, &config, &readable, Some(slow)).await,
            Err(run::RunError::Closed)
        ));
        assert_eq!(count("connector_check_records").await, 0);

        // It cannot record how it ended, or the health it left, over the closed run.
        assert!(matches!(
            run::finish(&pool, &config, slow, &run::Summary::default()).await,
            Err(run::RunError::Closed)
        ));
        assert!(closed_as_incomplete(&pool, slow).await);
        assert_eq!(count("connector_health_events").await, 0);

        // The run that replaced it is untouched and still open.
        let replacement_open: bool =
            sqlx::query_scalar("SELECT finished_at IS NULL FROM google_cloud_runs WHERE id = $1")
                .bind(replacement)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(replacement_open);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn verify_records_no_health_when_the_session_ended_while_it_read_the_credential() {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        // The key file is a named pipe: verify's credential read opens it only once verify is
        // past its first guard, and ends when the test closes the pipe.
        let directory = tempfile::tempdir().unwrap();
        let pipe = directory.path().join("open-compliance-gcp.json");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&pipe)
                .status()
                .unwrap()
                .success()
        );
        let config = Arc::new(Config {
            workspace: workspace.clone(),
            scope: Scope::Projects(vec![PROJECT.into()]),
            credentials: Credentials::KeyFile(pipe.clone()),
            parameters: Parameters::default(),
        });
        let verifying = crate::route_guard_app::serving(
            &state.access,
            axum::http::Method::POST,
            "/connectors/google-cloud/verify",
            verify(
                State(state.clone()),
                Some(Extension(config)),
                operator.clone(),
            ),
        );
        tokio::pin!(verifying);
        let reading =
            tokio::task::spawn_blocking(move || std::fs::OpenOptions::new().write(true).open(pipe));
        let credential = tokio::select! {
            answered = &mut verifying => panic!(
                "verify answered {:?} before it read the credential",
                answered.err().map(|(status, _)| status)
            ),
            opened = reading => opened.unwrap().unwrap(),
        };
        sqlx::query("DELETE FROM sessions WHERE workspace_id = $1 AND member_id = $2")
            .bind(&workspace)
            .bind("priya")
            .execute(&pool)
            .await
            .unwrap();
        drop(credential);
        assert_eq!(
            verifying.await.err().map(|(status, _)| status),
            Some(StatusCode::UNAUTHORIZED)
        );
        let recorded: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM connector_health_events WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(recorded, 0);
    }

    /// The Google Cloud connector as Connector coverage shows it to the operator.
    async fn google_cloud_coverage(
        state: &AppState,
        config: &Arc<Config>,
        operator: &HeaderMap,
    ) -> serde_json::Value {
        let call = crate::connector_coverage::routes::read(
            State(state.clone()),
            Some(Extension(config.clone())),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            operator.clone(),
        );
        let Json(coverage) = crate::route_guard_app::serving(
            &state.access,
            axum::http::Method::GET,
            "/connector-coverage",
            call,
        )
        .await
        .map_err(|(status, _)| status)
        .unwrap();
        serde_json::to_value(coverage).unwrap()["connectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|connector| connector["provider"] == "google_cloud")
            .unwrap()
            .clone()
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn connector_coverage_counts_a_google_cloud_test_only_when_every_configured_project_was_read_whole()
     {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let reading = |projects: &[&str]| {
            Arc::new(Config {
                workspace: workspace.clone(),
                scope: Scope::Projects(projects.iter().map(|id| (*id).into()).collect()),
                credentials: Credentials::KeyFile("/nonexistent/open-compliance-gcp.json".into()),
                parameters: full_parameters(),
            })
        };

        // The first project reads whole; Google returns nothing for the second, so every test
        // of it is insufficient evidence.
        let both = reading(&[PROJECT, "northwind-retired-9"]);
        run::collect_and_record(&pool, &both, &compliant_now(), None)
            .await
            .unwrap();
        let seen = google_cloud_coverage(&state, &both, &operator).await;
        let tests = seen["tests"].as_array().unwrap();
        assert_eq!(tests.len(), crate::google_cloud::rules::RULES.len());
        for test in tests {
            assert_eq!(test["covers"], false, "{test}");
            assert!(test["lastCompleteRunAt"].is_string(), "{test}");
            assert!(
                !test["partialReasons"].as_array().unwrap().is_empty(),
                "{test}"
            );
        }

        // Once the unreadable project leaves the configuration it no longer holds the count
        // back, and the first project's complete results count.
        let seen = google_cloud_coverage(&state, &reading(&[PROJECT]), &operator).await;
        for test in seen["tests"].as_array().unwrap() {
            assert_eq!(test["covers"], true, "{test}");
            assert_eq!(test["partialReasons"], serde_json::json!([]), "{test}");
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn connector_coverage_does_not_count_a_google_cloud_test_for_a_project_no_run_has_read() {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let reading = |projects: &[&str]| {
            Arc::new(Config {
                workspace: workspace.clone(),
                scope: Scope::Projects(projects.iter().map(|id| (*id).into()).collect()),
                credentials: Credentials::KeyFile("/nonexistent/open-compliance-gcp.json".into()),
                parameters: full_parameters(),
            })
        };
        let first = reading(&[PROJECT]);
        run::collect_and_record(&pool, &first, &compliant_now(), None)
            .await
            .unwrap();
        let seen = google_cloud_coverage(&state, &first, &operator).await;
        for test in seen["tests"].as_array().unwrap() {
            assert_eq!(test["covers"], true, "{test}");
        }

        // A second project joins the configuration before any run reads it: the first project's
        // results do not stand for it.
        let both = reading(&[PROJECT, "northwind-new-10"]);
        let seen = google_cloud_coverage(&state, &both, &operator).await;
        for test in seen["tests"].as_array().unwrap() {
            assert_eq!(test["covers"], false, "{test}");
            assert_eq!(test["partialReasons"], serde_json::json!([]), "{test}");
            assert!(test["lastCompleteRunAt"].is_string(), "{test}");
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn connector_coverage_counts_no_google_cloud_test_while_the_latest_organization_walk_was_incomplete()
     {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let config = organization_config(&workspace);
        let counts = |view: &serde_json::Value| -> Vec<bool> {
            view["tests"]
                .as_array()
                .unwrap()
                .iter()
                .map(|test| test["covers"].as_bool().unwrap())
                .collect()
        };

        // A walk that listed every project, and a run that read the project whole.
        let mut readable = compliant_now();
        organization(&mut readable);
        let summary = run::collect_and_record(&pool, &config, &readable, None)
            .await
            .unwrap();
        assert!(summary.complete());
        finished_run(&pool, &config, &summary).await;
        let seen = google_cloud_coverage(&state, &config, &operator).await;
        assert_eq!(counts(&seen).len(), crate::google_cloud::rules::RULES.len());
        assert!(counts(&seen).iter().all(|covers| *covers));

        // The next walk could not list a folder, so the organization's projects are not all
        // known, though the project it did find read whole: nothing counts until a walk lists
        // every project.
        let mut folder_refused = compliant_now();
        organization(&mut folder_refused);
        folder_refused.set(
            format!("{RM}/folders?parent=folders/77"),
            Err(SourceError::PermissionDenied),
        );
        let summary = run::collect_and_record(&pool, &config, &folder_refused, None)
            .await
            .unwrap();
        assert!(!summary.complete());
        assert_eq!(summary.listed, None);
        finished_run(&pool, &config, &summary).await;
        let seen = google_cloud_coverage(&state, &config, &operator).await;
        assert!(counts(&seen).iter().all(|covers| !*covers), "{seen}");

        // A walk that lists every project counts again.
        let summary = run::collect_and_record(&pool, &config, &readable, None)
            .await
            .unwrap();
        finished_run(&pool, &config, &summary).await;
        let seen = google_cloud_coverage(&state, &config, &operator).await;
        assert!(counts(&seen).iter().all(|covers| *covers), "{seen}");
    }

    const NEW_PROJECT: &str = "northwind-new-10";

    /// An organization walk that could not list the subfolders of folder 77, so it did not list
    /// every project, and found `NEW_PROJECT` in the organization's root, which the service
    /// account cannot read.
    fn incomplete_walk_that_finds_an_unreadable_project() -> Recorded {
        let mut walk = compliant_now();
        organization(&mut walk);
        walk.set(
            format!("{RM}/folders?parent=folders/77"),
            Err(SourceError::PermissionDenied),
        );
        walk.set(
            format!("{RM}/projects?parent=organizations/1234"),
            Ok(json!({ "projects": [{
                "projectId": NEW_PROJECT, "displayName": "Northwind new", "state": "ACTIVE"
            }] })),
        );
        unreadable(&mut walk, NEW_PROJECT);
        walk
    }

    /// While the walk is incomplete no test counts, and the tests still show what the recorded
    /// projects last read: the project that read whole, and the reason the one that could not.
    fn assert_held_back_by_the_unreadable_project(seen: &serde_json::Value) {
        let tests = seen["tests"].as_array().unwrap();
        assert_eq!(tests.len(), crate::google_cloud::rules::RULES.len());
        for test in tests {
            assert_eq!(test["covers"], false, "{test}");
            assert!(test["lastCompleteRunAt"].is_string(), "{test}");
            assert_eq!(
                test["partialReasons"],
                json!(["missing_permission"]),
                "{test}"
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn an_incomplete_organization_walk_after_a_complete_one_keeps_what_the_tests_last_read() {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let config = organization_config(&workspace);

        // A walk that listed every project, and a run that read the project whole.
        let mut readable = compliant_now();
        organization(&mut readable);
        let summary = run::collect_and_record(&pool, &config, &readable, None)
            .await
            .unwrap();
        assert!(summary.complete());
        finished_run(&pool, &config, &summary).await;
        let seen = google_cloud_coverage(&state, &config, &operator).await;
        for test in seen["tests"].as_array().unwrap() {
            assert_eq!(test["covers"], true, "{test}");
            assert_eq!(test["partialReasons"], json!([]), "{test}");
        }

        // The next walk could not list every folder and found a project it cannot read.
        let summary = run::collect_and_record(
            &pool,
            &config,
            &incomplete_walk_that_finds_an_unreadable_project(),
            None,
        )
        .await
        .unwrap();
        assert!(!summary.complete());
        assert_eq!(summary.listed, None);
        finished_run(&pool, &config, &summary).await;
        let seen = google_cloud_coverage(&state, &config, &operator).await;
        assert_held_back_by_the_unreadable_project(&seen);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn an_organization_walk_that_was_incomplete_from_the_start_keeps_what_the_tests_last_read()
     {
        let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let config = organization_config(&workspace);

        // The first walk of the workspace is incomplete. Until a run ends, no finished run
        // names the organization's projects.
        let summary = run::collect_and_record(
            &pool,
            &config,
            &incomplete_walk_that_finds_an_unreadable_project(),
            None,
        )
        .await
        .unwrap();
        assert!(!summary.complete());
        assert_eq!(summary.listed, None);
        let seen = google_cloud_coverage(&state, &config, &operator).await;
        assert_held_back_by_the_unreadable_project(&seen);

        // The run ends with no listing of the organization, and the tests read the same.
        finished_run(&pool, &config, &summary).await;
        let seen = google_cloud_coverage(&state, &config, &operator).await;
        assert_held_back_by_the_unreadable_project(&seen);
    }
}
