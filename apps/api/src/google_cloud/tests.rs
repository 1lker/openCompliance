//! Contract tests on hand-written Google responses: pass, fail and insufficient evidence for
//! every test, paging, permission and API-disabled cases. No test calls Google.

use std::{
    collections::{BTreeSet, HashMap},
    sync::Mutex,
};

use chrono::{Duration, TimeZone, Utc};
use serde_json::{Value, json};

use super::{
    Parameters, Scope,
    collect::{self, AncestorPolicies, Project},
    routes::{verified_health, verify_with, verify_with_parameters},
    rules::{self, EssentialEightSettings, RULES},
    source::{Fetch, Request, SourceError, TokenScope, list_all},
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, RuleIdentity,
        health::{HealthChange, HealthState},
    },
};

mod inventory;

const PROJECT: &str = "northwind-prod-421";
const PROJECT_NUMBER: &str = "415104041262";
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
const CLOUD_FUNCTIONS_V1: &str = "https://cloudfunctions.googleapis.com/v1";
const CLOUD_RUN_V1: &str = "https://run.googleapis.com/v1";
const CLOUD_RUN_V2: &str = "https://run.googleapis.com/v2";
const CLOUD_KMS: &str = "https://cloudkms.googleapis.com/v1";
const BIGQUERY: &str = "https://bigquery.googleapis.com/bigquery/v2";
const APP_ENGINE: &str = "https://appengine.googleapis.com/v1";
const CONTAINER: &str = "https://container.googleapis.com/v1";
const ESSENTIAL_CONTACTS: &str = "https://essentialcontacts.googleapis.com/v1";
const MONITORING: &str = "https://monitoring.googleapis.com/v3";
const SECURITY_CENTER_MANAGEMENT: &str = "https://securitycentermanagement.googleapis.com/v1";
const SCC_VULNERABILITY_FILTER_QUERY: &str = "filter=state%3D%22ACTIVE%22%20AND%20NOT%20mute%3D%22MUTED%22%20AND%20findingClass%3D%22VULNERABILITY%22";
const SCC_THREAT_FILTER_QUERY: &str = "filter=state%3D%22ACTIVE%22%20AND%20NOT%20mute%3D%22MUTED%22%20AND%20findingClass%3D%22THREAT%22";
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

    fn response_for(
        &self,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<Value, SourceError> {
        match method {
            "POST" => body
                .and_then(|json| json["resourceNames"].as_array())
                .and_then(|names| names.first())
                .and_then(Value::as_str)
                .and_then(|resource| {
                    self.post_by_resource
                        .get(&(url.to_owned(), resource.to_owned()))
                })
                .or_else(|| self.responses.get(url))
                .cloned()
                .unwrap_or(Err(SourceError::NotFound)),
            _ => self
                .responses
                .get(url)
                .cloned()
                .unwrap_or(Err(SourceError::NotFound)),
        }
    }
}

impl Fetch for Recorded {
    async fn fetch(&self, request: Request) -> Result<Value, SourceError> {
        let response = match &request {
            Request::Read { url, body, .. } => self.response_for("POST", url, Some(body)),
            Request::Get { url, .. } => self.response_for("GET", url, None),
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

fn full_e8_settings() -> EssentialEightSettings {
    EssentialEightSettings::defaults()
        .with_approved_backup_admins(&["group:backup-admins@northwind.example"])
        .with_app_control_policy_assignment_ids(&["e8-app-control"])
        .with_plan_min_backup_retention_days(30)
        .with_max_backup_age_hours(24)
        .with_restore_test_interval_days(90)
        .with_vault_min_backup_retention_days(30)
        .with_require_backup_vault_cmek(true)
        .with_allowed_backup_vault_locations(&[LOCATION])
        .with_app_control_log_window_hours(24)
        .with_backup_buckets(&["northwind-invoices"])
        .with_bucket_min_backup_retention_days(30)
        .with_triage_min_severity("low")
        .with_critical_triage_sla_hours(4)
        .with_high_triage_sla_hours(24)
        .with_medium_triage_sla_hours(72)
        .with_low_triage_sla_hours(168)
        .with_siem_sink_destinations(&[
            "logging.googleapis.com/projects/northwind-siem/locations/global/buckets/security",
        ])
        .with_log_alert_policies(&["Suspicious sudo"])
        .with_log_buckets(&["_Default"])
        .with_min_log_retention_days(30)
        .with_approved_log_admins(&["group:log-admins@northwind.example"])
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
        Ok(json!({
            "name": format!("projects/{PROJECT_NUMBER}"),
            "projectId": PROJECT,
            "displayName": "Northwind production"
        })),
    );
    source.set(
        url("policy"),
        Ok(json!({
            "bindings": [
                { "role": "roles/iam.securityReviewer", "members": ["serviceAccount:oc-reader@northwind-ops.iam.gserviceaccount.com"] },
                { "role": "roles/storage.admin", "members": ["user:priya.shah@northwind.example"] },
                { "role": "roles/backupdr.admin", "members": [
                    "group:backup-admins@northwind.example",
                    "serviceAccount:service-123456789@gcp-sa-backupdr.iam.gserviceaccount.com"
                ] }
            ],
            "auditConfigs": [
                {
                    "service": "allServices",
                    "auditLogConfigs": [
                        { "logType": "ADMIN_READ" },
                        { "logType": "DATA_READ" },
                        { "logType": "DATA_WRITE" }
                    ]
                }
            ]
        })),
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
        Ok(json!({ "items": [{
            "name": "orders",
            "settings": {
                "ipConfiguration": {
                    "ipv4Enabled": true,
                    "sslMode": "ENCRYPTED_ONLY",
                    "authorizedNetworks": [{ "value": "203.0.113.10/32" }]
                },
                "backupConfiguration": {
                    "enabled": true,
                    "startTime": "03:00",
                    "backupRetentionSettings": {
                        "retentionUnit": "COUNT",
                        "retainedBackups": 7
                    }
                }
            }
        }] })),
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
    source.set(
        format!(
            "{ESSENTIAL_CONTACTS}/projects/{PROJECT_NUMBER}/contacts:compute?notificationCategories=ALL"
        ),
        Ok(json!({ "contacts": [{
            "name": "organizations/1234/contacts/7",
            "email": "security@northwind.example",
            "notificationCategorySubscriptions": ["SECURITY", "TECHNICAL"],
            "languageTag": "en",
            "validationState": "VALID",
            "validateTime": past_lock
        }] })),
    );
    source.set(
        format!(
            "{SECURITY_CENTER_MANAGEMENT}/projects/{PROJECT}/locations/global/securityCenterServices"
        ),
        Ok(json!({ "securityCenterServices": [
            {
                "name": format!("projects/{PROJECT_NUMBER}/locations/global/securityCenterServices/event-threat-detection"),
                "intendedEnablementState": "INHERITED",
                "effectiveEnablementState": "ENABLED"
            },
            {
                "name": format!("projects/{PROJECT_NUMBER}/locations/global/securityCenterServices/vm-threat-detection"),
                "intendedEnablementState": "ENABLED",
                "effectiveEnablementState": "ENABLED"
            }
        ] })),
    );
    source.set(
        format!("{LOGGING}/projects/{PROJECT}/sinks"),
        Ok(json!({ "sinks": [{
            "name": "central-siem",
            "destination": "logging.googleapis.com/projects/northwind-siem/locations/global/buckets/security",
            "disabled": false
        }] })),
    );
    source.set(
        format!("{LOGGING}/projects/{PROJECT}/locations/-/buckets"),
        Ok(json!({ "buckets": [{
            "name": format!("projects/{PROJECT}/locations/global/buckets/_Default"),
            "lifecycleState": "ACTIVE",
            "locked": true,
            "retentionDays": 400
        }] })),
    );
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
    let fn_name = format!("projects/{PROJECT}/locations/{LOCATION}/functions/invoice-fn");
    let fn_backing_svc = format!("projects/{PROJECT}/locations/{LOCATION}/services/invoice-fn");
    let api_svc = format!("projects/{PROJECT}/locations/{LOCATION}/services/api-svc");
    source.set(
        format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
        Ok(json!({ "functions": [{
            "name": fn_name,
            "state": "ACTIVE",
            "environment": "GEN_2",
            "buildConfig": { "runtime": "python312" },
            "serviceConfig": {
                "service": fn_backing_svc,
                "ingressSettings": "ALLOW_INTERNAL_ONLY"
            }
        }] })),
    );
    source.set(
        format!("{CLOUD_FUNCTIONS_V1}/projects/{PROJECT}/locations/-/functions"),
        Ok(json!({ "functions": [] })),
    );
    source.set(
        format!("{CLOUD_FUNCTIONS}/{fn_name}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({ "etag": "fn-etag-1", "bindings": [] })),
    );
    source.set(
        format!("{CLOUD_RUN_V1}/projects/{PROJECT}/locations"),
        Ok(json!({ "locations": [{ "locationId": LOCATION }] })),
    );
    source.set(
        format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/{LOCATION}/services"),
        Ok(json!({ "services": [
            {
                "name": api_svc,
                "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
                "invokerIamDisabled": false,
                "iapEnabled": false,
                "defaultUriDisabled": false
            },
            {
                "name": fn_backing_svc,
                "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
                "invokerIamDisabled": false,
                "iapEnabled": false,
                "defaultUriDisabled": false
            }
        ] })),
    );
    source.set(
        format!("{CLOUD_RUN_V2}/{api_svc}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({
            "etag": "run-etag-1",
            "bindings": [{
                "role": "roles/run.invoker",
                "members": ["serviceAccount:caller@northwind-prod-421.iam.gserviceaccount.com"]
            }]
        })),
    );
    source.set(
        format!("{CLOUD_RUN_V2}/{fn_backing_svc}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({
            "etag": "run-etag-2",
            "bindings": [{
                "role": "roles/run.invoker",
                "members": ["serviceAccount:caller@northwind-prod-421.iam.gserviceaccount.com"]
            }]
        })),
    );
    let key_ring = format!("projects/{PROJECT}/locations/{LOCATION}/keyRings/prod-ring");
    let crypto_key = format!("{key_ring}/cryptoKeys/prod-key");
    source.set(
        format!("{CLOUD_KMS}/projects/{PROJECT}/locations"),
        Ok(json!({ "locations": [{ "locationId": LOCATION }] })),
    );
    source.set(
        format!("{CLOUD_KMS}/projects/{PROJECT}/locations/{LOCATION}/keyRings"),
        Ok(json!({ "keyRings": [{ "name": key_ring }] })),
    );
    source.set(
        format!("{CLOUD_KMS}/{key_ring}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({
            "etag": "kr-etag-1",
            "bindings": [{
                "role": "roles/cloudkms.cryptoKeyEncrypterDecrypter",
                "members": ["serviceAccount:app@northwind-prod-421.iam.gserviceaccount.com"]
            }]
        })),
    );
    source.set(
        format!("{CLOUD_KMS}/{key_ring}/cryptoKeys"),
        Ok(json!({ "cryptoKeys": [{ "name": crypto_key }] })),
    );
    source.set(
        format!("{CLOUD_KMS}/{crypto_key}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({
            "etag": "ck-etag-1",
            "bindings": [{
                "role": "roles/cloudkms.cryptoKeyEncrypterDecrypter",
                "members": ["serviceAccount:app@northwind-prod-421.iam.gserviceaccount.com"]
            }]
        })),
    );
    source.set(
        format!("{BIGQUERY}/projects/{PROJECT}/datasets?all=true"),
        Ok(json!({ "datasets": [{
            "datasetReference": { "projectId": PROJECT, "datasetId": "analytics" }
        }] })),
    );
    source.set(
        format!("{RM}/projects/{PROJECT}:testIamPermissions"),
        Ok(json!({ "permissions": ["bigquery.datasets.get"] })),
    );
    source.set(
        format!("{BIGQUERY}/projects/{PROJECT}/datasets/analytics?accessPolicyVersion=3"),
        Ok(json!({
            "datasetReference": { "projectId": PROJECT, "datasetId": "analytics" },
            "access": [{ "role": "OWNER", "specialGroup": "projectOwners" }]
        })),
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
            "currentMasterVersion": "1.35.2-gke.1100",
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
        number: None,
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
        Ok(json!({ "projects": [{
            "name": format!("projects/{PROJECT_NUMBER}"),
            "projectId": PROJECT,
            "displayName": "Northwind production",
            "state": "ACTIVE"
        }] })),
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
    // Neither the organization nor the folder routes logs anywhere of its own.
    source.set(format!("{LOGGING}/organizations/1234/sinks"), Ok(json!({})));
    source.set(format!("{LOGGING}/folders/77/sinks"), Ok(json!({})));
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
        format!(
            "{SECURITY_CENTER}/projects/{id}/sources/-/locations/-/findings?{SCC_THREAT_FILTER_QUERY}"
        ),
        format!("{LOGGING}/projects/{id}/sinks"),
        format!("{MONITORING}/projects/{id}/alertPolicies"),
        format!("{LOGGING}/projects/{id}/locations/-/buckets"),
        format!("{CLOUD_FUNCTIONS}/projects/{id}/locations/-/functions"),
        format!("{CLOUD_FUNCTIONS_V1}/projects/{id}/locations/-/functions"),
        format!("{CLOUD_RUN_V1}/projects/{id}/locations"),
        format!("{CLOUD_KMS}/projects/{id}/locations"),
        format!("{BIGQUERY}/projects/{id}/datasets?all=true"),
        format!("{APP_ENGINE}/apps/{id}/services"),
        format!("{CONTAINER}/projects/{id}/locations/-/clusters"),
        format!(
            "{SECURITY_CENTER_MANAGEMENT}/projects/{id}/locations/global/securityCenterServices"
        ),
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
        None,
        now(),
    )
    .await;
    rules::results(&snapshot, &Parameters::default(), now(), now())
}

async fn run_with_e8(
    source: &Recorded,
    parameters: &Parameters,
    e8_settings: &EssentialEightSettings,
) -> Vec<CheckResult> {
    let snapshot = collect::snapshot(
        source,
        project(),
        &mut AncestorPolicies::default(),
        e8_settings.app_control_log_window_hours(),
        now(),
    )
    .await;
    rules::results_with_settings(&snapshot, parameters, e8_settings, now(), now())
}

async fn run(source: &Recorded, parameters: &Parameters) -> Vec<CheckResult> {
    run_with_e8(source, parameters, &EssentialEightSettings::defaults()).await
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
    let results = run_with_e8(&compliant(), &Parameters::default(), &full_e8_settings()).await;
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
    // Under default (unset) Essential Eight test settings, the 11 non-EOL parameterized rules read
    // insufficient evidence rather than inventing defaults, while the 2 EOL rules evaluate against
    // the shipped lifecycle catalog by default.
    let defaults = run(&compliant(), &Parameters::default()).await;
    for rule in [
        rules::BACKUPDR_VAULT_IAM_CONTROLS,
        rules::OSCONFIG_APP_CONTROL_POLICIES,
        rules::BACKUPDR_PLAN_COVERAGE_AND_JOBS,
        rules::BACKUPDR_RESTORE_OPERATIONS,
        rules::BACKUPDR_VAULT_IMMUTABILITY_LOCK,
        rules::BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
        rules::CLOUD_LOGGING_APP_CONTROL_EVENTS,
        rules::STORAGE_BUCKET_LOCK_IMMUTABILITY,
        rules::SCC_THREAT_FINDINGS_TRIAGED,
        rules::LOGGING_SINKS_AND_ALERTS,
        rules::LOGGING_BUCKET_AND_SINK_IMMUTABILITY,
    ] {
        assert_eq!(
            outcome_of(&defaults, rule).0,
            Outcome::InsufficientEvidence,
            "{} must read insufficient_evidence with unset default settings",
            rule.id
        );
    }
    for rule in [
        rules::VM_OS_VERSION_AND_EOL,
        rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    ] {
        assert!(
            passed(&defaults, rule),
            "{} must pass via the shipped lifecycle catalog when overrides are unset",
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
async fn the_organization_walk_rejects_malformed_names_and_breaks_folder_cycles() {
    // PO Decision 4: malformed folder names and invalid project IDs fail closed without ever
    // being interpolated into follow-up URLs.
    let mut malformed = Recorded::default();
    malformed.set(
        format!("{RM}/projects?parent=organizations/1234"),
        Ok(json!({ "projects": [
            { "projectId": PROJECT, "displayName": "Northwind production", "state": "ACTIVE" },
            { "projectId": "../evil-project", "state": "ACTIVE" },
            { "projectId": "bad?query=1", "state": "ACTIVE" }
        ] })),
    );
    malformed.set(
        format!("{RM}/folders?parent=organizations/1234"),
        Ok(json!({ "folders": [
            { "name": "folders/77", "state": "ACTIVE" },
            { "name": "folders/../organizations/999", "state": "ACTIVE" },
            { "name": "folders/77&extra=1", "state": "ACTIVE" },
            { "name": "organizations/999", "state": "ACTIVE" },
            { "name": "folders/bad", "state": "ACTIVE" }
        ] })),
    );
    malformed.set(
        format!("{RM}/projects?parent=folders/77"),
        Ok(json!({ "projects": [
            { "projectId": "northwind-ops-1", "displayName": "Ops", "state": "ACTIVE" }
        ] })),
    );
    malformed.set(format!("{RM}/folders?parent=folders/77"), Ok(json!({})));

    let listed = collect::projects(&malformed, &Scope::Organization("1234".into())).await;
    assert!(
        listed.gaps.contains(&SourceError::Unavailable),
        "malformed folder names and project IDs must record a gap: {listed:?}"
    );
    let ids: Vec<&str> = listed.projects.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, vec!["northwind-ops-1", PROJECT]);
    let sent = malformed.sent();
    for bad in [
        "../",
        "organizations/999",
        "extra=1",
        "folders/bad",
        "evil-project",
        "bad?query=1",
    ] {
        assert!(
            !sent.iter().any(|req| req.url().contains(bad)),
            "org walk must never interpolate untrusted segment {bad}: {sent:?}"
        );
    }

    // PO Decision 4: a folder cycle (folders/77 -> folders/88 -> folders/77) and self-loop
    // terminate cleanly, query each folder once, and record a gap rather than looping.
    let mut cyclic = Recorded::default();
    cyclic.set(
        format!("{RM}/projects?parent=organizations/1234"),
        Ok(json!({})),
    );
    cyclic.set(
        format!("{RM}/folders?parent=organizations/1234"),
        Ok(json!({ "folders": [{ "name": "folders/77", "state": "ACTIVE" }] })),
    );
    cyclic.set(
        format!("{RM}/projects?parent=folders/77"),
        Ok(json!({ "projects": [{ "projectId": PROJECT, "state": "ACTIVE" }] })),
    );
    cyclic.set(
        format!("{RM}/folders?parent=folders/77"),
        Ok(json!({ "folders": [{ "name": "folders/88", "state": "ACTIVE" }] })),
    );
    cyclic.set(format!("{RM}/projects?parent=folders/88"), Ok(json!({})));
    cyclic.set(
        format!("{RM}/folders?parent=folders/88"),
        Ok(json!({ "folders": [
            { "name": "folders/77", "state": "ACTIVE" },
            { "name": "folders/88", "state": "ACTIVE" }
        ] })),
    );

    let cyclic_listed = collect::projects(&cyclic, &Scope::Organization("1234".into())).await;
    assert!(
        cyclic_listed.gaps.contains(&SourceError::Unavailable),
        "folder cycle must record a gap and fail closed: {cyclic_listed:?}"
    );
    let cyclic_ids: Vec<&str> = cyclic_listed
        .projects
        .iter()
        .map(|p| p.id.as_str())
        .collect();
    assert_eq!(cyclic_ids, vec![PROJECT]);
    for folder in ["folders/77", "folders/88"] {
        let count = cyclic
            .sent()
            .iter()
            .filter(|req| req.url() == format!("{RM}/folders?parent={folder}"))
            .count();
        assert_eq!(count, 1, "folder {folder} must be visited at most once");
    }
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
        collect::snapshot(&source, project, &mut ancestors, None, now()).await;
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
        let snapshot = collect::snapshot(&source, project, &mut ancestors, None, now()).await;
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
        // Verified against https://docs.cloud.google.com/iam/docs/roles-permissions/iam
        // (`run.services.get` is intentionally absent and unused by the connector).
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
            "run.locations.list",
            "run.services.list",
            "run.services.getIamPolicy",
            "cloudfunctions.functions.list",
            "cloudfunctions.functions.getIamPolicy",
            "cloudkms.locations.list",
            "cloudkms.keyRings.list",
            "cloudkms.cryptoKeys.list",
            "cloudkms.keyRings.getIamPolicy",
            "cloudkms.cryptoKeys.getIamPolicy",
            "essentialcontacts.contacts.list",
            "securitycentermanagement.securityCenterServices.list",
            "compute.instances.list",
            "monitoring.alertPolicies.list",
            "logging.buckets.list",
        ],
        "roles/osconfig.viewer" => &[
            "osconfig.vulnerabilityReports.list",
            "osconfig.inventories.list",
            "osconfig.osPolicyAssignments.list",
            "osconfig.osPolicyAssignmentReports.list",
        ],
        "roles/securitycenter.findingsViewer" => &["securitycenter.findings.list"],
        "roles/serviceusage.serviceUsageViewer" => &["serviceusage.services.list"],
        // Verified against https://docs.cloud.google.com/iam/docs/roles-permissions/cloudfunctions
        "roles/cloudfunctions.viewer" => &[
            "cloudfunctions.functions.list",
            "cloudfunctions.functions.getIamPolicy",
        ],
        "roles/appengine.appViewer" => &["appengine.services.list", "appengine.versions.list"],
        "roles/container.clusterViewer" => &["container.clusters.list"],
        "roles/bigquery.metadataViewer" => {
            &["bigquery.datasets.get", "resourcemanager.projects.list"]
        }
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
    let opt_in_e8 = EssentialEightSettings::defaults().with_app_control_log_window_hours(24);
    let opt_in_fetch = DefaultRoleIamFetch {
        inner: compliant(),
        granted: granted.clone(),
    };
    let (opt_in_projects, opt_in_complete) =
        verify_with_parameters(&opt_in_fetch, &project_scope, &opt_in_e8).await;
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
    let denied_results = run_with_e8(
        &log_entries_denied,
        &Parameters::default(),
        &full_e8_settings(),
    )
    .await;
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
            rule.permissions.iter().all(|permission| {
                permission.ends_with(".list")
                    || permission.ends_with(".getIamPolicy")
                    || permission.ends_with(".get")
            }),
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
fn host_identity_is_an_explicit_setting_choice_in_google_cloud() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let load = |pairs: &[(&str, &str)]| {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        super::Config::from_settings(&policy, true, |key| map.get(key).cloned())
    };
    assert!(load(&[("USE_HOST_IDENTITY", "false")]).unwrap().is_none());
    assert!(load(&[("USE_HOST_IDENTITY", "maybe")]).is_err());
    assert!(
        load(&[
            ("WORKSPACE", "northwind"),
            ("PROJECTS", "northwind-prod-421")
        ])
        .is_err()
    );

    let direct = load(&[
        ("WORKSPACE", "northwind"),
        ("PROJECTS", "northwind-prod-421"),
        ("USE_HOST_IDENTITY", "true"),
    ])
    .unwrap()
    .unwrap();
    assert_eq!(direct.credentials, super::auth::Credentials::HostIdentity);

    let host_impersonate = load(&[
        ("WORKSPACE", "northwind"),
        ("PROJECTS", "northwind-prod-421"),
        (
            "SERVICE_ACCOUNT",
            "oc-reader@northwind-ops.iam.gserviceaccount.com",
        ),
        ("USE_HOST_IDENTITY", "1"),
    ])
    .unwrap()
    .unwrap();
    assert_eq!(
        host_impersonate.credentials,
        super::auth::Credentials::HostImpersonate {
            service_account: "oc-reader@northwind-ops.iam.gserviceaccount.com".to_owned()
        }
    );

    assert!(
        load(&[
            ("WORKSPACE", "northwind"),
            ("PROJECTS", "northwind-prod-421"),
            ("CREDENTIALS_FILE", "/run/secrets/gcp.json"),
            ("USE_HOST_IDENTITY", "true"),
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

#[tokio::test]
async fn critical_audit_logs_data_access_pass_fail_exempted_union_and_gaps() {
    // Pass when the project policy covers all three default log types for allServices.
    assert!(passed(
        &run(&compliant(), &Parameters::default()).await,
        rules::AUDIT_LOGS_DATA_ACCESS
    ));

    // Pass when coverage comes from the union of organization + folder + project in org scope.
    let mut union_source = compliant();
    organization(&mut union_source);
    union_source.set(url("policy"), Ok(json!({ "bindings": [] })));
    union_source.set(
        format!("{RM}/organizations/1234:getIamPolicy"),
        Ok(json!({
            "bindings": [],
            "auditConfigs": [{
                "service": "allServices",
                "auditLogConfigs": [
                    { "logType": "ADMIN_READ" },
                    { "logType": "DATA_READ" }
                ]
            }]
        })),
    );
    union_source.set(
        format!("{RM}/folders/77:getIamPolicy"),
        Ok(json!({
            "bindings": [],
            "auditConfigs": [{
                "service": "allServices",
                "auditLogConfigs": [{ "logType": "DATA_WRITE" }]
            }]
        })),
    );
    let listed = collect::projects(&union_source, &Scope::Organization("1234".into())).await;
    let union_results = read_project(&union_source, &listed.projects[0]).await;
    assert!(passed(&union_results, rules::AUDIT_LOGS_DATA_ACCESS));

    // Fail when a required log type (DATA_WRITE) is missing with complete coverage.
    let mut missing_write = compliant();
    missing_write.set(
        url("policy"),
        Ok(json!({
            "bindings": [],
            "auditConfigs": [{
                "service": "allServices",
                "auditLogConfigs": [
                    { "logType": "ADMIN_READ" },
                    { "logType": "DATA_READ" }
                ]
            }]
        })),
    );
    assert!(failed(
        &run(&missing_write, &Parameters::default()).await,
        rules::AUDIT_LOGS_DATA_ACCESS
    ));
    let only_read_types = Parameters {
        required_audit_log_types: vec!["ADMIN_READ".into(), "DATA_READ".into()],
        ..Parameters::default()
    };
    assert!(passed(
        &run(&missing_write, &only_read_types).await,
        rules::AUDIT_LOGS_DATA_ACCESS
    ));

    // Fail when any entry lists exemptedMembers on a specific service, even if allServices passes.
    let mut service_exempt = compliant();
    service_exempt.set(
        url("policy"),
        Ok(json!({
            "bindings": [],
            "auditConfigs": [
                {
                    "service": "allServices",
                    "auditLogConfigs": [
                        { "logType": "ADMIN_READ" },
                        { "logType": "DATA_READ" },
                        { "logType": "DATA_WRITE" }
                    ]
                },
                {
                    "service": "storage.googleapis.com",
                    "auditLogConfigs": [{
                        "logType": "DATA_READ",
                        "exemptedMembers": ["user:exempt@northwind.example"]
                    }]
                }
            ]
        })),
    );
    assert!(failed(
        &run(&service_exempt, &Parameters::default()).await,
        rules::AUDIT_LOGS_DATA_ACCESS
    ));

    // Fail when an ancestor folder lists exemptedMembers.
    let mut folder_exempt = compliant();
    organization(&mut folder_exempt);
    folder_exempt.set(
        format!("{RM}/folders/77:getIamPolicy"),
        Ok(json!({
            "bindings": [],
            "auditConfigs": [{
                "service": "allServices",
                "auditLogConfigs": [{
                    "logType": "DATA_READ",
                    "exemptedMembers": [format!("serviceAccount:{ACCOUNT}")]
                }]
            }]
        })),
    );
    let listed = collect::projects(&folder_exempt, &Scope::Organization("1234".into())).await;
    let exempt_results = read_project(&folder_exempt, &listed.projects[0]).await;
    assert!(failed(&exempt_results, rules::AUDIT_LOGS_DATA_ACCESS));
    assert!(
        observed(&exempt_results, rules::AUDIT_LOGS_DATA_ACCESS)
            .iter()
            .any(|(_, detail)| detail.contains("folders/77"))
    );

    // Insufficient evidence when an ancestor folder policy cannot be read, naming the resource.
    for (error, reason) in [
        (
            SourceError::PermissionDenied,
            CoverageReason::MissingPermission,
        ),
        (SourceError::ApiDisabled, CoverageReason::SourceUnavailable),
        (SourceError::RateLimited, CoverageReason::RateLimit),
    ] {
        let mut gap_source = compliant();
        organization(&mut gap_source);
        gap_source.set(url("policy"), Ok(json!({ "bindings": [] })));
        gap_source.set(format!("{RM}/folders/77:getIamPolicy"), Err(error));
        let listed = collect::projects(&gap_source, &Scope::Organization("1234".into())).await;
        let gap_results = read_project(&gap_source, &listed.projects[0]).await;
        assert!(insufficient(
            &gap_results,
            rules::AUDIT_LOGS_DATA_ACCESS,
            reason
        ));
        assert!(
            observed(&gap_results, rules::AUDIT_LOGS_DATA_ACCESS)
                .iter()
                .any(|(_, detail)| detail.contains("folders/77"))
        );
    }

    // Insufficient evidence when the project policy itself cannot be read, naming the project.
    let mut unreadable_project = compliant();
    unreadable_project.set(url("policy"), Err(SourceError::PermissionDenied));
    let unreadable_results = run(&unreadable_project, &Parameters::default()).await;
    assert!(insufficient(
        &unreadable_results,
        rules::AUDIT_LOGS_DATA_ACCESS,
        CoverageReason::MissingPermission
    ));
    assert!(
        observed(&unreadable_results, rules::AUDIT_LOGS_DATA_ACCESS)
            .iter()
            .any(|(_, detail)| detail.contains(&format!("projects/{PROJECT}")))
    );

    // Unread project policy still inspects inherited policies: an observed ancestor exemption
    // fails with Partial coverage, keeps ancestor auditConfigs in evidence, and names both.
    let mut unread_proj_org_exempt = compliant();
    organization(&mut unread_proj_org_exempt);
    unread_proj_org_exempt.set(url("policy"), Err(SourceError::PermissionDenied));
    unread_proj_org_exempt.set(
        format!("{RM}/organizations/1234:getIamPolicy"),
        Ok(json!({
            "bindings": [],
            "auditConfigs": [{
                "service": "allServices",
                "auditLogConfigs": [{
                    "logType": "DATA_READ",
                    "exemptedMembers": ["user:exempt@northwind.example"]
                }]
            }]
        })),
    );
    let listed =
        collect::projects(&unread_proj_org_exempt, &Scope::Organization("1234".into())).await;
    let partial_fail = read_project(&unread_proj_org_exempt, &listed.projects[0]).await;
    let (outcome, coverage, reasons) = outcome_of(&partial_fail, rules::AUDIT_LOGS_DATA_ACCESS);
    assert_eq!(outcome, Outcome::Failed);
    assert_eq!(coverage, CoverageState::Partial);
    assert_eq!(reasons, vec![CoverageReason::MissingPermission]);
    let partial_fail_obs = observed(&partial_fail, rules::AUDIT_LOGS_DATA_ACCESS);
    assert!(
        partial_fail_obs
            .iter()
            .any(|(_, detail)| detail.contains(&format!("projects/{PROJECT}")))
    );
    assert!(partial_fail_obs.iter().any(|(_, detail)| {
        detail.contains("organizations/1234") && detail.contains("allServices")
    }));
    assert!(
        partial_fail_obs
            .iter()
            .any(|(_, detail)| detail.contains("user:exempt@northwind.example"))
    );

    // Unread project policy plus an unread folder policy names both unread resources, preserves
    // both CoverageReasons, and keeps readable ancestor auditConfigs with Partial coverage.
    let mut multi_gap = compliant();
    organization(&mut multi_gap);
    multi_gap.set(url("policy"), Err(SourceError::PermissionDenied));
    multi_gap.set(
        format!("{RM}/folders/77:getIamPolicy"),
        Err(SourceError::RateLimited),
    );
    multi_gap.set(
        format!("{RM}/organizations/1234:getIamPolicy"),
        Ok(json!({
            "bindings": [],
            "auditConfigs": [{
                "service": "allServices",
                "auditLogConfigs": [
                    { "logType": "ADMIN_READ" },
                    { "logType": "DATA_READ" },
                    { "logType": "DATA_WRITE" }
                ]
            }]
        })),
    );
    let listed = collect::projects(&multi_gap, &Scope::Organization("1234".into())).await;
    let multi_gap_results = read_project(&multi_gap, &listed.projects[0]).await;
    let (outcome, coverage, reasons) =
        outcome_of(&multi_gap_results, rules::AUDIT_LOGS_DATA_ACCESS);
    assert_eq!(outcome, Outcome::InsufficientEvidence);
    assert_eq!(coverage, CoverageState::Partial);
    assert!(reasons.contains(&CoverageReason::MissingPermission));
    assert!(reasons.contains(&CoverageReason::RateLimit));
    let multi_gap_obs = observed(&multi_gap_results, rules::AUDIT_LOGS_DATA_ACCESS);
    assert!(
        multi_gap_obs
            .iter()
            .any(|(_, detail)| detail.contains(&format!("projects/{PROJECT}")))
    );
    assert!(
        multi_gap_obs
            .iter()
            .any(|(_, detail)| detail.contains("folders/77"))
    );
    assert!(multi_gap_obs.iter().any(|(_, detail)| {
        detail.contains("organizations/1234") && detail.contains("ADMIN_READ")
    }));

    // When project and all inherited policies fail to read, CoverageState stays Unknown while
    // every unread resource and CoverageReason is preserved.
    let mut all_unread = compliant();
    organization(&mut all_unread);
    all_unread.set(url("policy"), Err(SourceError::PermissionDenied));
    all_unread.set(
        format!("{RM}/folders/77:getIamPolicy"),
        Err(SourceError::RateLimited),
    );
    all_unread.set(
        format!("{RM}/organizations/1234:getIamPolicy"),
        Err(SourceError::ApiDisabled),
    );
    let listed = collect::projects(&all_unread, &Scope::Organization("1234".into())).await;
    let all_unread_results = read_project(&all_unread, &listed.projects[0]).await;
    let (outcome, coverage, reasons) =
        outcome_of(&all_unread_results, rules::AUDIT_LOGS_DATA_ACCESS);
    assert_eq!(outcome, Outcome::InsufficientEvidence);
    assert_eq!(coverage, CoverageState::Unknown);
    assert!(reasons.contains(&CoverageReason::MissingPermission));
    assert!(reasons.contains(&CoverageReason::RateLimit));
    assert!(reasons.contains(&CoverageReason::SourceUnavailable));
    let all_unread_obs = observed(&all_unread_results, rules::AUDIT_LOGS_DATA_ACCESS);
    for resource in [
        format!("projects/{PROJECT}"),
        "folders/77".to_owned(),
        "organizations/1234".to_owned(),
    ] {
        assert!(
            all_unread_obs
                .iter()
                .any(|(_, detail)| detail.contains(&resource)),
            "missing {resource}"
        );
    }
}

#[tokio::test]
async fn critical_iam_sa_no_admin_roles_pass_fail_service_agents_and_gaps() {
    // Pass when only Google-managed service agents or users hold admin roles and user-created SAs
    // hold only non-admin roles.
    let mut source = compliant();
    source.set(
        url("policy"),
        Ok(json!({
            "bindings": [
                {
                    "role": "roles/owner",
                    "members": ["user:breakglass@northwind.example"]
                },
                {
                    "role": "roles/backupdr.admin",
                    "members": ["serviceAccount:service-123@gcp-sa-backupdr.iam.gserviceaccount.com"]
                },
                {
                    "role": "roles/storage.admin",
                    "members": [
                        "serviceAccount:service-123@containerregistry.iam.gserviceaccount.com",
                        "serviceAccount:service-123@security-center-api.iam.gserviceaccount.com"
                    ]
                },
                {
                    "role": "roles/iam.securityReviewer",
                    "members": [format!("serviceAccount:{ACCOUNT}")]
                }
            ]
        })),
    );
    assert!(passed(
        &run(&source, &Parameters::default()).await,
        rules::IAM_SA_NO_ADMIN_ROLES
    ));

    // Fail when a user-created SA holds Owner, Editor, or an admin role on the project.
    for role in ["roles/owner", "roles/editor", "roles/storage.admin"] {
        let mut failing = compliant();
        failing.set(
            url("policy"),
            Ok(json!({
                "bindings": [{
                    "role": role,
                    "members": [format!("serviceAccount:{ACCOUNT}")]
                }]
            })),
        );
        let results = run(&failing, &Parameters::default()).await;
        assert!(failed(&results, rules::IAM_SA_NO_ADMIN_ROLES), "{role}");
        assert!(
            observed(&results, rules::IAM_SA_NO_ADMIN_ROLES)
                .iter()
                .any(|(_, detail)| detail.contains(ACCOUNT) && detail.contains(role))
        );
    }

    // Fail when a user-created service account holds an admin role on an inherited folder or org.
    for (ancestor, role) in [
        ("folders/77", "roles/storage.admin"),
        ("organizations/1234", "roles/owner"),
    ] {
        let mut inherited = compliant();
        organization(&mut inherited);
        inherited.set(
            format!("{RM}/{ancestor}:getIamPolicy"),
            Ok(json!({
                "bindings": [{
                    "role": role,
                    "members": [format!("serviceAccount:{ACCOUNT}")]
                }]
            })),
        );
        let listed = collect::projects(&inherited, &Scope::Organization("1234".into())).await;
        let results = read_project(&inherited, &listed.projects[0]).await;
        assert!(failed(&results, rules::IAM_SA_NO_ADMIN_ROLES));
        assert!(
            observed(&results, rules::IAM_SA_NO_ADMIN_ROLES)
                .iter()
                .any(|(_, detail)| detail.contains(ancestor) && detail.contains(ACCOUNT))
        );
    }

    // Customer project IDs ending in -robot or starting with gcp-sa- are never excluded when
    // returned by iam.serviceAccounts.list, or when cross-project without a service-agent format.
    for (custom_project, email) in [
        (
            "acme-deploy-robot",
            "ci@acme-deploy-robot.iam.gserviceaccount.com",
        ),
        ("gcp-sa-tools", "ci@gcp-sa-tools.iam.gserviceaccount.com"),
        (
            "gcp-sa-tools",
            "service-123@gcp-sa-tools.iam.gserviceaccount.com",
        ),
    ] {
        let mut custom_source = Recorded::default();
        custom_source.set(
            format!("{IAM}/projects/{custom_project}/serviceAccounts"),
            Ok(json!({ "accounts": [{ "email": email }] })),
        );
        custom_source.set(
            format!("{RM}/projects/{custom_project}:getIamPolicy"),
            Ok(json!({
                "bindings": [{
                    "role": "roles/owner",
                    "members": [format!("serviceAccount:{email}")]
                }]
            })),
        );
        let custom_proj = Project {
            id: custom_project.into(),
            ..project()
        };
        let results = read_project(&custom_source, &custom_proj).await;
        assert!(
            failed(&results, rules::IAM_SA_NO_ADMIN_ROLES),
            "listed {email} must fail"
        );
        assert!(
            observed(&results, rules::IAM_SA_NO_ADMIN_ROLES)
                .iter()
                .any(|(_, detail)| detail.contains(email))
        );
    }
    for email in [
        "ci@acme-deploy-robot.iam.gserviceaccount.com",
        "service-123@acme-deploy-robot.iam.gserviceaccount.com",
        "ci@gcp-sa-tools.iam.gserviceaccount.com",
    ] {
        let mut cross_project = compliant();
        cross_project.set(
            url("policy"),
            Ok(json!({
                "bindings": [{
                    "role": "roles/storage.admin",
                    "members": [format!("serviceAccount:{email}")]
                }]
            })),
        );
        let results = run(&cross_project, &Parameters::default()).await;
        assert!(
            failed(&results, rules::IAM_SA_NO_ADMIN_ROLES),
            "cross-project {email} must fail"
        );
    }

    // Default Compute Engine and App Engine service accounts count as user-managed wherever they
    // appear: cross-project, inherited from folder/org, or when serviceAccounts.list fails.
    for default_sa in [
        "987654321-compute@developer.gserviceaccount.com",
        "proj-b@appspot.gserviceaccount.com",
    ] {
        let mut cross = compliant();
        cross.set(
            url("policy"),
            Ok(json!({
                "bindings": [{
                    "role": "roles/owner",
                    "members": [format!("serviceAccount:{default_sa}")]
                }]
            })),
        );
        let results = run(&cross, &Parameters::default()).await;
        assert!(
            failed(&results, rules::IAM_SA_NO_ADMIN_ROLES),
            "cross-project default SA {default_sa} must fail"
        );

        for ancestor in ["folders/77", "organizations/1234"] {
            let mut inherited_default = compliant();
            organization(&mut inherited_default);
            inherited_default.set(
                format!("{RM}/{ancestor}:getIamPolicy"),
                Ok(json!({
                    "bindings": [{
                        "role": "roles/editor",
                        "members": [format!("serviceAccount:{default_sa}")]
                    }]
                })),
            );
            let listed =
                collect::projects(&inherited_default, &Scope::Organization("1234".into())).await;
            let results = read_project(&inherited_default, &listed.projects[0]).await;
            assert!(
                failed(&results, rules::IAM_SA_NO_ADMIN_ROLES),
                "inherited {ancestor} default SA {default_sa} must fail"
            );
        }

        let mut list_failed = compliant();
        list_failed.set(url("accounts"), Err(SourceError::PermissionDenied));
        list_failed.set(
            url("policy"),
            Ok(json!({
                "bindings": [{
                    "role": "roles/storage.admin",
                    "members": [format!("serviceAccount:{default_sa}")]
                }]
            })),
        );
        let results = run(&list_failed, &Parameters::default()).await;
        let (outcome, coverage, reasons) = outcome_of(&results, rules::IAM_SA_NO_ADMIN_ROLES);
        assert_eq!(outcome, Outcome::Failed, "{default_sa}");
        assert_eq!(coverage, CoverageState::Partial, "{default_sa}");
        assert_eq!(reasons, vec![CoverageReason::MissingPermission]);
    }

    // principalSet://.../type/ServiceAccount fails on Owner, Editor, or admin roles (project and
    // inherited policies), while type/ServiceAgent stays excluded.
    for (principal_set, role) in [
        (
            "principalSet://cloudresourcemanager.googleapis.com/projects/123456789012/type/ServiceAccount",
            "roles/owner",
        ),
        (
            "principalSet://cloudresourcemanager.googleapis.com/folders/77/type/ServiceAccount",
            "roles/editor",
        ),
        (
            "principalSet://cloudresourcemanager.googleapis.com/organizations/1234/type/ServiceAccount",
            "roles/storage.admin",
        ),
    ] {
        let mut pset_fail = compliant();
        pset_fail.set(
            url("policy"),
            Ok(json!({
                "bindings": [{
                    "role": role,
                    "members": [principal_set]
                }]
            })),
        );
        let results = run(&pset_fail, &Parameters::default()).await;
        assert!(
            failed(&results, rules::IAM_SA_NO_ADMIN_ROLES),
            "{principal_set} with {role} must fail"
        );
        assert!(
            observed(&results, rules::IAM_SA_NO_ADMIN_ROLES)
                .iter()
                .any(|(_, detail)| detail.contains(principal_set) && detail.contains(role))
        );
    }
    let mut inherited_pset = compliant();
    organization(&mut inherited_pset);
    inherited_pset.set(
        format!("{RM}/organizations/1234:getIamPolicy"),
        Ok(json!({
            "bindings": [{
                "role": "roles/owner",
                "members": [
                    "principalSet://cloudresourcemanager.googleapis.com/organizations/1234/type/ServiceAccount"
                ]
            }]
        })),
    );
    let listed = collect::projects(&inherited_pset, &Scope::Organization("1234".into())).await;
    let inherited_pset_results = read_project(&inherited_pset, &listed.projects[0]).await;
    assert!(failed(
        &inherited_pset_results,
        rules::IAM_SA_NO_ADMIN_ROLES
    ));

    let mut pset_agent_pass = compliant();
    pset_agent_pass.set(
        url("policy"),
        Ok(json!({
            "bindings": [{
                "role": "roles/storage.admin",
                "members": [
                    "principalSet://cloudresourcemanager.googleapis.com/projects/123456789012/type/ServiceAgent",
                    "principalSet://cloudresourcemanager.googleapis.com/folders/77/type/ServiceAgent",
                    "principalSet://cloudresourcemanager.googleapis.com/organizations/1234/type/ServiceAgent"
                ]
            }]
        })),
    );
    assert!(passed(
        &run(&pset_agent_pass, &Parameters::default()).await,
        rules::IAM_SA_NO_ADMIN_ROLES
    ));

    // Partial coverage when inherited policies are readable despite unread project policy and
    // unread serviceAccounts.list, and when a clean empty serviceAccounts.list was read.
    let mut inherited_only = compliant();
    organization(&mut inherited_only);
    inherited_only.set(url("policy"), Err(SourceError::PermissionDenied));
    inherited_only.set(url("accounts"), Err(SourceError::PermissionDenied));
    let listed = collect::projects(&inherited_only, &Scope::Organization("1234".into())).await;
    let inherited_only_results = read_project(&inherited_only, &listed.projects[0]).await;
    let (outcome, coverage, reasons) =
        outcome_of(&inherited_only_results, rules::IAM_SA_NO_ADMIN_ROLES);
    assert_eq!(outcome, Outcome::InsufficientEvidence);
    assert_eq!(coverage, CoverageState::Partial);
    assert_eq!(reasons, vec![CoverageReason::MissingPermission]);

    let mut clean_empty_list = compliant();
    clean_empty_list.set(url("policy"), Err(SourceError::PermissionDenied));
    clean_empty_list.set(url("accounts"), Ok(json!({ "accounts": [] })));
    let clean_empty_results = run(&clean_empty_list, &Parameters::default()).await;
    let (outcome, coverage, reasons) =
        outcome_of(&clean_empty_results, rules::IAM_SA_NO_ADMIN_ROLES);
    assert_eq!(outcome, Outcome::InsufficientEvidence);
    assert_eq!(coverage, CoverageState::Partial);
    assert_eq!(reasons, vec![CoverageReason::MissingPermission]);

    // Insufficient evidence when serviceAccounts.list or getIamPolicy is denied, disabled, or
    // rate-limited.
    for (error, reason) in [
        (
            SourceError::PermissionDenied,
            CoverageReason::MissingPermission,
        ),
        (SourceError::ApiDisabled, CoverageReason::SourceUnavailable),
        (SourceError::RateLimited, CoverageReason::RateLimit),
    ] {
        let mut accounts_gap = compliant();
        accounts_gap.set(url("accounts"), Err(error));
        assert!(insufficient(
            &run(&accounts_gap, &Parameters::default()).await,
            rules::IAM_SA_NO_ADMIN_ROLES,
            reason
        ));

        let mut policy_gap = compliant();
        policy_gap.set(url("policy"), Err(error));
        let policy_results = run(&policy_gap, &Parameters::default()).await;
        assert!(insufficient(
            &policy_results,
            rules::IAM_SA_NO_ADMIN_ROLES,
            reason
        ));
        assert!(
            observed(&policy_results, rules::IAM_SA_NO_ADMIN_ROLES)
                .iter()
                .any(|(_, detail)| detail.contains(&format!("projects/{PROJECT}")))
        );

        let mut folder_gap = compliant();
        organization(&mut folder_gap);
        folder_gap.set(format!("{RM}/folders/77:getIamPolicy"), Err(error));
        let listed = collect::projects(&folder_gap, &Scope::Organization("1234".into())).await;
        let results = read_project(&folder_gap, &listed.projects[0]).await;
        assert!(insufficient(&results, rules::IAM_SA_NO_ADMIN_ROLES, reason));
        assert!(
            observed(&results, rules::IAM_SA_NO_ADMIN_ROLES)
                .iter()
                .any(|(_, detail)| detail.contains("folders/77"))
        );
    }
}

#[tokio::test]
async fn critical_fw_no_public_all_ports_conditions_exemptions_and_gaps() {
    // Pass for allowed public ports/protocols, disabled rules, egress rules, private all-TCP, and
    // non-private specific ports.
    for fw_rule in [
        json!({
            "name": "allow-https",
            "direction": "INGRESS",
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{ "IPProtocol": "tcp", "ports": ["443"] }]
        }),
        json!({
            "name": "allow-icmp",
            "direction": "INGRESS",
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{ "IPProtocol": "icmp" }]
        }),
        json!({
            "name": "disabled-all",
            "direction": "INGRESS",
            "disabled": true,
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{ "IPProtocol": "all" }]
        }),
        json!({
            "name": "egress-all",
            "direction": "EGRESS",
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{ "IPProtocol": "all" }]
        }),
        json!({
            "name": "private-all-tcp",
            "direction": "INGRESS",
            "sourceRanges": ["10.0.0.0/8"],
            "allowed": [{ "IPProtocol": "tcp" }]
        }),
        json!({
            "name": "office-ssh",
            "direction": "INGRESS",
            "sourceRanges": ["203.0.113.0/24"],
            "allowed": [{ "IPProtocol": "tcp", "ports": ["22"] }]
        }),
    ] {
        assert!(passed(
            &run(&firewall(fw_rule), &Parameters::default()).await,
            rules::FW_NO_PUBLIC_ALL_PORTS
        ));
    }

    // Fail Condition (a): 0.0.0.0/0 allowing disallowed port, all protocols, or overlapping range.
    for fw_rule in [
        json!({
            "name": "open-8080",
            "direction": "INGRESS",
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{ "IPProtocol": "tcp", "ports": ["8080"] }]
        }),
        json!({
            "name": "open-all",
            "direction": "INGRESS",
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{ "IPProtocol": "all" }]
        }),
        json!({
            "name": "open-range",
            "direction": "INGRESS",
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{ "IPProtocol": "tcp", "ports": ["442-444"] }]
        }),
    ] {
        assert!(failed(
            &run(&firewall(fw_rule), &Parameters::default()).await,
            rules::FW_NO_PUBLIC_ALL_PORTS
        ));
    }

    // Fail Condition (b): non-private CIDR allowing all TCP ports or all UDP ports (1-65535).
    for fw_rule in [
        json!({
            "name": "nonpriv-all-tcp",
            "direction": "INGRESS",
            "sourceRanges": ["198.51.100.0/24"],
            "allowed": [{ "IPProtocol": "tcp" }]
        }),
        json!({
            "name": "nonpriv-all-udp",
            "direction": "INGRESS",
            "sourceRanges": ["198.51.100.0/24"],
            "allowed": [{ "IPProtocol": "udp", "ports": ["1-65535"] }]
        }),
    ] {
        assert!(failed(
            &run(&firewall(fw_rule), &Parameters::default()).await,
            rules::FW_NO_PUBLIC_ALL_PORTS
        ));
    }

    // Exempt rule passes and is recorded in observations.
    let exempt_source = firewall(json!({
        "name": "gke-managed-open",
        "direction": "INGRESS",
        "sourceRanges": ["0.0.0.0/0"],
        "allowed": [{ "IPProtocol": "tcp", "ports": ["8080"] }]
    }));
    let exempt_params = Parameters {
        exempt_firewall_rules: vec!["gke-managed-open".into()],
        ..Parameters::default()
    };
    let exempt_results = run(&exempt_source, &exempt_params).await;
    assert!(passed(&exempt_results, rules::FW_NO_PUBLIC_ALL_PORTS));
    assert!(
        observed(&exempt_results, rules::FW_NO_PUBLIC_ALL_PORTS)
            .iter()
            .any(|(_, detail)| detail.contains("gke-managed-open"))
    );

    // 313-15: Compute Engine named IP protocols (esp/50, ah/51, ipip/4, icmpv6/58) match their
    // IANA protocol numbers when allowed by operator configuration, and fail otherwise.
    for (name, number) in [("esp", "50"), ("ah", "51"), ("ipip", "4"), ("icmpv6", "58")] {
        let proto_source = firewall(json!({
            "name": format!("allow-{name}"),
            "direction": "INGRESS",
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{ "IPProtocol": number }]
        }));
        assert!(
            failed(
                &run(&proto_source, &Parameters::default()).await,
                rules::FW_NO_PUBLIC_ALL_PORTS
            ),
            "protocol {number} ({name}) must fail when not allowed"
        );
        let allow_proto = Parameters {
            allowed_public_protocol_ports: vec![name.to_owned()],
            ..Parameters::default()
        };
        assert!(
            passed(
                &run(&proto_source, &allow_proto).await,
                rules::FW_NO_PUBLIC_ALL_PORTS
            ),
            "allowing {name} must match firewall IPProtocol {number}"
        );
    }

    // Insufficient evidence when Compute API is disabled, denied, or rate-limited.
    for (error, reason) in [
        (SourceError::ApiDisabled, CoverageReason::SourceUnavailable),
        (
            SourceError::PermissionDenied,
            CoverageReason::MissingPermission,
        ),
        (SourceError::RateLimited, CoverageReason::RateLimit),
    ] {
        let mut source = compliant();
        source.set(url("firewalls"), Err(error));
        assert!(insufficient(
            &run(&source, &Parameters::default()).await,
            rules::FW_NO_PUBLIC_ALL_PORTS,
            reason
        ));
    }
}

#[tokio::test]
async fn critical_run_no_public_invoker_pass_fail_warnings_unspecified_and_gaps() {
    let svc_name = format!("projects/{PROJECT}/locations/{LOCATION}/services/api-svc");
    let services_url = format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/{LOCATION}/services");
    let policy_url =
        format!("{CLOUD_RUN_V2}/{svc_name}:getIamPolicy?options.requestedPolicyVersion=3");

    // Pass for private Cloud Run service even with INGRESS_TRAFFIC_ALL.
    let mut private_svc = compliant();
    private_svc.set(
        services_url.as_str(),
        Ok(json!({ "services": [{
            "name": svc_name,
            "ingress": "INGRESS_TRAFFIC_ALL",
            "invokerIamDisabled": false
        }] })),
    );
    assert!(passed(
        &run(&private_svc, &Parameters::default()).await,
        rules::RUN_NO_PUBLIC_INVOKER
    ));

    // Pass with warning observation (not fail) when public invoker is behind internal ingress.
    let mut internal_public = compliant();
    internal_public.set(
        services_url.as_str(),
        Ok(json!({ "services": [{
            "name": svc_name,
            "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
            "invokerIamDisabled": false
        }] })),
    );
    internal_public.set(
        policy_url.as_str(),
        Ok(json!({
            "etag": "run-etag-warn",
            "bindings": [{ "role": "roles/run.invoker", "members": ["allUsers"] }]
        })),
    );
    let warn_results = run(&internal_public, &Parameters::default()).await;
    assert!(passed(&warn_results, rules::RUN_NO_PUBLIC_INVOKER));
    assert!(
        observed(&warn_results, rules::RUN_NO_PUBLIC_INVOKER)
            .iter()
            .any(|(_, detail)| detail.contains(&svc_name) && detail.contains("allUsers"))
    );

    // Fail when allUsers or allAuthenticatedUsers is bound on exposed ingress, and pass when listed
    // in intentionally_public_services.
    for (ingress, member) in [
        ("INGRESS_TRAFFIC_ALL", "allUsers"),
        (
            "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
            "allAuthenticatedUsers",
        ),
    ] {
        let mut exposed = compliant();
        exposed.set(
            services_url.as_str(),
            Ok(json!({ "services": [{
                "name": svc_name,
                "ingress": ingress,
                "invokerIamDisabled": false
            }] })),
        );
        exposed.set(
            policy_url.as_str(),
            Ok(json!({
                "etag": "run-etag-pub",
                "bindings": [{ "role": "roles/run.invoker", "members": [member] }]
            })),
        );
        assert!(failed(
            &run(&exposed, &Parameters::default()).await,
            rules::RUN_NO_PUBLIC_INVOKER
        ));
        let intended = Parameters {
            intentionally_public_services: vec![format!("{LOCATION}/api-svc")],
            ..Parameters::default()
        };
        let intended_results = run(&exposed, &intended).await;
        assert!(passed(&intended_results, rules::RUN_NO_PUBLIC_INVOKER));
        assert!(
            observed(&intended_results, rules::RUN_NO_PUBLIC_INVOKER)
                .iter()
                .any(|(_, detail)| detail.contains(&svc_name))
        );
    }

    // Fail when invokerIamDisabled is true with exposed ingress even if policy bindings are empty.
    let mut iam_disabled = compliant();
    iam_disabled.set(
        services_url.as_str(),
        Ok(json!({ "services": [{
            "name": svc_name,
            "ingress": "INGRESS_TRAFFIC_ALL",
            "invokerIamDisabled": true
        }] })),
    );
    iam_disabled.set(
        policy_url.as_str(),
        Ok(json!({ "etag": "e", "bindings": [] })),
    );
    assert!(failed(
        &run(&iam_disabled, &Parameters::default()).await,
        rules::RUN_NO_PUBLIC_INVOKER
    ));

    // Insufficient evidence when ingress is INGRESS_TRAFFIC_UNSPECIFIED.
    let mut unspecified = compliant();
    unspecified.set(
        services_url.as_str(),
        Ok(json!({ "services": [{
            "name": svc_name,
            "ingress": "INGRESS_TRAFFIC_UNSPECIFIED",
            "invokerIamDisabled": false
        }] })),
    );
    assert!(insufficient(
        &run(&unspecified, &Parameters::default()).await,
        rules::RUN_NO_PUBLIC_INVOKER,
        CoverageReason::SourceUnavailable
    ));

    // Insufficient evidence when Cloud Run Admin API is disabled.
    let mut api_disabled = compliant();
    api_disabled.set(
        format!("{CLOUD_RUN_V1}/projects/{PROJECT}/locations"),
        Err(SourceError::ApiDisabled),
    );
    assert!(insufficient(
        &run(&api_disabled, &Parameters::default()).await,
        rules::RUN_NO_PUBLIC_INVOKER,
        CoverageReason::SourceUnavailable
    ));

    // Insufficient evidence when a region service list fails, naming the region.
    for (error, reason) in [
        (
            SourceError::PermissionDenied,
            CoverageReason::MissingPermission,
        ),
        (SourceError::RateLimited, CoverageReason::RateLimit),
    ] {
        let mut region_gap = compliant();
        region_gap.set(services_url.as_str(), Err(error));
        let results = run(&region_gap, &Parameters::default()).await;
        assert!(insufficient(&results, rules::RUN_NO_PUBLIC_INVOKER, reason));
        assert!(
            observed(&results, rules::RUN_NO_PUBLIC_INVOKER)
                .iter()
                .any(|(_, detail)| detail.contains(LOCATION))
        );
    }

    // Insufficient evidence when service getIamPolicy fails, naming the service.
    let mut policy_gap = compliant();
    policy_gap.set(policy_url.as_str(), Err(SourceError::PermissionDenied));
    let results = run(&policy_gap, &Parameters::default()).await;
    assert!(insufficient(
        &results,
        rules::RUN_NO_PUBLIC_INVOKER,
        CoverageReason::MissingPermission
    ));
    assert!(
        observed(&results, rules::RUN_NO_PUBLIC_INVOKER)
            .iter()
            .any(|(_, detail)| detail.contains(&svc_name))
    );

    // 313-14: duplicate locations and duplicate services (including project-ID + project-number
    // equivalents across pages) are deduplicated so services.list and getIamPolicy are each called
    // once per unique location/service.
    let num_svc_name = format!("projects/{PROJECT_NUMBER}/locations/{LOCATION}/services/api-svc");
    let mut dup_run = compliant();
    dup_run.set(
        format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
        Ok(json!({ "functions": [] })),
    );
    dup_run.set(
        format!("{CLOUD_RUN_V1}/projects/{PROJECT}/locations"),
        Ok(json!({ "locations": [
            { "locationId": LOCATION },
            { "name": format!("projects/{PROJECT_NUMBER}/locations/{LOCATION}") }
        ] })),
    );
    dup_run.set(
        services_url.as_str(),
        Ok(json!({
            "services": [{
                "name": svc_name,
                "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
                "invokerIamDisabled": false
            }],
            "nextPageToken": "p2"
        })),
    );
    dup_run.set(
        format!("{services_url}?pageToken=p2"),
        Ok(json!({
            "services": [
                {
                    "name": svc_name,
                    "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
                    "invokerIamDisabled": false
                },
                {
                    "name": num_svc_name,
                    "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
                    "invokerIamDisabled": false
                }
            ]
        })),
    );
    assert!(passed(
        &run(&dup_run, &Parameters::default()).await,
        rules::RUN_NO_PUBLIC_INVOKER
    ));
    let sent = dup_run.sent();
    assert_eq!(
        sent.iter()
            .filter(|req| req.url() == services_url.as_str())
            .count(),
        1,
        "duplicate Cloud Run locations must list services only once"
    );
    assert_eq!(
        sent.iter()
            .filter(|req| req.url().contains("services/api-svc:getIamPolicy"))
            .count(),
        1,
        "duplicate Cloud Run services must call getIamPolicy only once"
    );
}

#[tokio::test]
async fn critical_functions_no_public_invoker_gen1_gen2_crosscheck_and_gaps() {
    // 313-1: FUNCTIONS_NO_PUBLIC_INVOKER declares run.locations.list and run.services.list (not
    // run.services.get), and roles/iam.securityReviewer alone satisfies all declared permissions.
    for perm in [
        "cloudfunctions.functions.list",
        "cloudfunctions.functions.getIamPolicy",
        "run.locations.list",
        "run.services.list",
        "run.services.getIamPolicy",
    ] {
        assert!(
            rules::FUNCTIONS_NO_PUBLIC_INVOKER
                .permissions
                .contains(&perm),
            "FUNCTIONS_NO_PUBLIC_INVOKER must declare {perm}"
        );
    }
    assert!(
        !rules::FUNCTIONS_NO_PUBLIC_INVOKER
            .permissions
            .contains(&"run.services.get"),
        "FUNCTIONS_NO_PUBLIC_INVOKER must not declare run.services.get"
    );
    let security_reviewer =
        documented_non_data_gcp_role_permissions("roles/iam.securityReviewer").unwrap();
    for perm in rules::FUNCTIONS_NO_PUBLIC_INVOKER.permissions {
        assert!(
            security_reviewer.contains(perm),
            "roles/iam.securityReviewer must satisfy FUNCTIONS_NO_PUBLIC_INVOKER permission {perm}"
        );
    }

    let v2_list_url = format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions");
    let v1_list_url = format!("{CLOUD_FUNCTIONS_V1}/projects/{PROJECT}/locations/-/functions");
    let gen1_name = format!("projects/{PROJECT}/locations/{LOCATION}/functions/legacy-fn");
    let gen2_name = format!("projects/{PROJECT}/locations/{LOCATION}/functions/invoice-fn");
    let event_name = format!("projects/{PROJECT}/locations/{LOCATION}/functions/pubsub-fn");
    let backing_svc = format!("projects/{PROJECT}/locations/{LOCATION}/services/invoice-fn");
    let gen1_v2_policy =
        format!("{CLOUD_FUNCTIONS}/{gen1_name}:getIamPolicy?options.requestedPolicyVersion=3");
    let gen1_v1_policy =
        format!("{CLOUD_FUNCTIONS_V1}/{gen1_name}:getIamPolicy?options.requestedPolicyVersion=3");
    let gen2_policy =
        format!("{CLOUD_FUNCTIONS}/{gen2_name}:getIamPolicy?options.requestedPolicyVersion=3");
    let backing_policy =
        format!("{CLOUD_RUN_V2}/{backing_svc}:getIamPolicy?options.requestedPolicyVersion=3");
    let run_locations_url = format!("{CLOUD_RUN_V1}/projects/{PROJECT}/locations");
    let run_services_url =
        format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/{LOCATION}/services");
    let backing_svc_get_url = format!("{CLOUD_RUN_V2}/{backing_svc}");

    // Pass for private 1st gen + 2nd gen HTTP functions and skipped event-driven function.
    // PO Decision 2: a GEN_1 function listed by v2 reads its IAM policy via v1, never v2.
    let mut private_source = compliant();
    private_source.set(
        v2_list_url.as_str(),
        Ok(json!({ "functions": [
            {
                "name": gen1_name,
                "environment": "GEN_1",
                "serviceConfig": { "ingressSettings": "ALLOW_ALL" }
            },
            {
                "name": gen2_name,
                "environment": "GEN_2",
                "serviceConfig": {
                    "service": backing_svc,
                    "ingressSettings": "ALLOW_ALL"
                }
            },
            {
                "name": event_name,
                "environment": "GEN_2",
                "eventTrigger": { "eventType": "google.cloud.pubsub.topic.v1.messagePublished" },
                "serviceConfig": { "ingressSettings": "ALLOW_ALL" }
            }
        ] })),
    );
    private_source.set(
        v1_list_url.as_str(),
        Ok(json!({ "functions": [{
            "name": gen1_name,
            "httpsTrigger": { "url": "https://example.invalid/legacy-fn" },
            "ingressSettings": "ALLOW_ALL"
        }] })),
    );
    private_source.set(
        gen1_v1_policy.as_str(),
        Ok(json!({ "etag": "g1-etag", "bindings": [] })),
    );
    private_source.set(
        format!("{CLOUD_FUNCTIONS}/{event_name}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({
            "bindings": [{ "role": "roles/cloudfunctions.invoker", "members": ["allUsers"] }]
        })),
    );
    assert!(passed(
        &run(&private_source, &Parameters::default()).await,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER
    ));
    let sent_private = private_source.sent();
    assert!(
        sent_private
            .iter()
            .any(|req| req.url() == gen1_v1_policy.as_str()),
        "GEN_1 function listed by v2 must fetch IAM policy via v1 getIamPolicy"
    );
    assert!(
        !sent_private
            .iter()
            .any(|req| req.url() == gen1_v2_policy.as_str()),
        "GEN_1 function listed by v2 must not fetch IAM policy via v2 getIamPolicy"
    );

    // Fail for 1st gen HTTP function with allUsers on ALLOW_ALL and ALLOW_INTERNAL_AND_GCLB
    // (even if v2 getIamPolicy is mocked empty, proving v1 getIamPolicy is authoritative),
    // and pass when named in intentionally_public_functions.
    for ingress in ["ALLOW_ALL", "ALLOW_INTERNAL_AND_GCLB"] {
        let mut gen1_public = compliant();
        gen1_public.set(
            v2_list_url.as_str(),
            Ok(json!({ "functions": [{
                "name": gen1_name,
                "environment": "GEN_1",
                "serviceConfig": { "ingressSettings": ingress }
            }] })),
        );
        gen1_public.set(
            v1_list_url.as_str(),
            Ok(json!({ "functions": [{
                "name": gen1_name,
                "httpsTrigger": { "url": "https://example.invalid/legacy-fn" },
                "ingressSettings": ingress
            }] })),
        );
        gen1_public.set(
            gen1_v2_policy.as_str(),
            Ok(json!({ "etag": "g1-v2-empty", "bindings": [] })),
        );
        gen1_public.set(
            gen1_v1_policy.as_str(),
            Ok(json!({
                "etag": "g1-pub",
                "bindings": [{ "role": "roles/cloudfunctions.invoker", "members": ["allUsers"] }]
            })),
        );
        assert!(failed(
            &run(&gen1_public, &Parameters::default()).await,
            rules::FUNCTIONS_NO_PUBLIC_INVOKER
        ));
        let intended = Parameters {
            intentionally_public_functions: vec!["legacy-fn".into()],
            ..Parameters::default()
        };
        assert!(passed(
            &run(&gen1_public, &intended).await,
            rules::FUNCTIONS_NO_PUBLIC_INVOKER
        ));
    }

    // Fail for 2nd gen HTTP function when its backing Cloud Run service grants allUsers or disables
    // invoker IAM on exposed ingress.
    let mut gen2_run_public = compliant();
    gen2_run_public.set(
        v2_list_url.as_str(),
        Ok(json!({ "functions": [{
            "name": gen2_name,
            "state": "ACTIVE",
            "environment": "GEN_2",
            "buildConfig": { "runtime": "python312" },
            "serviceConfig": {
                "service": backing_svc,
                "ingressSettings": "ALLOW_ALL"
            }
        }] })),
    );
    gen2_run_public.set(
        backing_policy.as_str(),
        Ok(json!({
            "etag": "run-pub",
            "bindings": [{ "role": "roles/run.invoker", "members": ["allUsers"] }]
        })),
    );
    assert!(failed(
        &run(&gen2_run_public, &Parameters::default()).await,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER
    ));

    let mut gen2_iam_off = compliant();
    gen2_iam_off.set(
        v2_list_url.as_str(),
        Ok(json!({ "functions": [{
            "name": gen2_name,
            "state": "ACTIVE",
            "environment": "GEN_2",
            "buildConfig": { "runtime": "python312" },
            "serviceConfig": {
                "service": backing_svc,
                "ingressSettings": "ALLOW_ALL"
            }
        }] })),
    );
    gen2_iam_off.set(
        run_services_url.as_str(),
        Ok(json!({ "services": [{
            "name": backing_svc,
            "ingress": "INGRESS_TRAFFIC_ALL",
            "invokerIamDisabled": true
        }] })),
    );
    assert!(failed(
        &run(&gen2_iam_off, &Parameters::default()).await,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER
    ));

    // 313-2: 2nd gen HTTP function reporting ALLOW_INTERNAL_ONLY still fails when its backing
    // Cloud Run service allows public ingress (INGRESS_TRAFFIC_ALL) alongside a public invoker.
    let mut backing_ingress_exposed = compliant();
    backing_ingress_exposed.set(
        run_services_url.as_str(),
        Ok(json!({ "services": [{
            "name": backing_svc,
            "ingress": "INGRESS_TRAFFIC_ALL",
            "invokerIamDisabled": false
        }] })),
    );
    backing_ingress_exposed.set(
        backing_policy.as_str(),
        Ok(json!({
            "etag": "run-pub-backing",
            "bindings": [{ "role": "roles/run.invoker", "members": ["allUsers"] }]
        })),
    );
    let backing_exposed_results = run(&backing_ingress_exposed, &Parameters::default()).await;
    assert!(
        failed(&backing_exposed_results, rules::FUNCTIONS_NO_PUBLIC_INVOKER),
        "ALLOW_INTERNAL_ONLY function with backing INGRESS_TRAFFIC_ALL + allUsers must fail"
    );
    assert!(
        observed(&backing_exposed_results, rules::FUNCTIONS_NO_PUBLIC_INVOKER)
            .iter()
            .any(|(_, detail)| detail.contains("backingIngress=INGRESS_TRAFFIC_ALL"))
    );

    // 313-2: backing Cloud Run ingress is evaluated against cloud_run_non_public_ingress.
    let mut backing_gclb = compliant();
    backing_gclb.set(
        run_services_url.as_str(),
        Ok(json!({ "services": [{
            "name": backing_svc,
            "ingress": "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
            "invokerIamDisabled": false
        }] })),
    );
    backing_gclb.set(
        backing_policy.as_str(),
        Ok(json!({
            "etag": "run-gclb",
            "bindings": [{ "role": "roles/run.invoker", "members": ["allUsers"] }]
        })),
    );
    assert!(failed(
        &run(&backing_gclb, &Parameters::default()).await,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER
    ));
    let allow_gclb_run = Parameters {
        cloud_run_non_public_ingress: vec![
            "INGRESS_TRAFFIC_INTERNAL_ONLY".into(),
            "INGRESS_TRAFFIC_NONE".into(),
            "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER".into(),
        ],
        ..Parameters::default()
    };
    assert!(passed(
        &run(&backing_gclb, &allow_gclb_run).await,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER
    ));

    // 313-2: unspecified backing Cloud Run ingress (INGRESS_TRAFFIC_UNSPECIFIED) is
    // InsufficientEvidence rather than passing on internal function ingressSettings.
    for with_public_invoker in [false, true] {
        let mut backing_unspecified = compliant();
        backing_unspecified.set(
            run_services_url.as_str(),
            Ok(json!({ "services": [{
                "name": backing_svc,
                "ingress": "INGRESS_TRAFFIC_UNSPECIFIED",
                "invokerIamDisabled": false
            }] })),
        );
        if with_public_invoker {
            backing_unspecified.set(
                backing_policy.as_str(),
                Ok(json!({
                    "etag": "run-unspec",
                    "bindings": [{ "role": "roles/run.invoker", "members": ["allUsers"] }]
                })),
            );
        }
        let unspec_results = run(&backing_unspecified, &Parameters::default()).await;
        assert!(
            insufficient(
                &unspec_results,
                rules::FUNCTIONS_NO_PUBLIC_INVOKER,
                CoverageReason::SourceUnavailable
            ),
            "backing INGRESS_TRAFFIC_UNSPECIFIED (public={with_public_invoker}) must yield InsufficientEvidence"
        );
        assert!(
            observed(&unspec_results, rules::FUNCTIONS_NO_PUBLIC_INVOKER)
                .iter()
                .any(|(_, detail)| detail.contains("INGRESS_TRAFFIC_UNSPECIFIED"))
        );
    }

    // 313-1: on a cloud_run cache miss (region omitted by Cloud Run v1 locations.list), the
    // collector resolves the backing service via that region's run.services.list and NEVER calls
    // run.services.get.
    let mut cache_miss_pass = compliant();
    cache_miss_pass.set(
        run_locations_url.as_str(),
        Ok(json!({ "locations": [{ "locationId": "us-central1" }] })),
    );
    cache_miss_pass.set(
        format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/us-central1/services"),
        Ok(json!({ "services": [] })),
    );
    cache_miss_pass.set(
        backing_svc_get_url.as_str(),
        Err(SourceError::PermissionDenied),
    );
    assert!(
        passed(
            &run(&cache_miss_pass, &Parameters::default()).await,
            rules::FUNCTIONS_NO_PUBLIC_INVOKER
        ),
        "cache-miss regional run.services.list fallback must resolve private backing service"
    );
    let sent_miss_pass = cache_miss_pass.sent();
    assert!(
        sent_miss_pass
            .iter()
            .any(|req| req.url() == run_services_url.as_str()),
        "cache-miss fallback must call regional run.services.list"
    );
    assert!(
        !sent_miss_pass
            .iter()
            .any(|req| req.url() == backing_svc_get_url.as_str()),
        "cache-miss fallback must never call run.services.get"
    );

    // 313-1: cache-miss regional run.services.list fallback detects public backing service.
    let mut cache_miss_fail = compliant();
    cache_miss_fail.set(
        run_locations_url.as_str(),
        Ok(json!({ "locations": [{ "locationId": "us-central1" }] })),
    );
    cache_miss_fail.set(
        format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/us-central1/services"),
        Ok(json!({ "services": [] })),
    );
    cache_miss_fail.set(
        run_services_url.as_str(),
        Ok(json!({ "services": [{
            "name": backing_svc,
            "ingress": "INGRESS_TRAFFIC_ALL",
            "invokerIamDisabled": true
        }] })),
    );
    assert!(
        failed(
            &run(&cache_miss_fail, &Parameters::default()).await,
            rules::FUNCTIONS_NO_PUBLIC_INVOKER
        ),
        "cache-miss regional run.services.list fallback must fail public backing service"
    );
    assert!(
        !cache_miss_fail
            .sent()
            .iter()
            .any(|req| req.url() == backing_svc_get_url.as_str()),
        "cache-miss fallback must never call run.services.get"
    );

    // 313-1: cache-miss where regional run.services.list returns no matching service yields
    // InsufficientEvidence without calling run.services.get.
    let mut cache_miss_absent = compliant();
    cache_miss_absent.set(
        run_locations_url.as_str(),
        Ok(json!({ "locations": [{ "locationId": "us-central1" }] })),
    );
    cache_miss_absent.set(
        format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/us-central1/services"),
        Ok(json!({ "services": [] })),
    );
    cache_miss_absent.set(run_services_url.as_str(), Ok(json!({ "services": [] })));
    let absent_results = run(&cache_miss_absent, &Parameters::default()).await;
    assert!(insufficient(
        &absent_results,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        CoverageReason::SourceUnavailable
    ));
    assert!(
        !cache_miss_absent
            .sent()
            .iter()
            .any(|req| req.url() == backing_svc_get_url.as_str())
    );

    // Custom role bound to allUsers (without "invoker"/"admin"/"developer" in its name) fails
    // on both 1st gen functions and 2nd gen backing Cloud Run services.
    let mut gen1_custom_role = compliant();
    gen1_custom_role.set(
        v2_list_url.as_str(),
        Ok(json!({ "functions": [{
            "name": gen1_name,
            "environment": "GEN_1",
            "serviceConfig": { "ingressSettings": "ALLOW_ALL" }
        }] })),
    );
    gen1_custom_role.set(
        v1_list_url.as_str(),
        Ok(json!({ "functions": [{
            "name": gen1_name,
            "httpsTrigger": { "url": "https://example.invalid/legacy-fn" },
            "ingressSettings": "ALLOW_ALL"
        }] })),
    );
    gen1_custom_role.set(
        gen1_v1_policy.as_str(),
        Ok(json!({
            "etag": "fn-custom-1",
            "bindings": [{
                "role": format!("projects/{PROJECT}/roles/publicWebhookCaller"),
                "members": ["allUsers"]
            }]
        })),
    );
    assert!(failed(
        &run(&gen1_custom_role, &Parameters::default()).await,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER
    ));

    let mut gen2_custom_role = compliant();
    gen2_custom_role.set(
        v2_list_url.as_str(),
        Ok(json!({ "functions": [{
            "name": gen2_name,
            "environment": "GEN_2",
            "serviceConfig": {
                "service": backing_svc,
                "ingressSettings": "ALLOW_ALL"
            }
        }] })),
    );
    gen2_custom_role.set(
        backing_policy.as_str(),
        Ok(json!({
            "etag": "run-custom-1",
            "bindings": [{
                "role": format!("projects/{PROJECT}/roles/publicWebhookCaller"),
                "members": ["allUsers"]
            }]
        })),
    );
    assert!(failed(
        &run(&gen2_custom_role, &Parameters::default()).await,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER
    ));

    // ENVIRONMENT_UNSPECIFIED with serviceConfig resolves its backing Cloud Run service cleanly.
    let mut env_unspecified = compliant();
    env_unspecified.set(
        v2_list_url.as_str(),
        Ok(json!({ "functions": [{
            "name": gen2_name,
            "environment": "ENVIRONMENT_UNSPECIFIED",
            "serviceConfig": {
                "service": backing_svc,
                "ingressSettings": "ALLOW_INTERNAL_ONLY"
            }
        }] })),
    );
    assert!(passed(
        &run(&env_unspecified, &Parameters::default()).await,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER
    ));

    // Insufficient evidence when Cloud Functions API is disabled in enabled_services, while
    // UNSUPPORTED_ONLINE_SERVICE_RUNTIMES still passes!
    let mut api_off_via_usage = compliant();
    api_off_via_usage.set(
        format!("{SERVICE_USAGE}/projects/{PROJECT}/services?filter=state:ENABLED"),
        Ok(json!({ "services": [
            {
                "name": format!("projects/{PROJECT}/services/containerscanning.googleapis.com"),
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
    let usage_results = run_with_e8(
        &api_off_via_usage,
        &Parameters::default(),
        &full_e8_settings(),
    )
    .await;
    assert!(insufficient(
        &usage_results,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        CoverageReason::SourceUnavailable
    ));
    assert!(passed(
        &usage_results,
        rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES
    ));

    // Insufficient evidence on direct ApiDisabled error.
    let mut direct_disabled = compliant();
    direct_disabled.set(v2_list_url.as_str(), Err(SourceError::ApiDisabled));
    direct_disabled.set(v1_list_url.as_str(), Err(SourceError::ApiDisabled));
    assert!(insufficient(
        &run(&direct_disabled, &Parameters::default()).await,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        CoverageReason::SourceUnavailable
    ));

    // Insufficient evidence when a listing reports unreachable locations, naming the location.
    let mut unreachable_loc = compliant();
    unreachable_loc.set(
        v2_list_url.as_str(),
        Ok(json!({ "functions": [], "unreachable": ["locations/europe-west9"] })),
    );
    let unreachable_results = run(&unreachable_loc, &Parameters::default()).await;
    assert!(insufficient(
        &unreachable_results,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        CoverageReason::SourceUnavailable
    ));
    assert!(
        observed(&unreachable_results, rules::FUNCTIONS_NO_PUBLIC_INVOKER)
            .iter()
            .any(|(_, detail)| detail.contains("europe-west9"))
    );

    // Insufficient evidence on v1/v2 cross-check mismatch (1st gen missing from v1, or missing
    // from v2).
    let mut missing_from_v1 = compliant();
    missing_from_v1.set(
        v2_list_url.as_str(),
        Ok(json!({ "functions": [{
            "name": gen1_name,
            "environment": "GEN_1",
            "serviceConfig": { "ingressSettings": "ALLOW_INTERNAL_ONLY" }
        }] })),
    );
    missing_from_v1.set(v1_list_url.as_str(), Ok(json!({ "functions": [] })));
    missing_from_v1.set(gen1_v1_policy.as_str(), Ok(json!({ "bindings": [] })));
    let mismatch_v1 = run(&missing_from_v1, &Parameters::default()).await;
    assert!(insufficient(
        &mismatch_v1,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        CoverageReason::SourceUnavailable
    ));
    assert!(
        observed(&mismatch_v1, rules::FUNCTIONS_NO_PUBLIC_INVOKER)
            .iter()
            .any(|(_, detail)| detail.contains(&gen1_name))
    );

    let mut missing_from_v2 = compliant();
    missing_from_v2.set(v2_list_url.as_str(), Ok(json!({ "functions": [] })));
    missing_from_v2.set(
        v1_list_url.as_str(),
        Ok(json!({ "functions": [{
            "name": gen1_name,
            "httpsTrigger": { "url": "https://example.invalid/legacy-fn" },
            "ingressSettings": "ALLOW_INTERNAL_ONLY"
        }] })),
    );
    missing_from_v2.set(gen1_v1_policy.as_str(), Ok(json!({ "bindings": [] })));
    let mismatch_v2 = run(&missing_from_v2, &Parameters::default()).await;
    assert!(insufficient(
        &mismatch_v2,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        CoverageReason::SourceUnavailable
    ));
    assert!(
        observed(&mismatch_v2, rules::FUNCTIONS_NO_PUBLIC_INVOKER)
            .iter()
            .any(|(_, detail)| detail.contains(&gen1_name))
    );

    // Insufficient evidence when a 2nd gen function's backing Cloud Run service cannot be read
    // via the regional run.services.list fallback (never calling run.services.get).
    let mut unread_backing = compliant();
    unread_backing.set(
        run_locations_url.as_str(),
        Ok(json!({ "locations": [{ "locationId": "us-central1" }] })),
    );
    unread_backing.set(
        format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/us-central1/services"),
        Ok(json!({ "services": [] })),
    );
    unread_backing.set(
        run_services_url.as_str(),
        Err(SourceError::PermissionDenied),
    );
    unread_backing.set(backing_policy.as_str(), Err(SourceError::PermissionDenied));
    let backing_results = run(&unread_backing, &Parameters::default()).await;
    assert!(insufficient(
        &backing_results,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        CoverageReason::MissingPermission
    ));
    assert!(
        observed(&backing_results, rules::FUNCTIONS_NO_PUBLIC_INVOKER)
            .iter()
            .any(|(_, detail)| detail.contains(&backing_svc))
    );
    assert!(
        !unread_backing
            .sent()
            .iter()
            .any(|req| req.url() == backing_svc_get_url.as_str()),
        "unread backing service fallback must never call run.services.get"
    );

    // Insufficient evidence on PermissionDenied or RateLimited.
    let mut fn_denied = compliant();
    fn_denied.set(gen2_policy.as_str(), Err(SourceError::PermissionDenied));
    assert!(insufficient(
        &run(&fn_denied, &Parameters::default()).await,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        CoverageReason::MissingPermission
    ));
    let mut fn_limited = compliant();
    fn_limited.set(v1_list_url.as_str(), Err(SourceError::RateLimited));
    assert!(insufficient(
        &run(&fn_limited, &Parameters::default()).await,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        CoverageReason::RateLimit
    ));
}

#[tokio::test]
async fn critical_sql_automated_backups_pass_fail_retention_replica_and_gaps() {
    // Pass when primary has automated backups enabled and read replica, read pool, and on-premises
    // source representation instances with backups off are skipped (313-11).
    let mut with_non_primary = compliant();
    with_non_primary.set(
        url("sql"),
        Ok(json!({ "items": [
            {
                "name": "orders",
                "instanceType": "CLOUD_SQL_INSTANCE",
                "settings": {
                    "backupConfiguration": {
                        "enabled": true,
                        "startTime": "03:00",
                        "backupRetentionSettings": {
                            "retentionUnit": "COUNT",
                            "retainedBackups": 14
                        }
                    }
                }
            },
            {
                "name": "orders-replica",
                "instanceType": "READ_REPLICA_INSTANCE",
                "settings": {
                    "backupConfiguration": { "enabled": false }
                }
            },
            {
                "name": "orders-read-pool",
                "instanceType": "READ_POOL_INSTANCE",
                "settings": {
                    "backupConfiguration": { "enabled": false }
                }
            },
            {
                "name": "orders-external-source",
                "instanceType": "ON_PREMISES_INSTANCE",
                "settings": {}
            }
        ] })),
    );
    assert!(passed(
        &run(&with_non_primary, &Parameters::default()).await,
        rules::SQL_AUTOMATED_BACKUPS
    ));
    let require_14 = Parameters {
        min_retained_sql_backups: Some(14),
        ..Parameters::default()
    };
    assert!(passed(
        &run(&with_non_primary, &require_14).await,
        rules::SQL_AUTOMATED_BACKUPS
    ));

    // Fail when a primary instance has automated backups disabled.
    let mut backups_off = compliant();
    backups_off.set(
        url("sql"),
        Ok(json!({ "items": [{
            "name": "orders",
            "instanceType": "CLOUD_SQL_INSTANCE",
            "settings": { "backupConfiguration": { "enabled": false } }
        }] })),
    );
    assert!(failed(
        &run(&backups_off, &Parameters::default()).await,
        rules::SQL_AUTOMATED_BACKUPS
    ));

    // With min_retained_sql_backups set: fail below threshold, pass at threshold, insufficient when
    // retainedBackups is missing.
    assert!(failed(
        &run(&compliant(), &require_14).await,
        rules::SQL_AUTOMATED_BACKUPS
    ));

    let mut retains_14 = compliant();
    retains_14.set(
        url("sql"),
        Ok(json!({ "items": [{
            "name": "orders",
            "settings": {
                "backupConfiguration": {
                    "enabled": true,
                    "backupRetentionSettings": {
                        "retentionUnit": "COUNT",
                        "retainedBackups": 14
                    }
                }
            }
        }] })),
    );
    assert!(passed(
        &run(&retains_14, &require_14).await,
        rules::SQL_AUTOMATED_BACKUPS
    ));

    let mut missing_retention = compliant();
    missing_retention.set(
        url("sql"),
        Ok(json!({ "items": [{
            "name": "orders",
            "settings": { "backupConfiguration": { "enabled": true } }
        }] })),
    );
    assert!(insufficient(
        &run(&missing_retention, &require_14).await,
        rules::SQL_AUTOMATED_BACKUPS,
        CoverageReason::SourceUnavailable
    ));

    // Insufficient evidence when Cloud SQL Admin API is disabled, denied, or rate-limited.
    for (error, reason) in [
        (SourceError::ApiDisabled, CoverageReason::SourceUnavailable),
        (
            SourceError::PermissionDenied,
            CoverageReason::MissingPermission,
        ),
        (SourceError::RateLimited, CoverageReason::RateLimit),
    ] {
        let mut source = compliant();
        source.set(url("sql"), Err(error));
        assert!(insufficient(
            &run(&source, &Parameters::default()).await,
            rules::SQL_AUTOMATED_BACKUPS,
            reason
        ));
    }
}

#[tokio::test]
async fn critical_kms_key_not_public_pass_fail_keyring_and_gaps() {
    let key_ring = format!("projects/{PROJECT}/locations/{LOCATION}/keyRings/prod-ring");
    let crypto_key = format!("{key_ring}/cryptoKeys/prod-key");
    let kr_policy = format!("{CLOUD_KMS}/{key_ring}:getIamPolicy?options.requestedPolicyVersion=3");
    let ck_policy =
        format!("{CLOUD_KMS}/{crypto_key}:getIamPolicy?options.requestedPolicyVersion=3");

    // Pass when all key rings and crypto keys have private policies.
    assert!(passed(
        &run(&compliant(), &Parameters::default()).await,
        rules::KMS_KEY_NOT_PUBLIC
    ));

    // Fail when a crypto key binds allUsers.
    let mut public_key = compliant();
    public_key.set(
        ck_policy.as_str(),
        Ok(json!({
            "bindings": [{
                "role": "roles/cloudkms.cryptoKeyDecrypter",
                "members": ["allUsers"]
            }]
        })),
    );
    let key_results = run(&public_key, &Parameters::default()).await;
    assert!(failed(&key_results, rules::KMS_KEY_NOT_PUBLIC));
    assert!(
        observed(&key_results, rules::KMS_KEY_NOT_PUBLIC)
            .iter()
            .any(|(_, detail)| detail.contains(&crypto_key))
    );

    // Fail when a key ring binds allAuthenticatedUsers.
    let mut public_ring = compliant();
    public_ring.set(
        kr_policy.as_str(),
        Ok(json!({
            "bindings": [{
                "role": "roles/cloudkms.viewer",
                "members": ["allAuthenticatedUsers"]
            }]
        })),
    );
    let ring_results = run(&public_ring, &Parameters::default()).await;
    assert!(failed(&ring_results, rules::KMS_KEY_NOT_PUBLIC));
    assert!(
        observed(&ring_results, rules::KMS_KEY_NOT_PUBLIC)
            .iter()
            .any(|(_, detail)| detail.contains(&key_ring))
    );

    // Insufficient evidence when Cloud KMS API is disabled, denied, rate-limited, or policy read
    // fails.
    for (error, reason) in [
        (SourceError::ApiDisabled, CoverageReason::SourceUnavailable),
        (
            SourceError::PermissionDenied,
            CoverageReason::MissingPermission,
        ),
        (SourceError::RateLimited, CoverageReason::RateLimit),
    ] {
        let mut source = compliant();
        source.set(
            format!("{CLOUD_KMS}/projects/{PROJECT}/locations"),
            Err(error),
        );
        assert!(insufficient(
            &run(&source, &Parameters::default()).await,
            rules::KMS_KEY_NOT_PUBLIC,
            reason
        ));
    }

    let mut kr_gap = compliant();
    kr_gap.set(kr_policy.as_str(), Err(SourceError::PermissionDenied));
    let kr_gap_results = run(&kr_gap, &Parameters::default()).await;
    assert!(insufficient(
        &kr_gap_results,
        rules::KMS_KEY_NOT_PUBLIC,
        CoverageReason::MissingPermission
    ));
    assert!(
        observed(&kr_gap_results, rules::KMS_KEY_NOT_PUBLIC)
            .iter()
            .any(|(_, detail)| detail.contains(&key_ring))
    );

    let mut ck_gap = compliant();
    ck_gap.set(ck_policy.as_str(), Err(SourceError::RateLimited));
    let ck_gap_results = run(&ck_gap, &Parameters::default()).await;
    assert!(insufficient(
        &ck_gap_results,
        rules::KMS_KEY_NOT_PUBLIC,
        CoverageReason::RateLimit
    ));
    assert!(
        observed(&ck_gap_results, rules::KMS_KEY_NOT_PUBLIC)
            .iter()
            .any(|(_, detail)| detail.contains(&crypto_key))
    );

    // 313-14: duplicate KMS locations, key rings, and crypto keys (including project-ID +
    // project-number equivalents) are deduplicated before keyRings.list / cryptoKeys.list /
    // getIamPolicy calls.
    let num_ring = format!("projects/{PROJECT_NUMBER}/locations/{LOCATION}/keyRings/prod-ring");
    let num_key = format!("{num_ring}/cryptoKeys/prod-key");
    let rings_url = format!("{CLOUD_KMS}/projects/{PROJECT}/locations/{LOCATION}/keyRings");
    let keys_url = format!("{CLOUD_KMS}/{key_ring}/cryptoKeys");
    let mut dup_kms = compliant();
    dup_kms.set(
        format!("{CLOUD_KMS}/projects/{PROJECT}/locations"),
        Ok(json!({ "locations": [
            { "locationId": LOCATION },
            { "name": format!("projects/{PROJECT_NUMBER}/locations/{LOCATION}") }
        ] })),
    );
    dup_kms.set(
        rings_url.as_str(),
        Ok(json!({
            "keyRings": [{ "name": key_ring }],
            "nextPageToken": "r2"
        })),
    );
    dup_kms.set(
        format!("{rings_url}?pageToken=r2"),
        Ok(json!({
            "keyRings": [{ "name": key_ring }, { "name": num_ring }]
        })),
    );
    dup_kms.set(
        keys_url.as_str(),
        Ok(json!({
            "cryptoKeys": [{ "name": crypto_key }, { "name": num_key }]
        })),
    );
    assert!(passed(
        &run(&dup_kms, &Parameters::default()).await,
        rules::KMS_KEY_NOT_PUBLIC
    ));
    let kms_sent = dup_kms.sent();
    assert_eq!(
        kms_sent
            .iter()
            .filter(|req| req.url() == rings_url.as_str())
            .count(),
        1,
        "duplicate KMS locations must list key rings only once"
    );
    assert_eq!(
        kms_sent
            .iter()
            .filter(|req| req.url().contains("keyRings/prod-ring:getIamPolicy"))
            .count(),
        1,
        "duplicate KMS key rings must call getIamPolicy only once"
    );
    assert_eq!(
        kms_sent
            .iter()
            .filter(|req| req.url().contains("keyRings/prod-ring/cryptoKeys"))
            .filter(|req| !req.url().contains(":getIamPolicy"))
            .count(),
        1,
        "duplicate KMS key rings must list crypto keys only once"
    );
    assert_eq!(
        kms_sent
            .iter()
            .filter(|req| req.url().contains("cryptoKeys/prod-key:getIamPolicy"))
            .count(),
        1,
        "duplicate KMS crypto keys must call getIamPolicy only once"
    );
}

#[tokio::test]
async fn critical_bq_dataset_not_public_pass_fail_special_group_iam_member_and_gaps() {
    let datasets_url = format!("{BIGQUERY}/projects/{PROJECT}/datasets?all=true");
    let analytics_url =
        format!("{BIGQUERY}/projects/{PROJECT}/datasets/analytics?accessPolicyVersion=3");

    // Pass when access grants only projectOwners and userByEmail.
    let mut private_ds = compliant();
    private_ds.set(
        analytics_url.as_str(),
        Ok(json!({
            "datasetReference": { "projectId": PROJECT, "datasetId": "analytics" },
            "access": [
                { "role": "OWNER", "specialGroup": "projectOwners" },
                { "role": "READER", "userByEmail": "analyst@northwind.example" }
            ]
        })),
    );
    assert!(passed(
        &run(&private_ds, &Parameters::default()).await,
        rules::BQ_DATASET_NOT_PUBLIC
    ));

    // Fail on public specialGroup or public iamMember.
    for public_entry in [
        json!({ "role": "READER", "specialGroup": "allAuthenticatedUsers" }),
        json!({ "role": "READER", "iamMember": "allUsers" }),
        json!({ "role": "READER", "iamMember": "allAuthenticatedUsers" }),
    ] {
        let mut public_ds = compliant();
        public_ds.set(
            analytics_url.as_str(),
            Ok(json!({
                "datasetReference": { "projectId": PROJECT, "datasetId": "analytics" },
                "access": [
                    { "role": "OWNER", "specialGroup": "projectOwners" },
                    public_entry
                ]
            })),
        );
        let results = run(&public_ds, &Parameters::default()).await;
        assert!(failed(&results, rules::BQ_DATASET_NOT_PUBLIC));
        assert!(
            observed(&results, rules::BQ_DATASET_NOT_PUBLIC)
                .iter()
                .any(|(_, detail)| detail.contains("analytics"))
        );
    }

    // Insufficient evidence when BigQuery API is disabled, denied, rate-limited, or datasets.get
    // fails.
    for (error, reason) in [
        (SourceError::ApiDisabled, CoverageReason::SourceUnavailable),
        (
            SourceError::PermissionDenied,
            CoverageReason::MissingPermission,
        ),
        (SourceError::RateLimited, CoverageReason::RateLimit),
    ] {
        let mut source = compliant();
        source.set(datasets_url.as_str(), Err(error));
        assert!(insufficient(
            &run(&source, &Parameters::default()).await,
            rules::BQ_DATASET_NOT_PUBLIC,
            reason
        ));
    }

    // Missing bigquery.datasets.get permission: datasets.list returns HTTP 200 {} with no
    // error, so the project-level testIamPermissions probe must yield InsufficientEvidence rather
    // than a false pass.
    let mut missing_bq_perm = compliant();
    missing_bq_perm.set(datasets_url.as_str(), Ok(json!({})));
    missing_bq_perm.set(
        format!("{RM}/projects/{PROJECT}:testIamPermissions"),
        Ok(json!({ "permissions": [] })),
    );
    let missing_bq_results = run(&missing_bq_perm, &Parameters::default()).await;
    assert!(insufficient(
        &missing_bq_results,
        rules::BQ_DATASET_NOT_PUBLIC,
        CoverageReason::MissingPermission
    ));
    assert!(
        observed(&missing_bq_results, rules::BQ_DATASET_NOT_PUBLIC)
            .iter()
            .any(|(_, detail)| detail.contains("bigquery.datasets.get"))
    );

    for (error, reason) in [
        (
            SourceError::PermissionDenied,
            CoverageReason::MissingPermission,
        ),
        (SourceError::RateLimited, CoverageReason::RateLimit),
    ] {
        let mut get_gap = compliant();
        get_gap.set(analytics_url.as_str(), Err(error));
        let results = run(&get_gap, &Parameters::default()).await;
        assert!(insufficient(&results, rules::BQ_DATASET_NOT_PUBLIC, reason));
        assert!(
            observed(&results, rules::BQ_DATASET_NOT_PUBLIC)
                .iter()
                .any(|(_, detail)| detail.contains("analytics"))
        );
    }
}

#[tokio::test]
async fn critical_bq_dataset_not_public_lists_hidden_datasets_with_all_true() {
    let list_without_all = format!("{BIGQUERY}/projects/{PROJECT}/datasets");
    let list_with_all = format!("{BIGQUERY}/projects/{PROJECT}/datasets?all=true");
    let hidden_url =
        format!("{BIGQUERY}/projects/{PROJECT}/datasets/_public_staging?accessPolicyVersion=3");

    let mut source = compliant();
    // Simulate BigQuery's default `all=false` response omitting hidden `_`-prefixed datasets,
    // while `all=true` includes `_public_staging`.
    source.set(
        list_without_all.as_str(),
        Ok(json!({ "datasets": [{
            "datasetReference": { "projectId": PROJECT, "datasetId": "analytics" }
        }] })),
    );
    source.set(
        list_with_all.as_str(),
        Ok(json!({ "datasets": [
            { "datasetReference": { "projectId": PROJECT, "datasetId": "analytics" } },
            { "datasetReference": { "projectId": PROJECT, "datasetId": "_public_staging" } }
        ] })),
    );
    source.set(
        hidden_url.as_str(),
        Ok(json!({
            "datasetReference": { "projectId": PROJECT, "datasetId": "_public_staging" },
            "access": [
                { "role": "OWNER", "specialGroup": "projectOwners" },
                { "role": "READER", "iamMember": "allUsers" }
            ]
        })),
    );

    let results = run(&source, &Parameters::default()).await;
    assert!(failed(&results, rules::BQ_DATASET_NOT_PUBLIC));
    assert!(
        observed(&results, rules::BQ_DATASET_NOT_PUBLIC)
            .iter()
            .any(|(_, detail)| detail.contains("_public_staging") && detail.contains("allUsers"))
    );
    assert!(
        source.sent().iter().any(|req| req.url() == list_with_all),
        "datasets.list must request all=true to inspect hidden datasets"
    );
}

#[tokio::test]
async fn critical_bq_dataset_not_public_reads_conditional_access_at_policy_version_3() {
    let analytics_v1_url = format!("{BIGQUERY}/projects/{PROJECT}/datasets/analytics");
    let analytics_v3_url =
        format!("{BIGQUERY}/projects/{PROJECT}/datasets/analytics?accessPolicyVersion=3");

    let mut source = compliant();
    // Without `accessPolicyVersion=3`, BigQuery omits `condition` and appends
    // `_with_conditionalbinding_<hash>` to `role`.
    source.set(
        analytics_v1_url.as_str(),
        Ok(json!({
            "datasetReference": { "projectId": PROJECT, "datasetId": "analytics" },
            "access": [{
                "role": "roles/bigquery.dataViewer_with_conditionalbinding_7a34awqsda",
                "iamMember": "allAuthenticatedUsers"
            }]
        })),
    );
    source.set(
        analytics_v3_url.as_str(),
        Ok(json!({
            "datasetReference": { "projectId": PROJECT, "datasetId": "analytics" },
            "access": [{
                "role": "roles/bigquery.dataViewer",
                "iamMember": "allAuthenticatedUsers",
                "condition": {
                    "title": "Temporary public access",
                    "expression": "request.time < timestamp(\"2027-01-01T00:00:00Z\")"
                }
            }]
        })),
    );

    let results = run(&source, &Parameters::default()).await;
    assert!(failed(&results, rules::BQ_DATASET_NOT_PUBLIC));
    assert!(
        source
            .sent()
            .iter()
            .any(|req| req.url() == analytics_v3_url),
        "datasets.get must request accessPolicyVersion=3"
    );
    let details = observed(&results, rules::BQ_DATASET_NOT_PUBLIC);
    assert!(
        details.iter().any(|(_, detail)| {
            detail.contains("analytics")
                && detail.contains("allAuthenticatedUsers")
                && detail.contains("roles/bigquery.dataViewer")
                && detail.contains("Temporary public access")
                && detail.contains("request.time < timestamp")
                && !detail.contains("_with_conditionalbinding_")
        }),
        "expected conditional grant evidence with v3 role and condition: {details:?}"
    );
}

#[tokio::test]
async fn critical_bq_dataset_not_public_does_not_shadow_cross_project_or_duplicate_errors() {
    let datasets_url = format!("{BIGQUERY}/projects/{PROJECT}/datasets?all=true");
    let analytics_url =
        format!("{BIGQUERY}/projects/{PROJECT}/datasets/analytics?accessPolicyVersion=3");

    // Case 1: a cross-project entry sharing `datasetId = "analytics"` with a valid private
    // dataset in the target project must not be shadowed into a pass.
    let mut same_name_cross_project = compliant();
    same_name_cross_project.set(
        datasets_url.as_str(),
        Ok(json!({ "datasets": [
            { "datasetReference": { "projectId": PROJECT, "datasetId": "analytics" } },
            { "datasetReference": { "projectId": "other-project", "datasetId": "analytics" } }
        ] })),
    );
    let results = run(&same_name_cross_project, &Parameters::default()).await;
    assert!(insufficient(
        &results,
        rules::BQ_DATASET_NOT_PUBLIC,
        CoverageReason::SourceUnavailable
    ));
    assert!(
        observed(&results, rules::BQ_DATASET_NOT_PUBLIC)
            .iter()
            .any(|(_, detail)| detail.contains("other-project:analytics"))
    );
    assert!(
        !same_name_cross_project
            .sent()
            .iter()
            .any(|req| req.url().contains("other-project")),
        "outbound request must never interpolate cross-project dataset entry"
    );

    // Case 2: a malformed entry carrying only `id: "other-project:analytics"` (no
    // `datasetReference`) alongside a valid private `analytics` dataset must not be shadowed.
    let mut qualified_id_cross_project = compliant();
    qualified_id_cross_project.set(
        datasets_url.as_str(),
        Ok(json!({ "datasets": [
            { "datasetReference": { "projectId": PROJECT, "datasetId": "analytics" } },
            { "id": "other-project:analytics" }
        ] })),
    );
    let qualified_results = run(&qualified_id_cross_project, &Parameters::default()).await;
    assert!(insufficient(
        &qualified_results,
        rules::BQ_DATASET_NOT_PUBLIC,
        CoverageReason::SourceUnavailable
    ));

    // Case 3: a paginated listing that repeats `analytics` where the first `datasets.get`
    // succeeds (private) and the second fails (`RateLimited`) must not shadow the failure.
    struct DuplicatePageFetch {
        base: Recorded,
        analytics_url: String,
        analytics_calls: Mutex<usize>,
    }

    impl Fetch for DuplicatePageFetch {
        async fn fetch(&self, request: Request) -> Result<Value, SourceError> {
            if let Request::Get { url, .. } = &request
                && url == &self.analytics_url
            {
                let mut calls = self.analytics_calls.lock().unwrap();
                *calls += 1;
                if *calls == 2 {
                    return Err(SourceError::RateLimited);
                }
            }
            self.base.fetch(request).await
        }
    }

    let mut base = compliant();
    base.set(
        datasets_url.as_str(),
        Ok(json!({
            "datasets": [{
                "datasetReference": { "projectId": PROJECT, "datasetId": "analytics" }
            }],
            "nextPageToken": "page-2"
        })),
    );
    base.set(
        format!("{datasets_url}&pageToken=page-2"),
        Ok(json!({
            "datasets": [{
                "datasetReference": { "projectId": PROJECT, "datasetId": "analytics" }
            }]
        })),
    );
    let duplicate_fetch = DuplicatePageFetch {
        base,
        analytics_url,
        analytics_calls: Mutex::new(0),
    };
    let snapshot = collect::snapshot(
        &duplicate_fetch,
        project(),
        &mut AncestorPolicies::default(),
        None,
        now(),
    )
    .await;
    let duplicate_results = rules::results(&snapshot, &Parameters::default(), now(), now());
    assert_eq!(*duplicate_fetch.analytics_calls.lock().unwrap(), 2);
    assert!(insufficient(
        &duplicate_results,
        rules::BQ_DATASET_NOT_PUBLIC,
        CoverageReason::RateLimit
    ));
}

#[tokio::test]
async fn critical_collectors_reject_cross_project_and_traversal_resource_names() {
    let mut source = compliant();
    source.set(
        format!("{CLOUD_RUN_V1}/projects/{PROJECT}/locations"),
        Ok(json!({ "locations": [
            { "locationId": LOCATION },
            { "locationId": "../other" }
        ] })),
    );
    source.set(
        format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/{LOCATION}/services"),
        Ok(json!({ "services": [{
            "name": "projects/other-project/locations/us-central1/services/evil",
            "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"
        }] })),
    );
    source.set(
        format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
        Ok(json!({ "functions": [{
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/functions/invoice-fn"),
            "environment": "GEN_2",
            "serviceConfig": {
                "service": "projects/other-project/locations/us-central1/services/evil",
                "ingressSettings": "ALLOW_INTERNAL_ONLY"
            }
        }] })),
    );
    source.set(
        format!("{CLOUD_KMS}/projects/{PROJECT}/locations/{LOCATION}/keyRings"),
        Ok(json!({ "keyRings": [{
            "name": format!("projects/{PROJECT}/locations/{LOCATION}/keyRings/bad?query=1")
        }] })),
    );
    source.set(
        format!("{BIGQUERY}/projects/{PROJECT}/datasets?all=true"),
        Ok(json!({ "datasets": [
            { "datasetReference": { "projectId": "other-project", "datasetId": "stolen" } },
            { "datasetReference": { "projectId": PROJECT, "datasetId": "../escape" } }
        ] })),
    );

    let results = run(&source, &Parameters::default()).await;
    for rule in [
        rules::RUN_NO_PUBLIC_INVOKER,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        rules::KMS_KEY_NOT_PUBLIC,
        rules::BQ_DATASET_NOT_PUBLIC,
    ] {
        assert!(
            insufficient(&results, rule, CoverageReason::SourceUnavailable),
            "{} must return insufficient_evidence on untrusted resource names",
            rule.id
        );
    }
    let sent = source.sent();
    for bad in [
        "other-project",
        "../other",
        "../escape",
        "bad?query=1",
        "stolen",
    ] {
        assert!(
            !sent.iter().any(|req| req.url().contains(bad)),
            "outbound request must never interpolate untrusted segment {bad}: {sent:?}"
        );
    }
}

#[tokio::test]
async fn critical_collectors_accept_project_id_and_own_project_number_and_reject_other_projects() {
    // PO Decision 1: collect::projects reads Project.name ("projects/{number}") in both
    // Projects and Organization scopes.
    let proj_source = compliant();
    let from_projects =
        collect::projects(&proj_source, &Scope::Projects(vec![PROJECT.into()])).await;
    assert_eq!(
        from_projects.projects[0].number.as_deref(),
        Some(PROJECT_NUMBER)
    );
    let mut org_source = compliant();
    organization(&mut org_source);
    let from_org = collect::projects(&org_source, &Scope::Organization("1234".into())).await;
    assert_eq!(from_org.projects[0].number.as_deref(), Some(PROJECT_NUMBER));

    // Form 1 (project ID): baseline compliant() uses projects/{PROJECT}/... across all collectors.
    let id_results = read_project(&proj_source, &from_projects.projects[0]).await;
    for rule in [
        rules::RUN_NO_PUBLIC_INVOKER,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        rules::KMS_KEY_NOT_PUBLIC,
    ] {
        assert!(
            passed(&id_results, rule),
            "{} must pass with project-id resource names",
            rule.id
        );
    }

    // Form 2 (own project number): Cloud Run, Cloud Functions (v2 GEN_2 + backing service + mixed
    // v2 project-number / v1 project-id GEN_1 cross-check), and Cloud KMS accept
    // projects/{PROJECT_NUMBER}/... as read from Resource Manager in the same run.
    let num_api_svc = format!("projects/{PROJECT_NUMBER}/locations/{LOCATION}/services/api-svc");
    let num_fn_backing =
        format!("projects/{PROJECT_NUMBER}/locations/{LOCATION}/services/invoice-fn");
    let num_gen2_fn =
        format!("projects/{PROJECT_NUMBER}/locations/{LOCATION}/functions/invoice-fn");
    let num_gen1_fn = format!("projects/{PROJECT_NUMBER}/locations/{LOCATION}/functions/legacy-fn");
    let id_gen1_fn = format!("projects/{PROJECT}/locations/{LOCATION}/functions/legacy-fn");
    let num_kr = format!("projects/{PROJECT_NUMBER}/locations/{LOCATION}/keyRings/prod-ring");
    let num_ck = format!("{num_kr}/cryptoKeys/prod-key");

    let mut num_source = compliant();
    num_source.set(
        format!("{CLOUD_RUN_V1}/projects/{PROJECT}/locations"),
        Ok(json!({ "locations": [{
            "name": format!("projects/{PROJECT_NUMBER}/locations/{LOCATION}")
        }] })),
    );
    num_source.set(
        format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/{LOCATION}/services"),
        Ok(json!({ "services": [
            {
                "name": num_api_svc,
                "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
                "invokerIamDisabled": false
            },
            {
                "name": num_fn_backing,
                "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY",
                "invokerIamDisabled": false
            }
        ] })),
    );
    num_source.set(
        format!("{CLOUD_RUN_V2}/{num_api_svc}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({ "etag": "num-run-1", "bindings": [] })),
    );
    num_source.set(
        format!("{CLOUD_RUN_V2}/{num_fn_backing}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({ "etag": "num-run-2", "bindings": [] })),
    );
    num_source.set(
        format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
        Ok(json!({ "functions": [
            {
                "name": num_gen2_fn,
                "environment": "GEN_2",
                "serviceConfig": {
                    "service": num_fn_backing,
                    "ingressSettings": "ALLOW_INTERNAL_ONLY"
                }
            },
            {
                "name": num_gen1_fn,
                "environment": "GEN_1",
                "serviceConfig": { "ingressSettings": "ALLOW_INTERNAL_ONLY" }
            }
        ] })),
    );
    num_source.set(
        format!("{CLOUD_FUNCTIONS_V1}/projects/{PROJECT}/locations/-/functions"),
        Ok(json!({ "functions": [{
            "name": id_gen1_fn,
            "httpsTrigger": { "url": "https://example.invalid/legacy-fn" },
            "ingressSettings": "ALLOW_INTERNAL_ONLY"
        }] })),
    );
    num_source.set(
        format!("{CLOUD_FUNCTIONS}/{num_gen2_fn}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({ "etag": "num-fn-2", "bindings": [] })),
    );
    num_source.set(
        format!("{CLOUD_FUNCTIONS_V1}/{num_gen1_fn}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({ "etag": "num-fn-1", "bindings": [] })),
    );
    num_source.set(
        format!("{CLOUD_KMS}/projects/{PROJECT}/locations"),
        Ok(json!({ "locations": [{
            "name": format!("projects/{PROJECT_NUMBER}/locations/{LOCATION}")
        }] })),
    );
    num_source.set(
        format!("{CLOUD_KMS}/projects/{PROJECT}/locations/{LOCATION}/keyRings"),
        Ok(json!({ "keyRings": [{ "name": num_kr }] })),
    );
    num_source.set(
        format!("{CLOUD_KMS}/{num_kr}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({ "etag": "num-kr", "bindings": [] })),
    );
    num_source.set(
        format!("{CLOUD_KMS}/{num_kr}/cryptoKeys"),
        Ok(json!({ "cryptoKeys": [{ "name": num_ck }] })),
    );
    num_source.set(
        format!("{CLOUD_KMS}/{num_ck}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({ "etag": "num-ck", "bindings": [] })),
    );

    let num_results = run(&num_source, &Parameters::default()).await;
    for rule in [
        rules::RUN_NO_PUBLIC_INVOKER,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        rules::KMS_KEY_NOT_PUBLIC,
    ] {
        assert!(
            passed(&num_results, rule),
            "{} must pass when responses use own project number {PROJECT_NUMBER}",
            rule.id
        );
    }

    // Public findings under own project number still fail (and allowlist with project ID matches).
    let mut num_public = num_source;
    num_public.set(
        format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/{LOCATION}/services"),
        Ok(json!({ "services": [
            {
                "name": num_api_svc,
                "ingress": "INGRESS_TRAFFIC_ALL",
                "invokerIamDisabled": false
            },
            {
                "name": num_fn_backing,
                "ingress": "INGRESS_TRAFFIC_ALL",
                "invokerIamDisabled": false
            }
        ] })),
    );
    num_public.set(
        format!("{CLOUD_RUN_V2}/{num_api_svc}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({
            "etag": "num-run-pub",
            "bindings": [{ "role": "roles/run.invoker", "members": ["allUsers"] }]
        })),
    );
    num_public.set(
        format!("{CLOUD_RUN_V2}/{num_fn_backing}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({
            "etag": "num-fn-pub",
            "bindings": [{ "role": "roles/run.invoker", "members": ["allUsers"] }]
        })),
    );
    num_public.set(
        format!("{CLOUD_KMS}/{num_ck}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({
            "etag": "num-ck-pub",
            "bindings": [{ "role": "roles/cloudkms.cryptoKeyDecrypter", "members": ["allUsers"] }]
        })),
    );
    let num_fail = run(&num_public, &Parameters::default()).await;
    for rule in [
        rules::RUN_NO_PUBLIC_INVOKER,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        rules::KMS_KEY_NOT_PUBLIC,
    ] {
        assert!(
            failed(&num_fail, rule),
            "{} must fail on public resource under own project number",
            rule.id
        );
    }
    let allow_by_id = Parameters {
        intentionally_public_services: vec![
            format!("projects/{PROJECT}/locations/{LOCATION}/services/api-svc"),
            format!("projects/{PROJECT}/locations/{LOCATION}/services/invoice-fn"),
        ],
        intentionally_public_functions: vec![format!(
            "projects/{PROJECT}/locations/{LOCATION}/functions/invoice-fn"
        )],
        ..Parameters::default()
    };
    let num_allowed = run(&num_public, &allow_by_id).await;
    assert!(passed(&num_allowed, rules::RUN_NO_PUBLIC_INVOKER));
    assert!(passed(&num_allowed, rules::FUNCTIONS_NO_PUBLIC_INVOKER));

    // Foreign project (both foreign project ID and foreign project number) is always rejected
    // without issuing any outbound request referencing the foreign project.
    for foreign in ["other-project", "999999999999"] {
        let mut foreign_source = compliant();
        foreign_source.set(
            format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/{LOCATION}/services"),
            Ok(json!({ "services": [{
                "name": format!("projects/{foreign}/locations/{LOCATION}/services/evil"),
                "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"
            }] })),
        );
        foreign_source.set(
            format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
            Ok(json!({ "functions": [{
                "name": format!("projects/{PROJECT}/locations/{LOCATION}/functions/invoice-fn"),
                "environment": "GEN_2",
                "serviceConfig": {
                    "service": format!("projects/{foreign}/locations/{LOCATION}/services/evil"),
                    "ingressSettings": "ALLOW_INTERNAL_ONLY"
                }
            }] })),
        );
        foreign_source.set(
            format!("{CLOUD_KMS}/projects/{PROJECT}/locations/{LOCATION}/keyRings"),
            Ok(json!({ "keyRings": [{
                "name": format!("projects/{foreign}/locations/{LOCATION}/keyRings/evil")
            }] })),
        );
        let foreign_results = run(&foreign_source, &Parameters::default()).await;
        for rule in [
            rules::RUN_NO_PUBLIC_INVOKER,
            rules::FUNCTIONS_NO_PUBLIC_INVOKER,
            rules::KMS_KEY_NOT_PUBLIC,
        ] {
            assert!(
                insufficient(&foreign_results, rule, CoverageReason::SourceUnavailable),
                "{} must reject foreign project {foreign}",
                rule.id
            );
        }
        assert!(
            !foreign_source
                .sent()
                .iter()
                .any(|req| req.url().contains(foreign)),
            "outbound requests must never target foreign project {foreign}"
        );
    }

    // Without a Resource Manager project number, numeric project names are rejected.
    let mut no_number = compliant();
    no_number.set(url("project"), Err(SourceError::PermissionDenied));
    no_number.set(
        format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/{LOCATION}/services"),
        Ok(json!({ "services": [{
            "name": num_api_svc,
            "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"
        }] })),
    );
    assert!(insufficient(
        &run(&no_number, &Parameters::default()).await,
        rules::RUN_NO_PUBLIC_INVOKER,
        CoverageReason::SourceUnavailable
    ));
    assert!(
        !no_number
            .sent()
            .iter()
            .any(|req| req.url().contains(PROJECT_NUMBER)),
        "numeric project name must not be queried when Resource Manager did not supply project number"
    );
}

#[tokio::test]
async fn all_google_cloud_rules_export_and_replay_offline_to_the_same_outcome() {
    let pass_results = run_with_e8(&compliant(), &Parameters::default(), &full_e8_settings()).await;
    assert_eq!(pass_results.len(), RULES.len());

    // Build a failing fixture where all 8 critical rules fail.
    let mut failing = compliant();
    let api_svc = format!("projects/{PROJECT}/locations/{LOCATION}/services/api-svc");
    let fn_name = format!("projects/{PROJECT}/locations/{LOCATION}/functions/invoice-fn");
    let fn_backing_svc = format!("projects/{PROJECT}/locations/{LOCATION}/services/invoice-fn");
    let crypto_key =
        format!("projects/{PROJECT}/locations/{LOCATION}/keyRings/prod-ring/cryptoKeys/prod-key");
    failing.set(
        url("policy"),
        Ok(json!({
            "bindings": [{
                "role": "roles/owner",
                "members": [format!("serviceAccount:{ACCOUNT}")]
            }],
            "auditConfigs": [{
                "service": "allServices",
                "auditLogConfigs": [{ "logType": "ADMIN_READ" }]
            }]
        })),
    );
    failing.set(
        url("firewalls"),
        Ok(json!({ "items": [{
            "name": "open-8080",
            "network": "global/networks/production",
            "direction": "INGRESS",
            "sourceRanges": ["0.0.0.0/0"],
            "allowed": [{ "IPProtocol": "tcp", "ports": ["8080"] }]
        }] })),
    );
    failing.set(
        format!("{CLOUD_RUN_V2}/projects/{PROJECT}/locations/{LOCATION}/services"),
        Ok(json!({ "services": [
            {
                "name": api_svc,
                "ingress": "INGRESS_TRAFFIC_ALL",
                "invokerIamDisabled": false
            },
            {
                "name": fn_backing_svc,
                "ingress": "INGRESS_TRAFFIC_ALL",
                "invokerIamDisabled": false
            }
        ] })),
    );
    failing.set(
        format!("{CLOUD_RUN_V2}/{api_svc}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({
            "etag": "run-fail",
            "bindings": [{ "role": "roles/run.invoker", "members": ["allUsers"] }]
        })),
    );
    failing.set(
        format!("{CLOUD_FUNCTIONS}/projects/{PROJECT}/locations/-/functions"),
        Ok(json!({ "functions": [{
            "name": fn_name,
            "state": "ACTIVE",
            "environment": "GEN_2",
            "buildConfig": { "runtime": "python312" },
            "serviceConfig": {
                "service": fn_backing_svc,
                "ingressSettings": "ALLOW_ALL"
            }
        }] })),
    );
    failing.set(
        format!("{CLOUD_FUNCTIONS}/{fn_name}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({
            "etag": "fn-fail",
            "bindings": [{ "role": "roles/cloudfunctions.invoker", "members": ["allUsers"] }]
        })),
    );
    failing.set(
        url("sql"),
        Ok(json!({ "items": [{
            "name": "orders",
            "settings": { "backupConfiguration": { "enabled": false } }
        }] })),
    );
    failing.set(
        format!("{CLOUD_KMS}/{crypto_key}:getIamPolicy?options.requestedPolicyVersion=3"),
        Ok(json!({
            "bindings": [{ "role": "roles/cloudkms.cryptoKeyDecrypter", "members": ["allUsers"] }]
        })),
    );
    failing.set(
        format!("{BIGQUERY}/projects/{PROJECT}/datasets/analytics?accessPolicyVersion=3"),
        Ok(json!({
            "datasetReference": { "projectId": PROJECT, "datasetId": "analytics" },
            "access": [{ "role": "READER", "specialGroup": "allAuthenticatedUsers" }]
        })),
    );
    let fail_results = run_with_e8(&failing, &Parameters::default(), &full_e8_settings()).await;
    for rule in [
        rules::AUDIT_LOGS_DATA_ACCESS,
        rules::IAM_SA_NO_ADMIN_ROLES,
        rules::FW_NO_PUBLIC_ALL_PORTS,
        rules::RUN_NO_PUBLIC_INVOKER,
        rules::FUNCTIONS_NO_PUBLIC_INVOKER,
        rules::SQL_AUTOMATED_BACKUPS,
        rules::KMS_KEY_NOT_PUBLIC,
        rules::BQ_DATASET_NOT_PUBLIC,
    ] {
        assert!(failed(&fail_results, rule), "{} should fail", rule.id);
    }

    let insufficient_results = run(&Recorded::default(), &Parameters::default()).await;
    assert_eq!(insufficient_results.len(), RULES.len());

    for result in pass_results
        .iter()
        .chain(fail_results.iter())
        .chain(insufficient_results.iter())
    {
        assert!(
            crate::connector_contract::portable::fits("northwind", result),
            "{} export exceeded portable size limit",
            result.collection().rule.id
        );
        let bundle = crate::connector_contract::portable::export("northwind", result).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let digest = open_compliance_google_workspace::portable::digest(&bytes);
        let verified = crate::connector_contract::portable::verify_judged(
            bytes.as_slice(),
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(verified.check_id, bundle.check_id);
        assert_eq!(verified.outcome, result.outcome());
    }
}

#[test]
fn critical_test_settings_parse_valid_values_and_refusals_name_each_setting() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let base = [
        ("WORKSPACE", "northwind"),
        ("PROJECTS", "northwind-prod-421"),
        (
            "SERVICE_ACCOUNT",
            "oc-reader@northwind-ops.iam.gserviceaccount.com",
        ),
    ];
    let load = |pairs: &[(&str, &str)]| {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        super::Config::from_settings(&policy, true, |key| map.get(key).cloned())
    };

    // Valid values for all 8 critical settings parse and normalize as expected.
    let mut valid_pairs = base.to_vec();
    valid_pairs.extend_from_slice(&[
        (
            "REQUIRED_AUDIT_LOG_TYPES",
            "data_write, ADMIN_READ, admin_read",
        ),
        (
            "ALLOWED_PUBLIC_PROTOCOL_PORTS",
            "ICMP, 6:443, tcp:80-81, 17:53, 50, 51, 4, 58, 132:22",
        ),
        (
            "EXEMPT_FIREWALL_RULES",
            "GKE-Allow-LB, allow-hc, gke-allow-lb",
        ),
        (
            "PUBLIC_CLOUD_RUN_SERVICES",
            "australia-southeast1/Public-Web, status",
        ),
        (
            "CLOUD_RUN_NON_PUBLIC_INGRESS",
            "ingress_traffic_internal_only, INGRESS_TRAFFIC_NONE",
        ),
        (
            "PUBLIC_FUNCTIONS",
            "australia-southeast1/Webhook, public-ping",
        ),
        (
            "FUNCTIONS_NON_PUBLIC_INGRESS",
            "allow_internal_only, ALLOW_INTERNAL_AND_GCLB",
        ),
        ("SQL_MIN_RETAINED_BACKUPS", "14"),
    ]);
    let parsed = load(&valid_pairs).unwrap().unwrap();
    assert_eq!(
        parsed.parameters.required_audit_log_types,
        ["ADMIN_READ", "DATA_WRITE"]
    );
    assert_eq!(
        parsed.parameters.allowed_public_protocol_ports,
        [
            "ah",
            "esp",
            "icmp",
            "icmpv6",
            "ipip",
            "sctp:22",
            "tcp:443",
            "tcp:80-81",
            "udp:53"
        ]
    );
    assert_eq!(
        parsed.parameters.exempt_firewall_rules,
        ["allow-hc", "gke-allow-lb"]
    );
    assert_eq!(
        parsed.parameters.intentionally_public_services,
        ["australia-southeast1/public-web", "status"]
    );
    assert_eq!(
        parsed.parameters.cloud_run_non_public_ingress,
        ["INGRESS_TRAFFIC_INTERNAL_ONLY", "INGRESS_TRAFFIC_NONE"]
    );
    assert_eq!(
        parsed.parameters.intentionally_public_functions,
        ["australia-southeast1/webhook", "public-ping"]
    );
    assert_eq!(
        parsed.parameters.functions_non_public_ingress,
        ["ALLOW_INTERNAL_AND_GCLB", "ALLOW_INTERNAL_ONLY"]
    );
    assert_eq!(parsed.parameters.min_retained_sql_backups, Some(14));

    // Empty lists are accepted for optional exemption/public allowlist parameters.
    let mut empty_lists = base.to_vec();
    empty_lists.extend_from_slice(&[
        ("EXEMPT_FIREWALL_RULES", " , "),
        ("PUBLIC_CLOUD_RUN_SERVICES", ""),
        ("PUBLIC_FUNCTIONS", "   "),
    ]);
    let parsed_empty = load(&empty_lists).unwrap().unwrap();
    assert!(parsed_empty.parameters.exempt_firewall_rules.is_empty());
    assert!(
        parsed_empty
            .parameters
            .intentionally_public_services
            .is_empty()
    );
    assert!(
        parsed_empty
            .parameters
            .intentionally_public_functions
            .is_empty()
    );

    // Setting any of the 8 critical settings alone without workspace/scope/credentials is refused.
    for setting in [
        "REQUIRED_AUDIT_LOG_TYPES",
        "ALLOWED_PUBLIC_PROTOCOL_PORTS",
        "EXEMPT_FIREWALL_RULES",
        "PUBLIC_CLOUD_RUN_SERVICES",
        "CLOUD_RUN_NON_PUBLIC_INGRESS",
        "PUBLIC_FUNCTIONS",
        "FUNCTIONS_NON_PUBLIC_INGRESS",
        "SQL_MIN_RETAINED_BACKUPS",
    ] {
        assert!(
            load(&[(setting, "value")]).is_err(),
            "{setting} alone must trigger configuration validation"
        );
    }

    // Invalid values refuse startup and name the exact OPEN_COMPLIANCE_GCP_* setting.
    for (setting, bad_value) in [
        ("REQUIRED_AUDIT_LOG_TYPES", "ADMIN_READ, BOGUS"),
        ("REQUIRED_AUDIT_LOG_TYPES", " , "),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", " , "),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", "tcp:99999"),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", "tcp:500-400"),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", "-bad:80"),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", "all:443"),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", "all:80-443"),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", "icmp:8"),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", "1:8"),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", "esp:500"),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", "50:500"),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", "ah:1"),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", "ipip:4"),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", "58:128"),
        ("ALLOWED_PUBLIC_PROTOCOL_PORTS", "icmpv6:128"),
        (
            "CLOUD_RUN_NON_PUBLIC_INGRESS",
            "INGRESS_TRAFFIC_UNSPECIFIED",
        ),
        ("CLOUD_RUN_NON_PUBLIC_INGRESS", "INGRESS_TRAFFIC_ALL"),
        (
            "CLOUD_RUN_NON_PUBLIC_INGRESS",
            "INGRESS_TRAFFIC_INTERNAL_ONLY, INGRESS_TRAFFIC_ALL",
        ),
        ("CLOUD_RUN_NON_PUBLIC_INGRESS", " "),
        (
            "FUNCTIONS_NON_PUBLIC_INGRESS",
            "INGRESS_SETTINGS_UNSPECIFIED",
        ),
        ("FUNCTIONS_NON_PUBLIC_INGRESS", "ALLOW_ALL"),
        (
            "FUNCTIONS_NON_PUBLIC_INGRESS",
            "ALLOW_INTERNAL_ONLY, ALLOW_ALL",
        ),
        ("FUNCTIONS_NON_PUBLIC_INGRESS", " "),
        ("SQL_MIN_RETAINED_BACKUPS", "0"),
        ("SQL_MIN_RETAINED_BACKUPS", "-5"),
        ("SQL_MIN_RETAINED_BACKUPS", "seven"),
    ] {
        let mut pairs = base.to_vec();
        pairs.push((setting, bad_value));
        let message = load(&pairs).err().unwrap().to_string();
        assert!(
            message.contains(&format!("OPEN_COMPLIANCE_GCP_{setting}")),
            "refusal for {setting}={bad_value:?} did not name its setting: {message}"
        );
    }
}

#[test]
fn setup_script_and_connector_doc_list_critical_apis_role_and_settings() {
    let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root");
    let script = std::fs::read_to_string(repo_root.join("deploy/gcp/setup-read-only.sh"))
        .expect("read deploy/gcp/setup-read-only.sh");
    let doc = std::fs::read_to_string(repo_root.join("docs/connector-setup.md"))
        .expect("read docs/connector-setup.md");

    for required in [
        "roles/bigquery.metadataViewer",
        "run.googleapis.com",
        "cloudfunctions.googleapis.com",
        "cloudkms.googleapis.com",
        "bigquery.googleapis.com",
        "essentialcontacts.googleapis.com",
        "monitoring.googleapis.com",
    ] {
        assert!(
            script.contains(required),
            "deploy/gcp/setup-read-only.sh must list {required}"
        );
        assert!(
            doc.contains(required),
            "docs/connector-setup.md must list {required}"
        );
    }

    for setting in [
        "OPEN_COMPLIANCE_GCP_REQUIRED_AUDIT_LOG_TYPES",
        "OPEN_COMPLIANCE_GCP_ALLOWED_PUBLIC_PROTOCOL_PORTS",
        "OPEN_COMPLIANCE_GCP_EXEMPT_FIREWALL_RULES",
        "OPEN_COMPLIANCE_GCP_PUBLIC_CLOUD_RUN_SERVICES",
        "OPEN_COMPLIANCE_GCP_CLOUD_RUN_NON_PUBLIC_INGRESS",
        "OPEN_COMPLIANCE_GCP_PUBLIC_FUNCTIONS",
        "OPEN_COMPLIANCE_GCP_FUNCTIONS_NON_PUBLIC_INGRESS",
        "OPEN_COMPLIANCE_GCP_SQL_MIN_RETAINED_BACKUPS",
    ] {
        assert!(
            doc.contains(setting),
            "docs/connector-setup.md must document {setting}"
        );
    }
}

#[tokio::test]
async fn unset_essential_eight_settings_record_setting_not_set_and_blocking_settings() {
    let source = compliant();
    let results = run(&source, &Parameters::default()).await;

    let expected: [(RuleIdentity, &[&str]); 8] = [
        (
            rules::BACKUPDR_VAULT_IAM_CONTROLS,
            &["approved_backup_admin_principals"],
        ),
        (
            rules::OSCONFIG_APP_CONTROL_POLICIES,
            &["app_control_policy_assignment_ids"],
        ),
        (
            rules::BACKUPDR_PLAN_COVERAGE_AND_JOBS,
            &["min_backup_retention_days", "max_backup_age_hours"],
        ),
        (
            rules::BACKUPDR_RESTORE_OPERATIONS,
            &["restore_test_interval_days"],
        ),
        (
            rules::BACKUPDR_VAULT_IMMUTABILITY_LOCK,
            &["min_backup_retention_days"],
        ),
        (
            rules::BACKUPDR_VAULT_SECURITY_AND_RESILIENCE,
            &[
                "require_backup_vault_cmek",
                "allowed_backup_vault_locations",
            ],
        ),
        (
            rules::CLOUD_LOGGING_APP_CONTROL_EVENTS,
            &["app_control_log_window_hours"],
        ),
        (rules::STORAGE_BUCKET_LOCK_IMMUTABILITY, &["backup_buckets"]),
    ];

    for (rule, expected_blocking) in expected {
        let result = results
            .iter()
            .find(|r| r.collection().rule.id == rule.id)
            .unwrap_or_else(|| panic!("missing result for {}", rule.id));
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
        assert_eq!(result.blocking_settings(), expected_blocking, "{}", rule.id);
    }

    let bucket_no_days =
        EssentialEightSettings::defaults().with_backup_buckets(&["northwind-invoices"]);
    let bucket_results = run_with_e8(&source, &Parameters::default(), &bucket_no_days).await;
    let bucket_res = bucket_results
        .iter()
        .find(|r| r.collection().rule.id == rules::STORAGE_BUCKET_LOCK_IMMUTABILITY.id)
        .unwrap();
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
        ["min_backup_retention_days"]
    );

    let vault_no_cmek =
        EssentialEightSettings::defaults().with_allowed_backup_vault_locations(&[LOCATION]);
    let vault_results = run_with_e8(&source, &Parameters::default(), &vault_no_cmek).await;
    let vault_res = vault_results
        .iter()
        .find(|r| r.collection().rule.id == rules::BACKUPDR_VAULT_SECURITY_AND_RESILIENCE.id)
        .unwrap();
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
    assert_eq!(vault_res.blocking_settings(), ["require_backup_vault_cmek"]);
}

/// A local TLS stand-in for Google's OAuth2 token endpoint and all allowlisted Google Cloud REST
/// API hosts, served under their real hostnames to a client that trusts its test authority.
mod fake_google {
    use std::{
        io,
        net::SocketAddr,
        path::Path,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    use base64::Engine;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use rustls::{
        ServerConfig,
        crypto::ring,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    };
    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        task::JoinHandle,
    };
    use tokio_rustls::TlsAcceptor;
    use tracing_subscriber::fmt::MakeWriter;

    use super::{PROJECT, Recorded, SourceError};

    pub(super) const READ_ONLY_BEARER: &str = "ya29.sentinel-gcp-readonly-token-7f4e2a91";
    pub(super) const PLATFORM_BEARER: &str = "ya29.sentinel-gcp-platform-token-3c8b1d54";
    pub(super) const SENTINEL_CLIENT_EMAIL: &str =
        "sentinel-sa-9f3c7e@northwind-prod-421.iam.gserviceaccount.com";
    pub(super) const SENTINEL_PRIVATE_KEY_ID: &str = "sentinel-key-id-8b2d4a";
    pub(super) const SENTINEL_OAUTH_ERROR: &str = "sentinel-oauth-error-secret-x9k2";
    pub(super) const SENTINEL_API_ERROR: &str = "sentinel-api-error-secret-m4p7";
    pub(super) const KEY_FILE_NAME: &str = "sentinel-gcp-sa-key-9f3c7e.json";
    pub(super) const VERIFY_KEY_FILE_NAME: &str = "sentinel-gcp-verify-key-5a1d9c.json";
    pub(super) const BAD_KEY_FILE_NAME: &str = "sentinel-gcp-bad-key-2e6f1b.json";

    const HOSTS: [&str; 22] = [
        "oauth2.googleapis.com",
        "iamcredentials.googleapis.com",
        "cloudresourcemanager.googleapis.com",
        "iam.googleapis.com",
        "storage.googleapis.com",
        "compute.googleapis.com",
        "sqladmin.googleapis.com",
        "backupdr.googleapis.com",
        "osconfig.googleapis.com",
        "serviceusage.googleapis.com",
        "websecurityscanner.googleapis.com",
        "securitycenter.googleapis.com",
        "logging.googleapis.com",
        "cloudfunctions.googleapis.com",
        "run.googleapis.com",
        "cloudkms.googleapis.com",
        "bigquery.googleapis.com",
        "appengine.googleapis.com",
        "container.googleapis.com",
        "essentialcontacts.googleapis.com",
        "securitycentermanagement.googleapis.com",
        "monitoring.googleapis.com",
    ];

    #[derive(Clone, Debug)]
    pub(super) struct CapturedRequest {
        pub(super) method: String,
        pub(super) host: String,
        pub(super) path: String,
        pub(super) authorization: Option<String>,
        pub(super) body: String,
    }

    pub(super) struct FakeGoogle {
        address: SocketAddr,
        authority: Vec<u8>,
        refuse_tokens: Arc<AtomicBool>,
        pub(super) requests: Arc<Mutex<Vec<CapturedRequest>>>,
        task: JoinHandle<()>,
    }

    impl Drop for FakeGoogle {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl FakeGoogle {
        pub(super) fn set_refuse_tokens(&self, refuse: bool) {
            self.refuse_tokens.store(refuse, Ordering::SeqCst);
        }

        pub(super) fn client(&self) -> reqwest::Client {
            let mut builder = reqwest::Client::builder()
                .timeout(open_compliance_google_workspace::REQUEST_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .add_root_certificate(reqwest::Certificate::from_der(&self.authority).unwrap());
            for host in HOSTS {
                builder = builder.resolve(host, self.address);
            }
            builder.build().unwrap()
        }

        pub(super) fn assertions(&self) -> Vec<String> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|req| {
                    req.host == "oauth2.googleapis.com"
                        && req.method == "POST"
                        && req.path == "/token"
                })
                .filter_map(|req| extract_assertion(&req.body))
                .collect()
        }
    }

    pub(super) fn extract_assertion(form_body: &str) -> Option<String> {
        url::form_urlencoded::parse(form_body.as_bytes())
            .find_map(|(k, v)| (k == "assertion").then(|| v.into_owned()))
    }

    fn answer(recorded: &Recorded, refuse_tokens: bool, req: &CapturedRequest) -> (u16, String) {
        if req.host == "oauth2.googleapis.com" && req.method == "POST" && req.path == "/token" {
            if refuse_tokens {
                return (
                    401,
                    json!({
                        "error": "invalid_grant",
                        "error_description": SENTINEL_OAUTH_ERROR
                    })
                    .to_string(),
                );
            }
            let assertion = extract_assertion(&req.body)
                .expect("token request must carry a signed JWT assertion");
            let header = jsonwebtoken::decode_header(&assertion).unwrap();
            assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
            let payload = assertion.split('.').nth(1).unwrap();
            let claims: Value = serde_json::from_slice(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(payload)
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(claims["iss"], SENTINEL_CLIENT_EMAIL);
            assert_eq!(claims["aud"], "https://oauth2.googleapis.com/token");
            let scope = claims["scope"].as_str().unwrap_or_default();
            let token = if scope.contains("cloud-platform.read-only") {
                READ_ONLY_BEARER
            } else {
                PLATFORM_BEARER
            };
            return (
                200,
                json!({
                    "access_token": token,
                    "token_type": "Bearer",
                    "expires_in": 3600
                })
                .to_string(),
            );
        }
        let full_url = format!("https://{}{}", req.host, req.path);
        let body_json = if req.body.is_empty() {
            None
        } else {
            serde_json::from_str::<Value>(&req.body).ok()
        };
        match recorded.response_for(&req.method, &full_url, body_json.as_ref()) {
            Ok(value) => (200, value.to_string()),
            Err(SourceError::Unauthenticated) => (
                401,
                json!({
                    "error": {
                        "code": 401,
                        "status": "UNAUTHENTICATED",
                        "message": format!("token rejected: {SENTINEL_API_ERROR}")
                    }
                })
                .to_string(),
            ),
            Err(SourceError::PermissionDenied) => (
                403,
                json!({
                    "error": {
                        "code": 403,
                        "status": "PERMISSION_DENIED",
                        "message": format!("denied: {SENTINEL_API_ERROR}")
                    }
                })
                .to_string(),
            ),
            Err(SourceError::ApiDisabled) => (
                403,
                json!({
                    "error": {
                        "code": 403,
                        "details": [{ "reason": "SERVICE_DISABLED" }]
                    }
                })
                .to_string(),
            ),
            Err(SourceError::NotFound) => (
                404,
                json!({ "error": { "code": 404, "status": "NOT_FOUND" } }).to_string(),
            ),
            Err(SourceError::RateLimited) => (
                429,
                json!({ "error": { "code": 429, "status": "RESOURCE_EXHAUSTED" } }).to_string(),
            ),
            Err(_) => (
                500,
                json!({
                    "error": {
                        "code": 500,
                        "status": "INTERNAL",
                        "message": format!("internal: {SENTINEL_API_ERROR}")
                    }
                })
                .to_string(),
            ),
        }
    }

    async fn read_http_request<S: AsyncReadExt + Unpin>(
        stream: &mut S,
    ) -> io::Result<Option<CapturedRequest>> {
        let mut received = Vec::new();
        let mut buffer = [0u8; 4096];
        let head_end = loop {
            let read = stream.read(&mut buffer).await?;
            if read == 0 {
                return Ok(None);
            }
            received.extend_from_slice(&buffer[..read]);
            if let Some(end) = received.windows(4).position(|window| window == b"\r\n\r\n") {
                break end + 4;
            }
        };
        let head = String::from_utf8_lossy(&received[..head_end]).into_owned();
        let length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        while received.len() < head_end + length {
            let read = stream.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            received.extend_from_slice(&buffer[..read]);
        }
        let mut line = head.lines().next().unwrap_or_default().split(' ');
        let method = line.next().unwrap_or_default().to_owned();
        let path = line.next().unwrap_or_default().to_owned();
        let host = head
            .lines()
            .find_map(|entry| {
                let (name, value) = entry.split_once(':')?;
                name.eq_ignore_ascii_case("host").then(|| {
                    let trimmed = value.trim();
                    trimmed.strip_suffix(":443").unwrap_or(trimmed).to_owned()
                })
            })
            .unwrap_or_default();
        let authorization = head.lines().find_map(|entry| {
            let (name, value) = entry.split_once(':')?;
            name.eq_ignore_ascii_case("authorization")
                .then(|| value.trim().to_owned())
        });
        let body_end = received.len().min(head_end + length);
        let body = String::from_utf8_lossy(&received[head_end..body_end]).into_owned();
        Ok(Some(CapturedRequest {
            method,
            host,
            path,
            authorization,
            body,
        }))
    }

    pub(super) async fn start(recorded: Recorded) -> FakeGoogle {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Google Cloud test authority");
        let authority_key = KeyPair::generate().unwrap();
        let authority = params.self_signed(&authority_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(HOSTS.map(str::to_owned).to_vec())
            .unwrap()
            .signed_by(&key, &authority, &authority_key)
            .unwrap();
        // rustls 0.23.48 deprecated the ring provider; Open Compliance builds on ring.
        #[allow(deprecated)]
        let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let recorded = Arc::new(recorded);
        let refuse_tokens = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (seen, refuse_flag) = (requests.clone(), refuse_tokens.clone());
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, recorded, seen, refuse_flag) = (
                    acceptor.clone(),
                    recorded.clone(),
                    seen.clone(),
                    refuse_flag.clone(),
                );
                tokio::spawn(async move {
                    if let Ok(mut stream) = acceptor.accept(tcp).await
                        && let Ok(Some(req)) = read_http_request(&mut stream).await
                    {
                        seen.lock().unwrap().push(req.clone());
                        let (status, body) =
                            answer(&recorded, refuse_flag.load(Ordering::SeqCst), &req);
                        let response = format!(
                            "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    }
                });
            }
        });
        FakeGoogle {
            address,
            authority: authority.der().to_vec(),
            refuse_tokens,
            requests,
            task,
        }
    }

    /// Plain-HTTP local token endpoint that refuses every token exchange with HTTP 401 and
    /// records the request body, used to drive `routes::verify` without contacting any external
    /// host.
    pub(super) struct RefusingTokenServer {
        pub(super) url: String,
        pub(super) requests: Arc<Mutex<Vec<String>>>,
        task: JoinHandle<()>,
    }

    impl Drop for RefusingTokenServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    pub(super) async fn start_refusing_token_server() -> RefusingTokenServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    if let Ok(Some(req)) = read_http_request(&mut tcp).await {
                        seen.lock().unwrap().push(req.body);
                        let reply = json!({
                            "error": "invalid_grant",
                            "error_description": SENTINEL_OAUTH_ERROR
                        })
                        .to_string();
                        let response = format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                            reply.len()
                        );
                        let _ = tcp.write_all(response.as_bytes()).await;
                        let _ = tcp.shutdown().await;
                    }
                });
            }
        });
        RefusingTokenServer {
            url: format!("http://{addr}/token"),
            requests,
            task,
        }
    }

    pub(super) fn rsa_private_key_pem() -> String {
        std::str::from_utf8(crate::test_support::rsa_private_key_pem())
            .unwrap()
            .to_owned()
    }

    pub(super) fn write_service_account_key(
        path: &Path,
        private_key_pem: &str,
        token_uri: Option<&str>,
    ) {
        let mut payload = json!({
            "type": "service_account",
            "project_id": PROJECT,
            "private_key_id": SENTINEL_PRIVATE_KEY_ID,
            "private_key": private_key_pem,
            "client_email": SENTINEL_CLIENT_EMAIL,
        });
        if let Some(uri) = token_uri {
            payload["token_uri"] = Value::String(uri.to_owned());
        }
        std::fs::write(path, serde_json::to_string_pretty(&payload).unwrap()).unwrap();
    }

    pub(super) fn pem_body_lines(pem: &str) -> Vec<String> {
        let lines: Vec<String> = pem
            .lines()
            .map(str::trim)
            .filter(|line| line.len() >= 16 && !line.starts_with("-----"))
            .map(str::to_owned)
            .collect();
        assert!(lines.len() > 10, "expected full RSA PEM key lines");
        lines
    }

    /// Log lines written while an instrumented future runs.
    #[derive(Clone, Default)]
    pub(super) struct Sink(pub(super) Arc<Mutex<Vec<u8>>>);

    pub(super) struct SinkWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for SinkWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Sink {
        type Writer = SinkWriter;

        fn make_writer(&'a self) -> Self::Writer {
            SinkWriter(self.0.clone())
        }
    }
}

#[tokio::test]
async fn receipts_and_exports_contain_no_credentials_or_secret_material() {
    use tracing::instrument::WithSubscriber;

    let directory = tempfile::tempdir().unwrap();
    let pem = fake_google::rsa_private_key_pem();
    let key_file = directory.path().join(fake_google::KEY_FILE_NAME);
    fake_google::write_service_account_key(&key_file, &pem, None);
    let key_file_str = key_file.to_string_lossy().into_owned();

    let bad_key_file = directory.path().join(fake_google::BAD_KEY_FILE_NAME);
    std::fs::write(
        &bad_key_file,
        format!(
            "{{\"client_email\":\"{}\",\"private_key\":\"not-a-valid-pem-{}\"}}",
            fake_google::SENTINEL_CLIENT_EMAIL,
            fake_google::SENTINEL_PRIVATE_KEY_ID,
        ),
    )
    .unwrap();
    let bad_key_file_str = bad_key_file.to_string_lossy().into_owned();
    let missing_key_file = directory
        .path()
        .join("sentinel-missing-gcp-key-7d4a1e.json");
    let missing_key_file_str = missing_key_file.to_string_lossy().into_owned();

    let fake = fake_google::start(compliant()).await;
    let client = fake.client();

    let mut error_recorded = Recorded::default();
    error_recorded.set(url("project"), Err(SourceError::Unauthenticated));
    error_recorded.set(url("policy"), Err(SourceError::PermissionDenied));
    let error_fake = fake_google::start(error_recorded).await;
    let error_client = error_fake.client();

    let sink = fake_google::Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();

    let (
        verify_projects,
        pass_results,
        unread_results,
        unauth_err,
        denied_err,
        refused_err,
        bad_key_err,
        missing_key_err,
        config_err,
    ) = async {
        tracing::debug!("google_cloud_secret_capture_probe");

        let tokens = super::auth::tokens(
            &client,
            &super::auth::Credentials::KeyFile(key_file.clone()),
        )
        .await
        .unwrap();
        let google = super::source::Google::new(client.clone(), tokens);
        let (verify_projects, _) =
            verify_with(&google, &Scope::Projects(vec![PROJECT.into()])).await;
        let e8 = full_e8_settings();
        // Resource Manager resolves the project number in a real run; Essential Contacts
        // reads the project by it.
        let numbered = Project {
            number: Some(PROJECT_NUMBER.into()),
            ..project()
        };
        let snapshot = collect::snapshot(
            &google,
            numbered,
            &mut AncestorPolicies::default(),
            e8.app_control_log_window_hours(),
            now(),
        )
        .await;
        let pass_results =
            rules::results_with_settings(&snapshot, &Parameters::default(), &e8, now(), now());

        // An unallowlisted host must be refused without sending any token.
        assert_eq!(
            google
                .fetch(Request::Get {
                    url: "https://evil.example/v1/projects/p".into(),
                    scope: TokenScope::ReadOnly,
                })
                .await,
            Err(SourceError::Unavailable)
        );

        // API 401/403 error paths carrying provider error text must not leak secrets.
        let err_tokens = super::auth::tokens(
            &error_client,
            &super::auth::Credentials::KeyFile(key_file.clone()),
        )
        .await
        .unwrap();
        let err_google = super::source::Google::new(error_client.clone(), err_tokens);
        let unauth_err = err_google
            .fetch(Request::Get {
                url: url("project"),
                scope: TokenScope::ReadOnly,
            })
            .await
            .unwrap_err();
        assert_eq!(unauth_err, SourceError::Unauthenticated);
        let denied_err = err_google
            .fetch(Request::Read {
                url: url("policy"),
                body: json!({}),
                scope: TokenScope::ReadOnly,
            })
            .await
            .unwrap_err();
        assert_eq!(denied_err, SourceError::PermissionDenied);
        let unread_results = rules::unread(&project(), unauth_err, now(), now());

        // Token-exchange refusal and unreadable key file paths must not leak secrets.
        fake.set_refuse_tokens(true);
        let refused_err = super::auth::tokens(
            &client,
            &super::auth::Credentials::KeyFile(key_file.clone()),
        )
        .await
        .err()
        .expect("refused token exchange must error");
        assert_eq!(refused_err, super::auth::AuthError::Refused);
        let bad_key_err = super::auth::tokens(
            &client,
            &super::auth::Credentials::KeyFile(bad_key_file.clone()),
        )
        .await
        .err()
        .expect("malformed key file must error");
        assert_eq!(bad_key_err, super::auth::AuthError::Unreadable);
        let missing_key_err = super::auth::tokens(
            &client,
            &super::auth::Credentials::KeyFile(missing_key_file.clone()),
        )
        .await
        .err()
        .expect("missing key file must error");
        assert_eq!(missing_key_err, super::auth::AuthError::Unreadable);

        // Config refusals do not echo credential file paths.
        let config_err = configure(
            &[
                ("WORKSPACE", "northwind"),
                ("PROJECTS", PROJECT),
                ("SERVICE_ACCOUNT", ACCOUNT),
                ("CREDENTIALS_FILE", &key_file_str),
            ],
            true,
            false,
        )
        .unwrap_err()
        .to_string();

        (
            verify_projects,
            pass_results,
            unread_results,
            unauth_err,
            denied_err,
            refused_err,
            bad_key_err,
            missing_key_err,
            config_err,
        )
    }
    .with_subscriber(subscriber)
    .await;

    assert_eq!(pass_results.len(), RULES.len());
    assert!(
        pass_results
            .iter()
            .all(|result| result.outcome() == Outcome::Passed),
        "all rules should pass over real TLS Google source"
    );

    // Confirm real credential-bearing requests actually carried the sentinel bearer tokens and
    // signed JWT assertions over HTTPS, and never embedded credentials in URLs.
    let captured = fake.requests.lock().unwrap().clone();
    assert!(
        captured.iter().any(|req| {
            req.authorization.as_deref()
                == Some(&format!("Bearer {}", fake_google::READ_ONLY_BEARER))
        }),
        "expected Google::fetch to send the read-only sentinel bearer token"
    );
    assert!(
        captured.iter().any(|req| {
            req.authorization.as_deref()
                == Some(&format!("Bearer {}", fake_google::PLATFORM_BEARER))
        }),
        "expected Google::fetch to send the platform sentinel bearer token"
    );
    assert!(captured.iter().all(|req| req.host != "evil.example"));
    for req in &captured {
        let parsed = url::Url::parse(&format!("https://{}{}", req.host, req.path)).unwrap();
        assert_eq!(parsed.scheme(), "https");
        assert!(parsed.username().is_empty());
        assert!(parsed.password().is_none());
    }

    let mut assertions = fake.assertions();
    assertions.extend(error_fake.assertions());
    assert!(
        assertions.len() >= 4,
        "expected signed RS256 JWT assertions on the wire"
    );

    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("google_cloud_secret_capture_probe"),
        "tracing subscriber must capture events from the credential-bearing paths"
    );

    let pem_lines = fake_google::pem_body_lines(&pem);
    let mut exact_sentinels: Vec<&str> = vec![
        &key_file_str,
        fake_google::KEY_FILE_NAME,
        &bad_key_file_str,
        fake_google::BAD_KEY_FILE_NAME,
        &missing_key_file_str,
        "PRIVATE KEY",
        "BEGIN PRIVATE KEY",
        "BEGIN RSA PRIVATE KEY",
        fake_google::READ_ONLY_BEARER,
        fake_google::PLATFORM_BEARER,
        "ya29.",
        "Bearer ",
        fake_google::SENTINEL_PRIVATE_KEY_ID,
        fake_google::SENTINEL_OAUTH_ERROR,
        fake_google::SENTINEL_API_ERROR,
    ];
    for line in &pem_lines {
        exact_sentinels.push(line.as_str());
    }
    for assertion in &assertions {
        exact_sentinels.push(assertion.as_str());
    }

    let assert_no_sentinels = |label: &str, text: &str| {
        for sentinel in &exact_sentinels {
            assert!(
                !text.contains(sentinel),
                "{label} leaked credential sentinel ({sentinel})"
            );
        }
    };

    let forbidden = [
        "private_key",
        "begin private key",
        "begin rsa private key",
        "client_secret",
        "refresh_token",
        "access_token",
        "bearer ",
        "ya29.",
        "authorization",
        "google_application_credentials",
    ];
    let assert_clean_payload = |label: &str, json_text: &str| {
        assert_no_sentinels(label, json_text);
        let lower = json_text.to_ascii_lowercase();
        for needle in forbidden {
            assert!(
                !lower.contains(needle),
                "{label} must not contain credential material ({needle})"
            );
        }
    };

    assert_no_sentinels("captured tracing logs", &logs);
    assert_no_sentinels("config error", &config_err);
    assert_no_sentinels("auth refused error", &format!("{refused_err:?}"));
    assert_no_sentinels("auth unreadable key error", &format!("{bad_key_err:?}"));
    assert_no_sentinels("auth missing key error", &format!("{missing_key_err:?}"));
    assert_no_sentinels("source unauthenticated error", &format!("{unauth_err:?}"));
    assert_no_sentinels("source permission error", &format!("{denied_err:?}"));

    assert_clean_payload(
        "verify_with response",
        &serde_json::to_string(&verify_projects).unwrap(),
    );
    for result in pass_results.iter().chain(unread_results.iter()) {
        assert_clean_payload(
            result.collection().rule.id,
            &serde_json::to_string(result).unwrap(),
        );
        let bundle = crate::connector_contract::portable::export("northwind", result).unwrap();
        assert_clean_payload(
            result.collection().rule.id,
            &serde_json::to_string(&bundle).unwrap(),
        );
    }
}

#[test]
fn critical_rules_are_cataloged_replayable_mapped_and_pinned_to_starter_controls() {
    let expected: &[(RuleIdentity, &[&str])] = &[
        (rules::AUDIT_LOGS_DATA_ACCESS, &["logging-and-monitoring"]),
        (rules::IAM_SA_NO_ADMIN_ROLES, &["privileged-access"]),
        (rules::FW_NO_PUBLIC_ALL_PORTS, &["network-security"]),
        (
            rules::RUN_NO_PUBLIC_INVOKER,
            &["access-control-rules", "network-security"],
        ),
        (
            rules::FUNCTIONS_NO_PUBLIC_INVOKER,
            &["access-control-rules", "network-security"],
        ),
        (rules::SQL_AUTOMATED_BACKUPS, &["backups"]),
        (
            rules::KMS_KEY_NOT_PUBLIC,
            &["access-control-rules", "encryption"],
        ),
        (
            rules::BQ_DATASET_NOT_PUBLIC,
            &["access-control-rules", "data-leakage-prevention"],
        ),
    ];

    let replayable: BTreeSet<&str> = crate::test_catalog::replayable_rules()
        .map(|rule| rule.version)
        .collect();
    let library = crate::control_register::starter_controls::library::require_valid().unwrap();
    let direct = crate::test_catalog::direct::shipped().ok().unwrap();

    for &(rule, expected_controls) in expected {
        assert!(
            crate::test_catalog::SHIPPED
                .iter()
                .any(|entry| entry.rule.id == rule.id && entry.knows_version(rule.version)),
            "{} missing from test_catalog::SHIPPED",
            rule.id
        );
        assert!(
            replayable.contains(rule.version),
            "{} missing from replayable_rules()",
            rule.version
        );
        assert!(
            crate::control_register::starter_controls::library::SHIPPED.contains(rule.version),
            "{} missing from starter_controls::library::SHIPPED",
            rule.version
        );
        let mut actual_controls: Vec<&str> = library
            .entries
            .iter()
            .filter(|entry| entry.named_rules().any(|named| named == rule.version))
            .map(|entry| entry.id.as_str())
            .collect();
        actual_controls.sort_unstable();
        assert_eq!(
            actual_controls.as_slice(),
            expected_controls,
            "starter controls pinned for {}",
            rule.id
        );
        let mappings = direct.of(rule.id);
        assert!(
            !mappings.is_empty(),
            "{} must have reviewed direct requirement mappings",
            rule.id
        );
        for framework in ["iso-iec-27001", "eu-nis2", "eu-dora"] {
            assert!(
                mappings
                    .iter()
                    .any(|supported| supported.framework == framework),
                "{} must map to {framework}",
                rule.id
            );
        }
    }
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

    use super::{LOCATION, PROJECT, RM, Recorded, compliant_now, organization, unreadable};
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

    async fn seed_e8_settings(pool: &PgPool, workspace: &str) {
        use open_compliance_connectors::test_settings::{self, Change, Value as SettingValue};

        let mut tx = pool.begin().await.unwrap();
        let params = crate::google_cloud::rule_parameters();
        let updates: [(&str, &str, SettingValue); 21] = [
            (
                crate::google_cloud::rules::BACKUPDR_VAULT_IAM_CONTROLS.id,
                "approved_backup_admin_principals",
                SettingValue::Names {
                    names: vec!["group:backup-admins@northwind.example".to_owned()],
                },
            ),
            (
                crate::google_cloud::rules::OSCONFIG_APP_CONTROL_POLICIES.id,
                "app_control_policy_assignment_ids",
                SettingValue::Names {
                    names: vec!["e8-app-control".to_owned()],
                },
            ),
            (
                crate::google_cloud::rules::BACKUPDR_PLAN_COVERAGE_AND_JOBS.id,
                "min_backup_retention_days",
                SettingValue::Days { days: 30 },
            ),
            (
                crate::google_cloud::rules::BACKUPDR_PLAN_COVERAGE_AND_JOBS.id,
                "max_backup_age_hours",
                SettingValue::Label {
                    label: "24".to_owned(),
                },
            ),
            (
                crate::google_cloud::rules::BACKUPDR_RESTORE_OPERATIONS.id,
                "restore_test_interval_days",
                SettingValue::Days { days: 90 },
            ),
            (
                crate::google_cloud::rules::BACKUPDR_VAULT_IMMUTABILITY_LOCK.id,
                "min_backup_retention_days",
                SettingValue::Days { days: 30 },
            ),
            (
                crate::google_cloud::rules::BACKUPDR_VAULT_SECURITY_AND_RESILIENCE.id,
                "require_backup_vault_cmek",
                SettingValue::Label {
                    label: "true".to_owned(),
                },
            ),
            (
                crate::google_cloud::rules::BACKUPDR_VAULT_SECURITY_AND_RESILIENCE.id,
                "allowed_backup_vault_locations",
                SettingValue::Names {
                    names: vec![LOCATION.to_owned()],
                },
            ),
            (
                crate::google_cloud::rules::CLOUD_LOGGING_APP_CONTROL_EVENTS.id,
                "app_control_log_window_hours",
                SettingValue::Label {
                    label: "24".to_owned(),
                },
            ),
            (
                crate::google_cloud::rules::STORAGE_BUCKET_LOCK_IMMUTABILITY.id,
                "backup_buckets",
                SettingValue::Names {
                    names: vec!["northwind-invoices".to_owned()],
                },
            ),
            (
                crate::google_cloud::rules::STORAGE_BUCKET_LOCK_IMMUTABILITY.id,
                "min_backup_retention_days",
                SettingValue::Days { days: 30 },
            ),
            (
                crate::google_cloud::rules::SCC_THREAT_FINDINGS_TRIAGED.id,
                "min_severity",
                SettingValue::Label {
                    label: "low".to_owned(),
                },
            ),
            (
                crate::google_cloud::rules::SCC_THREAT_FINDINGS_TRIAGED.id,
                "critical_triage_sla_hours",
                SettingValue::Label {
                    label: "4".to_owned(),
                },
            ),
            (
                crate::google_cloud::rules::SCC_THREAT_FINDINGS_TRIAGED.id,
                "high_triage_sla_hours",
                SettingValue::Label {
                    label: "24".to_owned(),
                },
            ),
            (
                crate::google_cloud::rules::SCC_THREAT_FINDINGS_TRIAGED.id,
                "medium_triage_sla_hours",
                SettingValue::Label {
                    label: "72".to_owned(),
                },
            ),
            (
                crate::google_cloud::rules::SCC_THREAT_FINDINGS_TRIAGED.id,
                "low_triage_sla_hours",
                SettingValue::Label {
                    label: "168".to_owned(),
                },
            ),
            (
                crate::google_cloud::rules::LOGGING_SINKS_AND_ALERTS.id,
                "siem_sink_destinations",
                SettingValue::Names {
                    names: vec![
                        "logging.googleapis.com/projects/northwind-siem/locations/global/buckets/security"
                            .to_owned(),
                    ],
                },
            ),
            (
                crate::google_cloud::rules::LOGGING_SINKS_AND_ALERTS.id,
                "log_alert_policies",
                SettingValue::Names {
                    names: vec!["Suspicious sudo".to_owned()],
                },
            ),
            (
                crate::google_cloud::rules::LOGGING_BUCKET_AND_SINK_IMMUTABILITY.id,
                "log_buckets",
                SettingValue::Names {
                    names: vec!["_Default".to_owned()],
                },
            ),
            (
                crate::google_cloud::rules::LOGGING_BUCKET_AND_SINK_IMMUTABILITY.id,
                "min_log_retention_days",
                SettingValue::Days { days: 30 },
            ),
            (
                crate::google_cloud::rules::LOGGING_BUCKET_AND_SINK_IMMUTABILITY.id,
                "approved_log_admin_principals",
                SettingValue::Names {
                    names: vec!["group:log-admins@northwind.example".to_owned()],
                },
            ),
        ];
        for (rule_id, key, value) in updates {
            let parameter = params
                .iter()
                .find(|rp| rp.rule_id == rule_id)
                .and_then(|rp| rp.parameters.iter().find(|p| p.key == key))
                .expect("seeded Google Cloud Essential Eight parameter must exist");
            let changed = test_settings::change(
                &mut tx,
                workspace,
                rule_id,
                parameter,
                Change::Operator { value },
                "priya",
            )
            .await
            .unwrap();
            assert!(changed.is_ok(), "{rule_id}.{key} must accept seeded value");
        }
        tx.commit().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn only_the_workspace_operator_reads_verifies_and_runs_and_results_show_per_project() {
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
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
        let participant = session(&pool, &workspace, "noah", Role::Participant).await;
        let foreign = session(&pool, &other, "sam", Role::Operator).await;
        seed_e8_settings(&pool, &workspace).await;
        let config = Arc::new(Config {
            workspace: workspace.clone(),
            scope: Scope::Projects(vec![PROJECT.into()]),
            credentials: Credentials::KeyFile("/nonexistent/open-compliance-gcp.json".into()),
            parameters: Parameters::default(),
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
                for refused in [&reviewer, &tester, &participant] {
                    let status = |result: Result<_, crate::AppError>| {
                        result.err().map(|error| error.status())
                    };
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
                        .is_err_and(|error| error.status() == StatusCode::NOT_FOUND)
                );
                assert!(
                    run_now(State(state.clone()), with(), foreign.clone())
                        .await
                        .is_err_and(|error| error.status() == StatusCode::NOT_FOUND)
                );
                assert!(
                    configure_schedule(
                        State(state.clone()),
                        with(),
                        foreign.clone(),
                        schedule_body(24)
                    )
                    .await
                    .is_err_and(|error| error.status() == StatusCode::NOT_FOUND)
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
                    .is_err_and(|error| error.status() == StatusCode::FORBIDDEN)
                );
                assert!(
                    verify(State(state.clone()), with(), without_origin(&operator))
                        .await
                        .is_err_and(|error| error.status() == StatusCode::FORBIDDEN)
                );
                assert!(
                    run_now(State(state.clone()), with(), without_origin(&operator))
                        .await
                        .is_err_and(|error| error.status() == StatusCode::FORBIDDEN)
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
                        .is_err_and(|error| error.status() == StatusCode::BAD_REQUEST)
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
                let view_json = serde_json::to_string(&view).unwrap();
                assert!(!view_json.contains("/nonexistent/open-compliance-gcp.json"));
                assert!(!view_json.contains("private_key"));
                assert!(!view_json.contains("BEGIN PRIVATE KEY"));
                assert!(!view_json.contains("Bearer "));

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
                    parameters: Parameters::default(),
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = AppState {
            pool: pool.clone(),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            github: None,
            oidc: None,
            evidence_store: None,
        };
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        seed_e8_settings(&pool, &workspace).await;
        let config = Arc::new(Config {
            workspace: workspace.clone(),
            scope: Scope::Organization("1234".into()),
            credentials: Credentials::KeyFile("/nonexistent/open-compliance-gcp.json".into()),
            parameters: Parameters::default(),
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
            parameters: Parameters::default(),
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        seed_e8_settings(&pool, &workspace).await;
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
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
            .is_err_and(|error| error.status() == StatusCode::CONFLICT)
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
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
            .is_err_and(|error| error.status() == StatusCode::CONFLICT)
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let workspace = access::random_token().unwrap();
        session(&pool, &workspace, "priya", Role::Operator).await;
        let config = organization_config(&workspace);
        let count = |table: &'static str| {
            let (pool, workspace) = (pool.clone(), workspace.clone());
            async move {
                sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
                    "SELECT count(*) FROM {table} WHERE workspace_id = $1"
                )))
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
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
                answered.err().map(|error| error.status())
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
            verifying.await.err().map(|error| error.status()),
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
            crate::test_catalog_routes::PlatformConfigs::default(),
            operator.clone(),
        );
        let Json(coverage) = crate::route_guard_app::serving(
            &state.access,
            axum::http::Method::GET,
            "/connector-coverage",
            call,
        )
        .await
        .map_err(|err| err.status())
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        seed_e8_settings(&pool, &workspace).await;
        let reading = |projects: &[&str]| {
            Arc::new(Config {
                workspace: workspace.clone(),
                scope: Scope::Projects(projects.iter().map(|id| (*id).into()).collect()),
                credentials: Credentials::KeyFile("/nonexistent/open-compliance-gcp.json".into()),
                parameters: Parameters::default(),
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        seed_e8_settings(&pool, &workspace).await;
        let reading = |projects: &[&str]| {
            Arc::new(Config {
                workspace: workspace.clone(),
                scope: Scope::Projects(projects.iter().map(|id| (*id).into()).collect()),
                credentials: Credentials::KeyFile("/nonexistent/open-compliance-gcp.json".into()),
                parameters: Parameters::default(),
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        seed_e8_settings(&pool, &workspace).await;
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
    const NEW_PROJECT_NUMBER: &str = "880011220010";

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
                "name": format!("projects/{NEW_PROJECT_NUMBER}"),
                "projectId": NEW_PROJECT, "displayName": "Northwind new", "state": "ACTIVE"
            }] })),
        );
        unreadable(&mut walk, NEW_PROJECT);
        // Essential Contacts names the project by its number.
        walk.set(
            format!(
                "{}/projects/{NEW_PROJECT_NUMBER}/contacts:compute?notificationCategories=ALL",
                super::ESSENTIAL_CONTACTS
            ),
            Err(SourceError::PermissionDenied),
        );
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        seed_e8_settings(&pool, &workspace).await;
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
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        seed_e8_settings(&pool, &workspace).await;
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

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_google_cloud_check_is_exported_and_replays_offline() {
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        seed_e8_settings(&pool, &workspace).await;
        let config = Arc::new(Config {
            workspace: workspace.clone(),
            scope: Scope::Projects(vec![PROJECT.into()]),
            credentials: Credentials::KeyFile("/nonexistent/open-compliance-gcp.json".into()),
            parameters: Parameters::default(),
        });
        let summary = run::collect_and_record(&pool, &config, &compliant_now(), None)
            .await
            .unwrap();
        assert!(summary.complete());

        for rule_id in [
            crate::google_cloud::rules::AUDIT_LOGS_DATA_ACCESS.id,
            crate::google_cloud::rules::IAM_SA_NO_ADMIN_ROLES.id,
            crate::google_cloud::rules::FW_NO_PUBLIC_ALL_PORTS.id,
            crate::google_cloud::rules::RUN_NO_PUBLIC_INVOKER.id,
            crate::google_cloud::rules::FUNCTIONS_NO_PUBLIC_INVOKER.id,
            crate::google_cloud::rules::SQL_AUTOMATED_BACKUPS.id,
            crate::google_cloud::rules::KMS_KEY_NOT_PUBLIC.id,
            crate::google_cloud::rules::BQ_DATASET_NOT_PUBLIC.id,
        ] {
            let check_id: String = sqlx::query_scalar(
                "SELECT check_id FROM connector_check_records
                 WHERE workspace_id = $1 AND provider = 'google_cloud' AND rule_id = $2
                 ORDER BY check_id LIMIT 1",
            )
            .bind(&workspace)
            .bind(rule_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            let payload: crate::checks::export::ExportRequest =
                serde_json::from_value(json!({ "workspaceId": workspace })).unwrap();
            let exported = crate::route_guard_app::serving(
                &state.access,
                axum::http::Method::POST,
                "/checks/{id}/connector-record",
                crate::connector_record::export(
                    State(state.clone()),
                    axum::extract::Path(check_id.clone()),
                    operator.clone(),
                    Ok(Json(payload)),
                ),
            )
            .await
            .map_err(|err| err.status())
            .unwrap();
            assert_eq!(exported.status(), StatusCode::OK);
            let digest = exported.headers()["x-content-sha256"]
                .to_str()
                .unwrap()
                .to_owned();
            let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
                .await
                .unwrap();
            let exported_text = String::from_utf8_lossy(&bytes);
            assert!(!exported_text.contains("/nonexistent/open-compliance-gcp.json"));
            assert!(!exported_text.contains("private_key"));
            assert!(!exported_text.contains("BEGIN PRIVATE KEY"));
            // The download replays offline, as `verify-connector-check` replays it.
            let replayed = crate::connector_contract::portable::verify_judged(
                &bytes[..],
                &digest,
                crate::test_catalog::replayable_rules(),
                &crate::test_catalog::replay_judges(),
            )
            .unwrap();
            assert_eq!(replayed.check_id, check_id);
            assert_eq!(replayed.outcome, crate::connector_contract::Outcome::Passed);
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn no_key_file_private_key_assertion_or_token_reaches_a_log_response_or_receipt() {
        use tracing::instrument::WithSubscriber;

        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        seed_e8_settings(&pool, &workspace).await;

        let directory = tempfile::tempdir().unwrap();
        let pem = super::fake_google::rsa_private_key_pem();
        let key_file = directory.path().join(super::fake_google::KEY_FILE_NAME);
        super::fake_google::write_service_account_key(&key_file, &pem, None);
        let key_file_str = key_file.to_string_lossy().into_owned();

        let fake = super::fake_google::start(compliant_now()).await;
        let client = fake.client();
        let config = Arc::new(Config {
            workspace: workspace.clone(),
            scope: Scope::Projects(vec![PROJECT.into()]),
            credentials: Credentials::KeyFile(key_file.clone()),
            parameters: Parameters::default(),
        });

        let sink = super::fake_google::Sink::default();
        let make_subscriber = || {
            tracing_subscriber::fmt()
                .with_writer(sink.clone())
                .with_max_level(tracing::Level::TRACE)
                .finish()
        };

        // Pass 1: full scheduled execution through auth::tokens -> Google::fetch -> Postgres.
        let mut tx = pool.begin().await.unwrap();
        let run_id_ok = schedule::claim_requested(&mut tx, &config, "priya")
            .await
            .unwrap()
            .unwrap();
        tx.commit().await.unwrap();
        schedule::execute_logged(&pool, &config, &client, run_id_ok)
            .with_subscriber(make_subscriber())
            .await;

        let view_ok = crate::route_guard_app::serving(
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
        .0;
        let view_ok_value = serde_json::to_value(&view_ok).unwrap();
        assert_eq!(view_ok_value["health"], "verified", "{view_ok_value}");
        assert_eq!(view_ok_value["lastRun"]["complete"], true);
        let view_ok_json = serde_json::to_string(&view_ok_value).unwrap();

        let mut exported_receipts = Vec::new();
        for rule_id in [
            crate::google_cloud::rules::AUDIT_LOGS_DATA_ACCESS.id,
            crate::google_cloud::rules::IAM_SA_NO_ADMIN_ROLES.id,
            crate::google_cloud::rules::FW_NO_PUBLIC_ALL_PORTS.id,
            crate::google_cloud::rules::RUN_NO_PUBLIC_INVOKER.id,
            crate::google_cloud::rules::FUNCTIONS_NO_PUBLIC_INVOKER.id,
            crate::google_cloud::rules::SQL_AUTOMATED_BACKUPS.id,
            crate::google_cloud::rules::KMS_KEY_NOT_PUBLIC.id,
            crate::google_cloud::rules::BQ_DATASET_NOT_PUBLIC.id,
        ] {
            let check_id: String = sqlx::query_scalar(
                "SELECT check_id FROM connector_check_records
                 WHERE workspace_id = $1 AND provider = 'google_cloud' AND rule_id = $2
                 ORDER BY check_id LIMIT 1",
            )
            .bind(&workspace)
            .bind(rule_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            let payload: crate::checks::export::ExportRequest =
                serde_json::from_value(json!({ "workspaceId": workspace })).unwrap();
            let exported = crate::route_guard_app::serving(
                &state.access,
                axum::http::Method::POST,
                "/checks/{id}/connector-record",
                crate::connector_record::export(
                    State(state.clone()),
                    axum::extract::Path(check_id),
                    operator.clone(),
                    Ok(Json(payload)),
                ),
            )
            .await
            .map_err(|err| err.status())
            .unwrap();
            assert_eq!(exported.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
                .await
                .unwrap();
            exported_receipts.push((rule_id, String::from_utf8_lossy(&bytes).into_owned()));
        }

        // Pass 2: refused OAuth2 token exchange records unread checks and revokes health.
        fake.set_refuse_tokens(true);
        let mut tx = pool.begin().await.unwrap();
        let run_id_refused = schedule::claim_requested(&mut tx, &config, "priya")
            .await
            .unwrap()
            .unwrap();
        tx.commit().await.unwrap();
        schedule::execute_logged(&pool, &config, &client, run_id_refused)
            .with_subscriber(make_subscriber())
            .await;

        let view_refused = crate::route_guard_app::serving(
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
        .0;
        let view_refused_value = serde_json::to_value(&view_refused).unwrap();
        assert_eq!(view_refused_value["health"], "revoked");
        let view_refused_json = serde_json::to_string(&view_refused_value).unwrap();

        // Pass 3: real `routes::verify` handler against a local refusing token_uri.
        let refusing_token = super::fake_google::start_refusing_token_server().await;
        let verify_key_file = directory
            .path()
            .join(super::fake_google::VERIFY_KEY_FILE_NAME);
        super::fake_google::write_service_account_key(
            &verify_key_file,
            &pem,
            Some(&refusing_token.url),
        );
        let verify_key_str = verify_key_file.to_string_lossy().into_owned();
        let verify_config = Arc::new(Config {
            workspace: workspace.clone(),
            scope: Scope::Projects(vec![PROJECT.into()]),
            credentials: Credentials::KeyFile(verify_key_file),
            parameters: Parameters::default(),
        });
        let verify_resp = crate::route_guard_app::serving(
            &state.access,
            axum::http::Method::POST,
            "/connectors/google-cloud/verify",
            verify(
                State(state.clone()),
                Some(Extension(verify_config)),
                operator.clone(),
            ),
        )
        .with_subscriber(make_subscriber())
        .await
        .ok()
        .unwrap()
        .0;
        let verify_value = serde_json::to_value(&verify_resp).unwrap();
        assert_eq!(verify_value["credential"], "refused");
        assert_eq!(verify_value["health"], "revoked");
        let verify_json = serde_json::to_string(&verify_value).unwrap();

        let verify_requests = refusing_token.requests.lock().unwrap().clone();
        assert_eq!(verify_requests.len(), 1);
        let verify_assertion = super::fake_google::extract_assertion(&verify_requests[0])
            .expect("verify token request must include signed JWT assertion");

        let stored: Vec<serde_json::Value> = sqlx::query_scalar(
            "SELECT to_jsonb(record) FROM connector_check_records record WHERE workspace_id = $1
             UNION ALL SELECT to_jsonb(item) FROM checks item WHERE workspace_id = $1
             UNION ALL SELECT to_jsonb(run) FROM google_cloud_runs run WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert!(stored.len() >= crate::google_cloud::rules::RULES.len());
        let stored_json = serde_json::to_string(&stored).unwrap();

        let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(
            !logs.is_empty(),
            "expected schedule::execute_logged to emit tracing events"
        );

        let captured = fake.requests.lock().unwrap().clone();
        assert!(captured.iter().any(|req| {
            req.authorization.as_deref()
                == Some(&format!("Bearer {}", super::fake_google::READ_ONLY_BEARER))
        }));
        assert!(captured.iter().any(|req| {
            req.authorization.as_deref()
                == Some(&format!("Bearer {}", super::fake_google::PLATFORM_BEARER))
        }));
        let assertions = fake.assertions();
        assert!(assertions.len() >= 2);

        let pem_lines = super::fake_google::pem_body_lines(&pem);
        let mut leaks: Vec<&str> = vec![
            &key_file_str,
            super::fake_google::KEY_FILE_NAME,
            &verify_key_str,
            super::fake_google::VERIFY_KEY_FILE_NAME,
            "PRIVATE KEY",
            "BEGIN PRIVATE KEY",
            "BEGIN RSA PRIVATE KEY",
            super::fake_google::READ_ONLY_BEARER,
            super::fake_google::PLATFORM_BEARER,
            "ya29.",
            "Bearer ",
            super::fake_google::SENTINEL_PRIVATE_KEY_ID,
            super::fake_google::SENTINEL_OAUTH_ERROR,
            verify_assertion.as_str(),
        ];
        for line in &pem_lines {
            leaks.push(line.as_str());
        }
        for assertion in &assertions {
            leaks.push(assertion.as_str());
        }

        for leaked in leaks {
            assert!(!logs.contains(leaked), "a log line leaked {leaked}");
            assert!(
                !view_ok_json.contains(leaked),
                "connection view (ok) leaked {leaked}"
            );
            assert!(
                !view_refused_json.contains(leaked),
                "connection view (refused) leaked {leaked}"
            );
            assert!(
                !verify_json.contains(leaked),
                "verify response leaked {leaked}"
            );
            assert!(
                !stored_json.contains(leaked),
                "stored database row leaked {leaked}"
            );
            for (rule_id, receipt) in &exported_receipts {
                assert!(
                    !receipt.contains(leaked),
                    "exported receipt for {rule_id} leaked {leaked}"
                );
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn gcp_verify_probes_log_entries_list_only_when_workspace_setting_is_set_in_postgres() {
        use open_compliance_connectors::test_settings::{self, Change, Value as SettingValue};

        use crate::google_cloud::{
            essential_eight::EssentialEightSettings, routes::verify_with_parameters, rules,
            source::Request,
        };

        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;

        let ws_a = access::random_token().unwrap();
        let ws_b = access::random_token().unwrap();
        for ws in [&ws_a, &ws_b] {
            sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
                .bind(ws)
                .execute(&pool)
                .await
                .unwrap();
        }

        let param = crate::google_cloud::rule_parameters()
            .iter()
            .find(|rp| rp.rule_id == rules::CLOUD_LOGGING_APP_CONTROL_EVENTS.id)
            .and_then(|rp| {
                rp.parameters
                    .iter()
                    .find(|p| p.key == "app_control_log_window_hours")
            })
            .expect("app_control_log_window_hours parameter must exist");
        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            rules::CLOUD_LOGGING_APP_CONTROL_EVENTS.id,
            param,
            Change::Operator {
                value: SettingValue::Label {
                    label: "24".to_owned(),
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();

        let mut conn = pool.acquire().await.unwrap();
        let e8_a = EssentialEightSettings::resolve_cloud_logging(&mut conn, &ws_a)
            .await
            .unwrap();
        let e8_b = EssentialEightSettings::resolve_cloud_logging(&mut conn, &ws_b)
            .await
            .unwrap();
        drop(conn);

        let scope = Scope::Projects(vec![PROJECT.into()]);
        assert!(
            rules::permissions_for(&scope, &e8_a).contains(&"logging.logEntries.list"),
            "workspace A with app_control_log_window_hours must require logging.logEntries.list"
        );
        assert!(
            !rules::permissions_for(&scope, &e8_b).contains(&"logging.logEntries.list"),
            "workspace B without app_control_log_window_hours must not require logging.logEntries.list"
        );

        let source_a = compliant_now();
        verify_with_parameters(&source_a, &scope, &e8_a).await;
        let probed_a = source_a.sent().iter().any(|req| match req {
            Request::Read { url, body, .. } if url.ends_with(":testIamPermissions") => {
                body["permissions"]
                    .as_array()
                    .is_some_and(|perms| perms.iter().any(|p| p == "logging.logEntries.list"))
            }
            _ => false,
        });
        assert!(
            probed_a,
            "workspace A verify must send logging.logEntries.list in testIamPermissions"
        );

        let source_b = compliant_now();
        verify_with_parameters(&source_b, &scope, &e8_b).await;
        let probed_b = source_b.sent().iter().any(|req| match req {
            Request::Read { url, body, .. } if url.ends_with(":testIamPermissions") => {
                body["permissions"]
                    .as_array()
                    .is_some_and(|perms| perms.iter().any(|p| p == "logging.logEntries.list"))
            }
            _ => false,
        });
        assert!(
            !probed_b,
            "workspace B verify must not probe logging.logEntries.list when setting is unset"
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn gcp_workspace_support_date_overrides_isolate_workspaces_and_keep_offline_replay_stable()
     {
        use open_compliance_connectors::{
            lifecycle_catalog,
            test_settings::{self, Change, Value as SettingValue},
        };

        use crate::{connector_contract::Outcome, google_cloud::rules};

        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = app_state(&pool);
        let ws_a = access::random_token().unwrap();
        let ws_b = access::random_token().unwrap();
        let op_a = session(&pool, &ws_a, "priya", Role::Operator).await;
        let op_b = session(&pool, &ws_b, "sam", Role::Operator).await;

        let find_override_param = |rule_id: &str| {
            crate::google_cloud::rule_parameters()
                .iter()
                .find(|rp| rp.rule_id == rule_id)
                .and_then(|rp| {
                    rp.parameters
                        .iter()
                        .find(|p| p.key == "support_date_overrides")
                })
                .unwrap_or_else(|| panic!("{rule_id} missing support_date_overrides parameter"))
        };

        // Workspace A overrides Debian 12 and Cloud Functions python312 to an expired date;
        // workspace B leaves overrides unset so it evaluates from the shipped lifecycle catalog.
        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            rules::VM_OS_VERSION_AND_EOL.id,
            find_override_param(rules::VM_OS_VERSION_AND_EOL.id),
            Change::Operator {
                value: SettingValue::Names {
                    names: vec!["debian:12=2025-01-01".to_owned()],
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id,
            find_override_param(rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id),
            Change::Operator {
                value: SettingValue::Names {
                    names: vec!["cloud-functions:python312=2025-01-01".to_owned()],
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();

        for ws in [&ws_a, &ws_b] {
            let config = Arc::new(Config {
                workspace: ws.clone(),
                scope: Scope::Projects(vec![PROJECT.into()]),
                credentials: Credentials::KeyFile("/nonexistent/open-compliance-gcp.json".into()),
                parameters: Parameters::default(),
            });
            let summary = run::collect_and_record(&pool, &config, &compliant_now(), None)
                .await
                .unwrap();
            assert!(summary.complete());
        }

        let export_rule = |ws: String, headers: HeaderMap, rule_id: &'static str| {
            let state = state.clone();
            let pool = pool.clone();
            async move {
                let check_id: String = sqlx::query_scalar(
                    "SELECT check_id FROM connector_check_records
                     WHERE workspace_id = $1 AND provider = 'google_cloud' AND rule_id = $2
                     ORDER BY check_id LIMIT 1",
                )
                .bind(&ws)
                .bind(rule_id)
                .fetch_one(&pool)
                .await
                .unwrap();
                let payload: crate::checks::export::ExportRequest =
                    serde_json::from_value(json!({ "workspaceId": ws })).unwrap();
                let exported = crate::route_guard_app::serving(
                    &state.access,
                    axum::http::Method::POST,
                    "/checks/{id}/connector-record",
                    crate::connector_record::export(
                        State(state.clone()),
                        axum::extract::Path(check_id.clone()),
                        headers,
                        Ok(Json(payload)),
                    ),
                )
                .await
                .map_err(|err| err.status())
                .unwrap();
                assert_eq!(exported.status(), StatusCode::OK);
                let digest = exported.headers()["x-content-sha256"]
                    .to_str()
                    .unwrap()
                    .to_owned();
                let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
                    .await
                    .unwrap();
                (check_id, digest, bytes)
            }
        };

        let shipped_version = &lifecycle_catalog::shipped().catalog_version;
        let mut workspace_a_exports = Vec::new();

        for rule_id in [
            rules::VM_OS_VERSION_AND_EOL.id,
            rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id,
        ] {
            let (check_a, digest_a, bytes_a) =
                export_rule(ws_a.clone(), op_a.clone(), rule_id).await;
            let raw_a = String::from_utf8_lossy(&bytes_a).to_ascii_lowercase();
            assert!(
                raw_a.contains("workspace override") && raw_a.contains("2025-01-01"),
                "{rule_id} workspace A receipt must record workspace override provenance"
            );
            workspace_a_exports.push((rule_id, check_a, digest_a, bytes_a));

            let (check_b, digest_b, bytes_b) =
                export_rule(ws_b.clone(), op_b.clone(), rule_id).await;
            let raw_b = String::from_utf8_lossy(&bytes_b);
            assert!(
                raw_b.to_ascii_lowercase().contains("lifecycle catalog")
                    && raw_b.contains(shipped_version),
                "{rule_id} workspace B receipt must record shipped lifecycle catalog v{shipped_version}"
            );
            let replayed_b = crate::connector_contract::portable::verify_judged(
                &bytes_b[..],
                &digest_b,
                crate::test_catalog::replayable_rules(),
                &crate::test_catalog::replay_judges(),
            )
            .unwrap();
            assert_eq!(replayed_b.check_id, check_b);
            assert_eq!(replayed_b.outcome, Outcome::Passed, "{rule_id} workspace B");
        }

        // Clear workspace A's overrides in Postgres AFTER the run and prove earlier exported
        // bundles still replay identically as Failed.
        let mut tx = pool.begin().await.unwrap();
        for rule_id in [
            rules::VM_OS_VERSION_AND_EOL.id,
            rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id,
        ] {
            test_settings::change(
                &mut tx,
                &ws_a,
                rule_id,
                find_override_param(rule_id),
                Change::Cleared,
                "priya",
            )
            .await
            .unwrap()
            .unwrap();
        }
        tx.commit().await.unwrap();

        for (rule_id, check_a, digest_a, bytes_a) in workspace_a_exports {
            let replayed_a = crate::connector_contract::portable::verify_judged(
                &bytes_a[..],
                &digest_a,
                crate::test_catalog::replayable_rules(),
                &crate::test_catalog::replay_judges(),
            )
            .unwrap();
            assert_eq!(replayed_a.check_id, check_a);
            assert_eq!(
                replayed_a.outcome,
                Outcome::Failed,
                "{rule_id} workspace A earlier export must keep Failed after settings are cleared"
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn osconfig_app_control_multiple_non_compliant_policies_record_and_replay_offline() {
        use std::collections::BTreeSet;

        use super::{OS_CONFIG, ZONE};
        use crate::{connector_contract::Outcome, google_cloud::rules};

        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        seed_e8_settings(&pool, &workspace).await;

        let mut source = compliant_now();
        let assignment =
            format!("projects/{PROJECT}/locations/{ZONE}/osPolicyAssignments/e8-app-control@rev1");
        source.set(
            format!(
                "{OS_CONFIG}/projects/{PROJECT}/locations/{ZONE}/instances/-/osPolicyAssignments/-/reports"
            ),
            Ok(json!({ "osPolicyAssignmentReports": [
                {
                    "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1001/osPolicyAssignments/e8-app-control/report"),
                    "instance": "1001",
                    "osPolicyAssignment": assignment,
                    "osPolicyCompliances": [
                        { "osPolicyId": "wdac-enforce", "complianceState": "NON_COMPLIANT" },
                        { "osPolicyId": "applocker-enforce", "complianceState": "NON_COMPLIANT" }
                    ]
                },
                {
                    "name": format!("projects/{PROJECT}/locations/{ZONE}/instances/1002/osPolicyAssignments/e8-app-control/report"),
                    "instance": "1002",
                    "osPolicyAssignment": assignment,
                    "osPolicyCompliances": [
                        { "osPolicyId": "wdac-enforce", "complianceState": "COMPLIANT" }
                    ]
                }
            ] })),
        );

        let config = Arc::new(Config {
            workspace: workspace.clone(),
            scope: Scope::Projects(vec![PROJECT.into()]),
            credentials: Credentials::KeyFile("/nonexistent/open-compliance-gcp.json".into()),
            parameters: Parameters::default(),
        });
        let summary = run::collect_and_record(&pool, &config, &source, None)
            .await
            .unwrap();
        assert!(summary.complete());

        let check_id: String = sqlx::query_scalar(
            "SELECT check_id FROM connector_check_records
             WHERE workspace_id = $1 AND provider = 'google_cloud' AND rule_id = $2
             ORDER BY check_id LIMIT 1",
        )
        .bind(&workspace)
        .bind(rules::OSCONFIG_APP_CONTROL_POLICIES.id)
        .fetch_one(&pool)
        .await
        .expect("check with two non-compliant policies must be stored, not dropped");

        let stored_obs: Vec<(String, String)> = sqlx::query_as(
            "SELECT id, detail FROM observations
             WHERE workspace_id = $1 AND check_id = $2
             ORDER BY id",
        )
        .bind(&workspace)
        .bind(&check_id)
        .fetch_all(&pool)
        .await
        .unwrap();
        let ids: BTreeSet<&str> = stored_obs.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids.len(), stored_obs.len());
        let wdac_id = stored_obs
            .iter()
            .find(|(_, detail)| detail.contains("wdac-enforce"))
            .map(|(id, _)| id.as_str())
            .expect("wdac-enforce observation must be stored in Postgres");
        let applocker_id = stored_obs
            .iter()
            .find(|(_, detail)| detail.contains("applocker-enforce"))
            .map(|(id, _)| id.as_str())
            .expect("applocker-enforce observation must be stored in Postgres");
        assert_ne!(wdac_id, applocker_id);

        let payload: crate::checks::export::ExportRequest =
            serde_json::from_value(json!({ "workspaceId": workspace })).unwrap();
        let exported = crate::route_guard_app::serving(
            &state.access,
            axum::http::Method::POST,
            "/checks/{id}/connector-record",
            crate::connector_record::export(
                State(state.clone()),
                axum::extract::Path(check_id.clone()),
                operator,
                Ok(Json(payload)),
            ),
        )
        .await
        .map_err(|err| err.status())
        .unwrap();
        assert_eq!(exported.status(), StatusCode::OK);
        let digest = exported.headers()["x-content-sha256"]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
            .await
            .unwrap();
        let replayed = crate::connector_contract::portable::verify_judged(
            &bytes[..],
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(replayed.check_id, check_id);
        assert_eq!(replayed.outcome, Outcome::Failed);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn verify_connection_names_the_identity_it_used_and_never_falls_back_to_metadata() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;

        let metadata_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&metadata_hits);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://{addr}");
        let id_payload = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "email": "operator@northwind.example"
            }))
            .unwrap(),
        );
        let fake_id_token = format!("hdr.{id_payload}.sig");

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits);
                let id_tok = fake_id_token.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (content_type, body) = if path == "/metadata/token" {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (
                            "application/json",
                            r#"{"access_token":"meta-verify-tok"}"#.to_owned(),
                        )
                    } else if path == "/metadata/email" {
                        (
                            "text/plain",
                            "vm-default@northwind-ops.iam.gserviceaccount.com".to_owned(),
                        )
                    } else if path == "/oauth2/token" {
                        (
                            "application/json",
                            serde_json::json!({
                                "access_token": "adc-source-tok",
                                "id_token": id_tok,
                            })
                            .to_string(),
                        )
                    } else if path.ends_with(":generateAccessToken") {
                        (
                            "application/json",
                            r#"{"accessToken":"impersonated-verify-tok"}"#.to_owned(),
                        )
                    } else if path.contains("/v3/projects/")
                        && !path.contains(":testIamPermissions")
                    {
                        (
                            "application/json",
                            serde_json::json!({
                                "name": format!("projects/{PROJECT}"),
                                "projectId": PROJECT,
                                "displayName": "Northwind production"
                            })
                            .to_string(),
                        )
                    } else if path.contains(":testIamPermissions") {
                        (
                            "application/json",
                            serde_json::json!({
                                "permissions": crate::google_cloud::rules::permissions_for(
                                    &Scope::Projects(vec![PROJECT.into()]),
                                    &crate::google_cloud::essential_eight::EssentialEightSettings::defaults(),
                                )
                            })
                            .to_string(),
                        )
                    } else {
                        ("application/json", "{}".to_owned())
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let target_sa = "oc-reader@northwind-ops.iam.gserviceaccount.com";

        // 1. Impersonate without USE_HOST_IDENTITY and no ADC file never calls metadata.
        let missing_adc = dir.path().join("missing-adc.json");
        let adc_only_cfg = Arc::new(Config {
            workspace: workspace.clone(),
            scope: Scope::Projects(vec![PROJECT.into()]),
            credentials: Credentials::Impersonate {
                service_account: target_sa.into(),
            },
            parameters: Parameters::default(),
        });
        let missing_resp = crate::google_cloud::auth::scope_adc_path(
            Some(missing_adc),
            crate::google_cloud::auth::scope_metadata_urls(
                format!("{origin}/metadata/token"),
                format!("{origin}/metadata/email"),
                crate::route_guard_app::serving(
                    &state.access,
                    axum::http::Method::POST,
                    "/connectors/google-cloud/verify",
                    crate::google_cloud::routes::verify_with_origin(
                        &state,
                        Some(Extension(adc_only_cfg.clone())),
                        &operator,
                        &origin,
                    ),
                ),
            ),
        )
        .await
        .unwrap()
        .0;
        let missing_json = serde_json::to_value(&missing_resp).unwrap();
        assert_eq!(missing_json["credential"], "unreadable");
        assert!(missing_json.get("identity").is_none());
        assert_eq!(metadata_hits.load(Ordering::SeqCst), 0);

        // 2. Impersonate with an ADC file names both target and source identities.
        let adc_file = dir.path().join("adc.json");
        std::fs::write(
            &adc_file,
            serde_json::json!({
                "type": "authorized_user",
                "client_id": "client-id",
                "client_secret": "client-secret",
                "refresh_token": "refresh-token"
            })
            .to_string(),
        )
        .unwrap();
        let adc_resp = crate::google_cloud::auth::scope_adc_path(
            Some(adc_file),
            crate::google_cloud::auth::scope_token_uri(
                format!("{origin}/oauth2/token"),
                crate::google_cloud::auth::scope_iam_credentials(
                    format!("{origin}/v1/projects/-/serviceAccounts"),
                    crate::route_guard_app::serving(
                        &state.access,
                        axum::http::Method::POST,
                        "/connectors/google-cloud/verify",
                        crate::google_cloud::routes::verify_with_origin(
                            &state,
                            Some(Extension(adc_only_cfg)),
                            &operator,
                            &origin,
                        ),
                    ),
                ),
            ),
        )
        .await
        .unwrap()
        .0;
        let adc_json = serde_json::to_value(&adc_resp).unwrap();
        assert_eq!(adc_json["credential"], "accepted");
        assert_eq!(adc_json["identity"], target_sa);
        assert_eq!(adc_json["sourceIdentity"], "operator@northwind.example");
        assert!(!adc_json.to_string().contains("impersonated-verify-tok"));
        assert!(!adc_json.to_string().contains("adc-source-tok"));

        // 3. Explicit HostImpersonate uses metadata and names both target and host identities.
        let host_impersonate_cfg = Arc::new(Config {
            workspace: workspace.clone(),
            scope: Scope::Projects(vec![PROJECT.into()]),
            credentials: Credentials::HostImpersonate {
                service_account: target_sa.into(),
            },
            parameters: Parameters::default(),
        });
        let host_imp_resp = crate::google_cloud::auth::scope_metadata_urls(
            format!("{origin}/metadata/token"),
            format!("{origin}/metadata/email"),
            crate::google_cloud::auth::scope_iam_credentials(
                format!("{origin}/v1/projects/-/serviceAccounts"),
                crate::route_guard_app::serving(
                    &state.access,
                    axum::http::Method::POST,
                    "/connectors/google-cloud/verify",
                    crate::google_cloud::routes::verify_with_origin(
                        &state,
                        Some(Extension(host_impersonate_cfg)),
                        &operator,
                        &origin,
                    ),
                ),
            ),
        )
        .await
        .unwrap()
        .0;
        let host_imp_json = serde_json::to_value(&host_imp_resp).unwrap();
        assert_eq!(host_imp_json["credential"], "accepted");
        assert_eq!(host_imp_json["identity"], target_sa);
        assert_eq!(
            host_imp_json["sourceIdentity"],
            "vm-default@northwind-ops.iam.gserviceaccount.com"
        );

        // 4. Explicit HostIdentity uses metadata directly and names the host identity.
        let host_direct_cfg = Arc::new(Config {
            workspace: workspace.clone(),
            scope: Scope::Projects(vec![PROJECT.into()]),
            credentials: Credentials::HostIdentity,
            parameters: Parameters::default(),
        });
        let host_direct_resp = crate::google_cloud::auth::scope_metadata_urls(
            format!("{origin}/metadata/token"),
            format!("{origin}/metadata/email"),
            crate::route_guard_app::serving(
                &state.access,
                axum::http::Method::POST,
                "/connectors/google-cloud/verify",
                crate::google_cloud::routes::verify_with_origin(
                    &state,
                    Some(Extension(host_direct_cfg)),
                    &operator,
                    &origin,
                ),
            ),
        )
        .await
        .unwrap()
        .0;
        let host_direct_json = serde_json::to_value(&host_direct_resp).unwrap();
        assert_eq!(host_direct_json["credential"], "accepted");
        assert_eq!(
            host_direct_json["identity"],
            "vm-default@northwind-ops.iam.gserviceaccount.com"
        );
        assert!(host_direct_json.get("sourceIdentity").is_none());

        // 5. KeyFile names the key file's client_email.
        let pem = super::fake_google::rsa_private_key_pem();
        let key_file = dir.path().join("sa-key.json");
        let token_url = format!("{origin}/oauth2/token");
        super::fake_google::write_service_account_key(&key_file, &pem, Some(&token_url));
        let key_cfg = Arc::new(Config {
            workspace,
            scope: Scope::Projects(vec![PROJECT.into()]),
            credentials: Credentials::KeyFile(key_file),
            parameters: Parameters::default(),
        });
        let key_resp = crate::route_guard_app::serving(
            &state.access,
            axum::http::Method::POST,
            "/connectors/google-cloud/verify",
            crate::google_cloud::routes::verify_with_origin(
                &state,
                Some(Extension(key_cfg)),
                &operator,
                &origin,
            ),
        )
        .await
        .unwrap()
        .0;
        let key_json = serde_json::to_value(&key_resp).unwrap();
        assert_eq!(key_json["credential"], "accepted");
        assert_eq!(
            key_json["identity"],
            super::fake_google::SENTINEL_CLIENT_EMAIL
        );
        assert!(key_json.get("sourceIdentity").is_none());

        server.abort();
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn get_connection_reports_credential_source_and_service_account_for_each_mode() {
        let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
        let state = app_state(&pool);
        let workspace = access::random_token().unwrap();
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let target_sa = "oc-reader@northwind-ops.iam.gserviceaccount.com";

        let cases = [
            (
                Credentials::Impersonate {
                    service_account: target_sa.into(),
                },
                "application_default",
                Some(target_sa),
            ),
            (
                Credentials::HostImpersonate {
                    service_account: target_sa.into(),
                },
                "host_identity",
                Some(target_sa),
            ),
            (Credentials::HostIdentity, "host_identity", None),
            (
                Credentials::KeyFile("/run/secrets/gcp.json".into()),
                "key_file",
                None,
            ),
        ];

        for (credentials, expected_source, expected_sa) in cases {
            let config = Arc::new(Config {
                workspace: workspace.clone(),
                scope: Scope::Projects(vec![PROJECT.into()]),
                credentials,
                parameters: Parameters::default(),
            });
            let view = shown(&state, &config, &operator).await;
            assert_eq!(view["configured"], true);
            assert_eq!(view["credentialSource"], expected_source);
            assert_eq!(
                view["serviceAccount"].as_str(),
                expected_sa,
                "credentialSource={expected_source}"
            );
        }
    }
}
