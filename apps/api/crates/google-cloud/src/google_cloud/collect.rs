//! Reads one project's resources for the shipped tests, and the projects in scope.

use std::collections::{BTreeSet, HashMap, hash_map::Entry};

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};

use super::{
    Scope,
    essential_eight::classify_app_control_event,
    essential_eight_constants::{
        LOGGING_ENTRIES_MAX_PAGE_SIZE, extract_zone, log_window_bounds, normalize_enum_upper,
        normalize_token_lower,
    },
    source::{
        APP_ENGINE, BACKUP_DR, BIGQUERY, CLOUD_FUNCTIONS, CLOUD_FUNCTIONS_V1, CLOUD_KMS,
        CLOUD_RUN_V1, CLOUD_RUN_V2, COMPUTE, CONTAINER, ESSENTIAL_CONTACTS, Fetch, IAM, LOGGING,
        Listing, MONITORING, OS_CONFIG, RESOURCE_MANAGER, Request, SECURITY_CENTER,
        SECURITY_CENTER_MANAGEMENT, SERVICE_USAGE, SQL_ADMIN, STORAGE, SourceError, TokenScope,
        WEB_SECURITY_SCANNER, list_aggregated, list_all, list_post_until,
    },
};

/// Allow policy version 3 returns conditional bindings as they are.
const POLICY_VERSION: u8 = 3;

/// Security Command Center v2 AIP-160 query filter for active, unmuted vulnerability findings.
pub(crate) const SCC_VULNERABILITY_FILTER_QUERY: &str = "filter=state%3D%22ACTIVE%22%20AND%20NOT%20mute%3D%22MUTED%22%20AND%20findingClass%3D%22VULNERABILITY%22";

/// Security Command Center v2 AIP-160 query filter for active, unmuted threat findings.
pub(crate) const SCC_THREAT_FILTER_QUERY: &str = "filter=state%3D%22ACTIVE%22%20AND%20NOT%20mute%3D%22MUTED%22%20AND%20findingClass%3D%22THREAT%22";

/// Cloud Logging v2 filter targeting application control channels:
/// - Google Cloud Ops Agent Windows Event Log receiver (`logs/windows_event_log` with
///   `jsonPayload.Channel` matching CodeIntegrity or AppLocker)
/// - Direct/legacy Windows log names and Linux `fapolicyd` / `auditd` logs.
///
/// No recency timestamp is embedded here: [`build_app_control_log_filter`] prepends the
/// fixed-window `timestamp >= ... AND timestamp <= ...` bounds.
pub(crate) const APP_CONTROL_LOG_FILTER: &str = "(logName:(\"Microsoft-Windows-CodeIntegrity\" OR \"Microsoft-Windows-AppLocker\" OR \"fapolicyd\" OR \"auditd\") OR (logName:\"logs/windows_event_log\" AND jsonPayload.Channel:(\"Microsoft-Windows-CodeIntegrity\" OR \"Microsoft-Windows-AppLocker\")))";

pub(crate) fn build_app_control_log_filter(cutoff_rfc3339: &str, upper_rfc3339: &str) -> String {
    format!(
        "timestamp >= \"{cutoff_rfc3339}\" AND timestamp <= \"{upper_rfc3339}\" AND {APP_CONTROL_LOG_FILTER}"
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Project {
    pub id: String,
    pub name: String,
    /// The project's numeric ID from Resource Manager v3 `Project.name`
    /// (`"projects/{project_number}"`), when read in the same run:
    /// https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects#Project
    pub number: Option<String>,
    /// The folders and the organization above the project, nearest first, when the
    /// organization walk found it. Empty for configured projects: their inherited policies
    /// are not read.
    pub ancestors: Option<Vec<String>>,
}

/// The projects a run reads, and whether the organization walk could list all of them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Projects {
    pub projects: Vec<Project>,
    pub gaps: Vec<SourceError>,
}

/// Extracts the numeric project number from Resource Manager v3 `Project.name`
/// (`"projects/{project_number}"`), rejecting non-numeric or malformed values:
/// https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects#Project
fn extract_project_number(value: &Value) -> Option<String> {
    let number = value["name"].as_str()?.trim().strip_prefix("projects/")?;
    (!number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())).then(|| number.to_owned())
}

fn project(value: &Value) -> Option<Project> {
    let id = value["projectId"].as_str()?.trim();
    if !super::valid_project_id(id) {
        return None;
    }
    let id = id.to_owned();
    let name = value["displayName"]
        .as_str()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or(&id)
        .to_owned();
    Some(Project {
        id,
        name,
        number: extract_project_number(value),
        ancestors: None,
    })
}

/// Validates a Cloud Resource Manager v3 `Folder.name` (`"folders/{folder_id}"` with a numeric
/// folder ID) before interpolating it into follow-up `?parent=...`, `:getIamPolicy`, or
/// `:testIamPermissions` URLs:
/// https://cloud.google.com/resource-manager/reference/rest/v3/folders#Folder
fn valid_folder_name(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let folder_id = trimmed.strip_prefix("folders/")?;
    (!folder_id.is_empty() && folder_id.bytes().all(|b| b.is_ascii_digit())).then_some(trimmed)
}

/// The configured projects with the name Google shows for each (the ID when the project
/// cannot be read), or every active project under the organization: the walk starts at the
/// organization and lists the projects and folders of each parent, as Resource Manager
/// lists only direct children.
///
/// Both Resource Manager v3 `projects.get` (`TokenScope::ReadOnly`, `resourcemanager.projects.get`)
/// and `projects.list` (`TokenScope::ReadOnly`, `resourcemanager.projects.list`) return `Project`
/// resources containing `name` (`"projects/{project_number}"`) and `projectId`:
/// https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects/get
/// https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects/list
pub async fn projects(fetch: &impl Fetch, scope: &Scope) -> Projects {
    let mut result = Projects::default();
    match scope {
        Scope::Projects(ids) => {
            for id in ids {
                let read = fetch
                    .fetch(Request::Get {
                        url: format!("{RESOURCE_MANAGER}/projects/{id}"),
                        scope: TokenScope::ReadOnly,
                    })
                    .await;
                let (name, number) = read
                    .ok()
                    .and_then(|value| project(&value))
                    .filter(|project| &project.id == id)
                    .map_or_else(
                        || (id.clone(), None),
                        |project| (project.name, project.number),
                    );
                result.projects.push(Project {
                    id: id.clone(),
                    name,
                    number,
                    ancestors: None,
                });
            }
        }
        Scope::Organization(organization) => {
            let root = format!("organizations/{organization}");
            let mut visited_folders: BTreeSet<String> = BTreeSet::from([root.clone()]);
            let mut parents = vec![(root.clone(), vec![root])];
            while let Some((parent, chain)) = parents.pop() {
                let projects = list_all(
                    fetch,
                    &format!("{RESOURCE_MANAGER}/projects?parent={parent}"),
                    "projects",
                    TokenScope::ReadOnly,
                )
                .await;
                result.gaps.extend(projects.gaps);
                for item in projects
                    .items
                    .iter()
                    .filter(|item| item["state"].as_str().is_none_or(|state| state == "ACTIVE"))
                {
                    match project(item) {
                        Some(project) => result.projects.push(Project {
                            ancestors: Some(chain.clone()),
                            ..project
                        }),
                        None => {
                            if !result.gaps.contains(&SourceError::Unavailable) {
                                result.gaps.push(SourceError::Unavailable);
                            }
                        }
                    }
                }
                let folders = list_all(
                    fetch,
                    &format!("{RESOURCE_MANAGER}/folders?parent={parent}"),
                    "folders",
                    TokenScope::ReadOnly,
                )
                .await;
                result.gaps.extend(folders.gaps);
                let mut seen_children = BTreeSet::new();
                for item in folders
                    .items
                    .iter()
                    .filter(|item| item["state"].as_str().is_none_or(|state| state == "ACTIVE"))
                {
                    let Some(folder) = item["name"].as_str().and_then(valid_folder_name) else {
                        if !result.gaps.contains(&SourceError::Unavailable) {
                            result.gaps.push(SourceError::Unavailable);
                        }
                        continue;
                    };
                    if !seen_children.insert(folder.to_owned()) {
                        continue;
                    }
                    if !visited_folders.insert(folder.to_owned()) {
                        // A folder cycle or duplicate parent edge violates the Resource Manager
                        // tree hierarchy; record a gap and fail closed rather than looping.
                        if !result.gaps.contains(&SourceError::Unavailable) {
                            result.gaps.push(SourceError::Unavailable);
                        }
                        continue;
                    }
                    let mut above = vec![folder.to_owned()];
                    above.extend(chain.iter().cloned());
                    parents.push((folder.to_owned(), above));
                }
            }
            result.projects.sort_by(|a, b| a.id.cmp(&b.id));
            result.projects.dedup_by(|a, b| a.id == b.id);
        }
    }
    result
}

/// A user-managed service account key as listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServiceAccountKey {
    pub(crate) account: String,
    pub(crate) key: String,
    pub(crate) valid_after: Option<String>,
}

/// One bucket's allow policy, or why it could not be read.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct BucketPolicy {
    pub(crate) bucket: String,
    pub(crate) policy: Result<Value, SourceError>,
}

/// The allow policy of a folder or organization a project inherits, or why it could not be
/// read.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct InheritedPolicy {
    /// The resource name, such as `organizations/1234` or `folders/77`.
    pub(crate) resource: String,
    pub(crate) policy: Result<Value, SourceError>,
}

/// Scan runs read for one Web Security Scanner configuration.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ScanConfigRuns {
    pub(crate) scan_config: String,
    pub(crate) runs: Listing,
}

/// One resource's IAM allow policy, or why it could not be read.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ResourcePolicy {
    pub(crate) resource: String,
    pub(crate) policy: Result<Value, SourceError>,
}

/// A read coverage gap recorded against a specific location or parent resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResourceGap {
    pub(crate) resource: String,
    pub(crate) error: SourceError,
}

/// The Cloud Run v2 backing service and IAM policy resolved for a 2nd gen HTTP Cloud Function.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct BackingCloudRunService {
    pub(crate) function: String,
    pub(crate) service_name: String,
    pub(crate) service: Result<Value, SourceError>,
    pub(crate) policy: Result<Value, SourceError>,
}

/// One listed BigQuery dataset entry paired with its full resource metadata (or why it could not
/// be read or validated).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct BigQueryDataset {
    pub(crate) listing_index: usize,
    pub(crate) project_id: Option<String>,
    pub(crate) dataset: Result<Value, SourceError>,
}

/// Everything the shipped tests read in one project.
#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub(crate) project: Project,
    pub(crate) iam_policy: Result<Value, SourceError>,
    /// The allow policy of each folder and the organization above the project, when the
    /// organization walk found it; None when inherited policies are not read.
    pub(crate) inherited_policies: Option<Vec<InheritedPolicy>>,
    pub(crate) service_accounts: Listing,
    pub(crate) keys: Vec<ServiceAccountKey>,
    pub(crate) key_gaps: Vec<SourceError>,
    pub(crate) buckets: Listing,
    pub(crate) bucket_policies: Vec<BucketPolicy>,
    pub(crate) networks: Listing,
    pub(crate) firewalls: Listing,
    pub(crate) sql_instances: Listing,
    // Essential Eight shared project resources.
    pub(crate) backup_vaults: Listing,
    pub(crate) backup_plans: Listing,
    pub(crate) backup_plan_associations: Listing,
    pub(crate) backup_locations: Listing,
    pub(crate) backup_operations: Listing,
    pub(crate) compute_instances: Listing,
    pub(crate) osconfig_vuln_reports: Listing,
    pub(crate) osconfig_inventories: Listing,
    pub(crate) osconfig_policy_assignments: Listing,
    pub(crate) osconfig_policy_reports: Listing,
    pub(crate) enabled_services: Listing,
    pub(crate) web_scanner_configs: Listing,
    pub(crate) web_scanner_runs: Vec<ScanConfigRuns>,
    pub(crate) scc_findings: Listing,
    pub(crate) logging_sinks: Listing,
    pub(crate) logging_app_control_entries: Listing,
    pub(crate) cloud_functions: Listing,
    pub(crate) app_engine_services: Listing,
    pub(crate) app_engine_versions: Listing,
    pub(crate) gke_clusters: Listing,
    // Critical security tests (Cloud Run, Cloud Functions, Cloud KMS, BigQuery).
    pub(crate) cloud_run_locations: Listing,
    pub(crate) cloud_run_services: Listing,
    pub(crate) cloud_run_location_gaps: Vec<ResourceGap>,
    pub(crate) cloud_run_service_policies: Vec<ResourcePolicy>,
    pub(crate) cloud_functions_api_disabled: bool,
    pub(crate) cloud_functions_v1: Listing,
    pub(crate) cloud_function_policies: Vec<ResourcePolicy>,
    pub(crate) cloud_function_backing_services: Vec<BackingCloudRunService>,
    pub(crate) kms_locations: Listing,
    pub(crate) kms_key_rings: Listing,
    pub(crate) kms_key_ring_gaps: Vec<ResourceGap>,
    pub(crate) kms_key_ring_policies: Vec<ResourcePolicy>,
    pub(crate) kms_crypto_keys: Listing,
    pub(crate) kms_crypto_key_gaps: Vec<ResourceGap>,
    pub(crate) kms_crypto_key_policies: Vec<ResourcePolicy>,
    pub(crate) bq_datasets: Listing,
    pub(crate) bq_dataset_details: Vec<BigQueryDataset>,
    // Security operations: Essential Contacts and Security Command Center services.
    /// The contacts Google resolves for the project, its folders and its organization, for
    /// every notification category.
    pub(crate) essential_contacts: Listing,
    /// The project's Security Command Center services with their effective enablement state.
    pub(crate) scc_services: Listing,
    /// Active, unmuted Security Command Center v2 `THREAT` findings.
    pub(crate) scc_threat_findings: Listing,
    /// Cloud Logging sinks of the project's folders and organization (organization scope only).
    pub(crate) ancestor_sinks: Listing,
    /// The project's Cloud Monitoring alert policies.
    pub(crate) alert_policies: Listing,
    /// The project's Cloud Logging log buckets in every location.
    pub(crate) log_buckets: Listing,
}

impl Snapshot {
    /// A snapshot of `project` where every listing is empty and complete, for unit tests.
    #[cfg(test)]
    pub(crate) fn empty(project: Project) -> Self {
        Self {
            project,
            iam_policy: Ok(json!({ "bindings": [] })),
            inherited_policies: None,
            service_accounts: Listing::default(),
            keys: Vec::new(),
            key_gaps: Vec::new(),
            buckets: Listing::default(),
            bucket_policies: Vec::new(),
            networks: Listing::default(),
            firewalls: Listing::default(),
            sql_instances: Listing::default(),
            backup_vaults: Listing::default(),
            backup_plans: Listing::default(),
            backup_plan_associations: Listing::default(),
            backup_locations: Listing::default(),
            backup_operations: Listing::default(),
            compute_instances: Listing::default(),
            osconfig_vuln_reports: Listing::default(),
            osconfig_inventories: Listing::default(),
            osconfig_policy_assignments: Listing::default(),
            osconfig_policy_reports: Listing::default(),
            enabled_services: Listing::default(),
            web_scanner_configs: Listing::default(),
            web_scanner_runs: Vec::new(),
            scc_findings: Listing::default(),
            logging_sinks: Listing::default(),
            logging_app_control_entries: Listing::default(),
            cloud_functions: Listing::default(),
            app_engine_services: Listing::default(),
            app_engine_versions: Listing::default(),
            gke_clusters: Listing::default(),
            cloud_run_locations: Listing::default(),
            cloud_run_services: Listing::default(),
            cloud_run_location_gaps: Vec::new(),
            cloud_run_service_policies: Vec::new(),
            cloud_functions_api_disabled: false,
            cloud_functions_v1: Listing::default(),
            cloud_function_policies: Vec::new(),
            cloud_function_backing_services: Vec::new(),
            kms_locations: Listing::default(),
            kms_key_rings: Listing::default(),
            kms_key_ring_gaps: Vec::new(),
            kms_key_ring_policies: Vec::new(),
            kms_crypto_keys: Listing::default(),
            kms_crypto_key_gaps: Vec::new(),
            kms_crypto_key_policies: Vec::new(),
            bq_datasets: Listing::default(),
            bq_dataset_details: Vec::new(),
            essential_contacts: Listing::default(),
            scc_services: Listing::default(),
            scc_threat_findings: Listing::default(),
            ancestor_sinks: Listing::default(),
            alert_policies: Listing::default(),
            log_buckets: Listing::default(),
        }
    }

    /// Whether the only coverage gap affecting `CLOUD_LOGGING_APP_CONTROL_EVENTS` is a
    /// `PermissionDenied` on the opt-in `logging.logEntries.list` read (while required
    /// `logging.sinks.list` succeeded). Missing opt-in log-reading permission makes only that
    /// test insufficient evidence and never degrades connector health.
    pub(crate) fn only_opt_in_log_entries_denied(&self) -> bool {
        self.logging_sinks.gaps.is_empty()
            && self.logging_app_control_entries.gaps == [SourceError::PermissionDenied]
    }
}

/// The allow policy of a project, folder or organization, by its resource name.
async fn allow_policy(fetch: &impl Fetch, resource: &str) -> Result<Value, SourceError> {
    fetch
        .fetch(Request::Read {
            url: format!("{RESOURCE_MANAGER}/{resource}:getIamPolicy"),
            body: json!({ "options": { "requestedPolicyVersion": POLICY_VERSION } }),
            scope: TokenScope::ReadOnly,
        })
        .await
}

/// The allow policies of the folders and the organization above the projects of one run.
/// Each is read once, however many projects sit below it, so a large organization does not
/// multiply its reads and the chance of being rate limited.
#[derive(Default)]
pub struct AncestorPolicies {
    read: HashMap<String, Result<Value, SourceError>>,
}

impl AncestorPolicies {
    async fn of(&mut self, fetch: &impl Fetch, resource: &str) -> Result<Value, SourceError> {
        if let Some(read) = self.read.get(resource) {
            return read.clone();
        }
        let read = allow_policy(fetch, resource).await;
        self.read.insert(resource.to_owned(), read.clone());
        read
    }
}

fn extend_listing(target: &mut Listing, page: Listing) {
    target.items.extend(page.items);
    for gap in page.gaps {
        if !target.gaps.contains(&gap) {
            target.gaps.push(gap);
        }
    }
    for entry in page.unreachable {
        if !target.unreachable.contains(&entry) {
            target.unreachable.push(entry);
        }
    }
    target.unreachable.sort();
}

/// Validates a single provider-returned path segment before interpolating it into a follow-up
/// Google Cloud REST URL: rejects empty strings, dot segments, path/query/fragment delimiters,
/// percent-encoding tricks, whitespace, and control characters.
fn is_safe_path_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !segment.contains(['/', '\\', '?', '#', '%'])
        && !segment
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
}

/// Identifies the target project by both its configured project ID and (when read from Resource
/// Manager in the same run) its numeric project number.
#[derive(Clone, Copy)]
struct ProjectRef<'a> {
    id: &'a str,
    number: Option<&'a str>,
}

impl ProjectRef<'_> {
    fn matches_project(self, candidate: &str) -> bool {
        candidate == self.id || self.number.is_some_and(|number| candidate == number)
    }

    /// Strips `projects/{id}/` or `projects/{number}/` from a resource name belonging to this
    /// project so project-ID and project-number forms of the same resource compare equal.
    fn relative_resource_path(self, resource: &str) -> Option<&str> {
        let rest = resource.trim().strip_prefix("projects/")?;
        let (project, path) = rest.split_once('/')?;
        self.matches_project(project).then_some(path)
    }

    fn same_resource(self, left: &str, right: &str) -> bool {
        match (
            self.relative_resource_path(left),
            self.relative_resource_path(right),
        ) {
            (Some(a), Some(b)) => a == b,
            _ => left.trim() == right.trim(),
        }
    }
}

/// Validates a provider-returned resource name of the exact form
/// `projects/{project}/{collection}/{segment}` where `{project}` is either the configured project
/// ID or this project's own project number, rejecting foreign projects and path/query injection.
fn valid_project_child_resource<'a>(
    raw: &'a str,
    project: ProjectRef<'_>,
    collection: &str,
) -> Option<&'a str> {
    valid_nested_resource(raw, project, &[collection])
}

fn raw_location_label(item: &Value) -> String {
    item["locationId"]
        .as_str()
        .map(str::trim)
        .filter(|loc| !loc.is_empty())
        .or_else(|| {
            item["name"]
                .as_str()
                .map(str::trim)
                .filter(|name| !name.is_empty())
        })
        .unwrap_or("unknown")
        .to_owned()
}

/// Extracts and validates a location ID from `item["locationId"]` or the suffix of
/// `projects/{project}/locations/{loc}` in `item["name"]`, accepting either the configured
/// project ID or this project's own project number.
fn valid_location_id(item: &Value, project: ProjectRef<'_>) -> Option<String> {
    if let Some(raw_loc) = item["locationId"]
        .as_str()
        .map(str::trim)
        .filter(|loc| !loc.is_empty())
    {
        return is_safe_path_segment(raw_loc).then(|| raw_loc.to_owned());
    }
    let raw_name = item["name"].as_str()?;
    let validated = valid_nested_resource(raw_name, project, &["locations"])?;
    validated.rsplit('/').next().map(str::to_owned)
}

/// Validates a provider-returned nested resource name of the exact form
/// `projects/{project}/{segments[0]}/{val_0}/.../{segments[k]}/{val_k}` where `{project}` is
/// either the configured project ID or this project's own project number (from Resource Manager
/// in the same run), ensuring every variable segment satisfies [`is_safe_path_segment`].
fn valid_nested_resource<'a>(
    raw: &'a str,
    project: ProjectRef<'_>,
    segments: &[&str],
) -> Option<&'a str> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('/');
    if parts.next() != Some("projects") {
        return None;
    }
    let resource_project = parts.next()?;
    if !project.matches_project(resource_project) {
        return None;
    }
    for &collection in segments {
        if parts.next() != Some(collection) {
            return None;
        }
        let value = parts.next()?;
        if !is_safe_path_segment(value) {
            return None;
        }
    }
    parts.next().is_none().then_some(trimmed)
}

fn is_http_function_v2(function: &Value) -> bool {
    !function["eventTrigger"].is_object()
}

fn is_http_function_v1(function: &Value) -> bool {
    function["httpsTrigger"].is_object() || !function["eventTrigger"].is_object()
}

fn is_gen2_function(function: &Value) -> bool {
    let env = function["environment"]
        .as_str()
        .and_then(normalize_enum_upper);
    env.as_deref() == Some("GEN_2")
        || (env.as_deref() != Some("GEN_1") && function["serviceConfig"].is_object())
}

struct CloudRunData {
    locations: Listing,
    services: Listing,
    location_gaps: Vec<ResourceGap>,
    service_policies: Vec<ResourcePolicy>,
}

async fn collect_cloud_run(fetch: &impl Fetch, project: ProjectRef<'_>) -> CloudRunData {
    let id = project.id;
    let locations = list_all(
        fetch,
        &format!("{CLOUD_RUN_V1}/projects/{id}/locations"),
        "locations",
        TokenScope::Platform,
    )
    .await;
    let mut services = Listing::default();
    let mut location_gaps = Vec::new();
    let mut seen_locations = BTreeSet::new();
    for location in &locations.items {
        let Some(loc) = valid_location_id(location, project) else {
            location_gaps.push(ResourceGap {
                resource: raw_location_label(location),
                error: SourceError::Unavailable,
            });
            extend_listing(&mut services, Listing::failed(SourceError::Unavailable));
            continue;
        };
        if !seen_locations.insert(loc.clone()) {
            continue;
        }
        let listed = list_all(
            fetch,
            &format!("{CLOUD_RUN_V2}/projects/{id}/locations/{loc}/services"),
            "services",
            TokenScope::Platform,
        )
        .await;
        for gap in &listed.gaps {
            location_gaps.push(ResourceGap {
                resource: loc.clone(),
                error: *gap,
            });
        }
        extend_listing(&mut services, listed);
    }
    let mut service_policies = Vec::new();
    let mut seen_services = BTreeSet::new();
    for service in &services.items {
        let raw_name = service["name"].as_str().unwrap_or_default();
        let Some(name) = valid_nested_resource(raw_name, project, &["locations", "services"])
        else {
            service_policies.push(ResourcePolicy {
                resource: raw_name.to_owned(),
                policy: Err(SourceError::Unavailable),
            });
            continue;
        };
        let dedup_key = project.relative_resource_path(name).unwrap_or(name);
        if !seen_services.insert(dedup_key.to_owned()) {
            continue;
        }
        let policy = fetch
            .fetch(Request::Get {
                url: format!(
                    "{CLOUD_RUN_V2}/{name}:getIamPolicy?options.requestedPolicyVersion={POLICY_VERSION}"
                ),
                scope: TokenScope::Platform,
            })
            .await;
        service_policies.push(ResourcePolicy {
            resource: name.to_owned(),
            policy,
        });
    }
    CloudRunData {
        locations,
        services,
        location_gaps,
        service_policies,
    }
}

struct CloudFunctionsDetailData {
    v1: Listing,
    policies: Vec<ResourcePolicy>,
    backing_services: Vec<BackingCloudRunService>,
}

async fn collect_cloud_functions_detail(
    fetch: &impl Fetch,
    project: ProjectRef<'_>,
    api_disabled: bool,
    cloud_functions_v2: &Listing,
    cloud_run: &CloudRunData,
) -> CloudFunctionsDetailData {
    let id = project.id;
    let v1 = if api_disabled {
        Listing::failed(SourceError::ApiDisabled)
    } else {
        list_all(
            fetch,
            &format!("{CLOUD_FUNCTIONS_V1}/projects/{id}/locations/-/functions"),
            "functions",
            TokenScope::Platform,
        )
        .await
    };

    let mut policies = Vec::new();
    let mut seen_fn_keys = BTreeSet::new();
    for function in &cloud_functions_v2.items {
        if !is_http_function_v2(function) {
            continue;
        }
        let raw_name = function["name"].as_str().unwrap_or_default();
        let Some(name) = valid_nested_resource(raw_name, project, &["locations", "functions"])
        else {
            policies.push(ResourcePolicy {
                resource: raw_name.to_owned(),
                policy: Err(SourceError::Unavailable),
            });
            continue;
        };
        let dedup_key = project.relative_resource_path(name).unwrap_or(name);
        if !seen_fn_keys.insert(dedup_key.to_owned()) {
            continue;
        }
        // Cloud Functions v2 `projects.locations.functions.getIamPolicy` does not state that it
        // covers 1st gen (`GEN_1`) functions, so read 1st gen IAM policies through the v1 API:
        // https://docs.cloud.google.com/functions/docs/reference/rest/v2/projects.locations.functions/getIamPolicy
        // https://docs.cloud.google.com/functions/docs/reference/rest/v1/projects.locations.functions/getIamPolicy
        let policy_base = if is_gen2_function(function) {
            CLOUD_FUNCTIONS
        } else {
            CLOUD_FUNCTIONS_V1
        };
        let policy = fetch
            .fetch(Request::Get {
                url: format!(
                    "{policy_base}/{name}:getIamPolicy?options.requestedPolicyVersion={POLICY_VERSION}"
                ),
                scope: TokenScope::Platform,
            })
            .await;
        policies.push(ResourcePolicy {
            resource: name.to_owned(),
            policy,
        });
    }
    for function in &v1.items {
        if !is_http_function_v1(function) {
            continue;
        }
        let raw_name = function["name"].as_str().unwrap_or_default();
        let Some(name) = valid_nested_resource(raw_name, project, &["locations", "functions"])
        else {
            policies.push(ResourcePolicy {
                resource: raw_name.to_owned(),
                policy: Err(SourceError::Unavailable),
            });
            continue;
        };
        let dedup_key = project.relative_resource_path(name).unwrap_or(name);
        if !seen_fn_keys.insert(dedup_key.to_owned()) {
            continue;
        }
        let policy = fetch
            .fetch(Request::Get {
                url: format!(
                    "{CLOUD_FUNCTIONS_V1}/{name}:getIamPolicy?options.requestedPolicyVersion={POLICY_VERSION}"
                ),
                scope: TokenScope::Platform,
            })
            .await;
        policies.push(ResourcePolicy {
            resource: name.to_owned(),
            policy,
        });
    }

    let mut backing_services = Vec::new();
    let mut fallback_region_services: HashMap<String, Listing> = HashMap::new();
    let mut seen_backing = BTreeSet::new();
    for function in &cloud_functions_v2.items {
        if !is_http_function_v2(function) || !is_gen2_function(function) {
            continue;
        }
        let raw_fn_name = function["name"].as_str().unwrap_or_default();
        let valid_fn_name =
            valid_nested_resource(raw_fn_name, project, &["locations", "functions"]);
        let fn_name = valid_fn_name.unwrap_or(raw_fn_name).to_owned();
        let raw_svc = function["serviceConfig"]["service"]
            .as_str()
            .unwrap_or_default();
        let Some(svc_name) = valid_nested_resource(raw_svc, project, &["locations", "services"])
        else {
            backing_services.push(BackingCloudRunService {
                function: fn_name,
                service_name: raw_svc.to_owned(),
                service: Err(SourceError::Unavailable),
                policy: Err(SourceError::Unavailable),
            });
            continue;
        };
        // The listing can return the same function more than once, across overlapping pages or
        // under its project ID and its project number. Read a backing service once for each
        // function that names it, so a second read that fails never sits beside a first that
        // succeeded. A repeat that names a different service is still read, and a repeat whose
        // service is missing, malformed or in another project is recorded above, so the test
        // sees every backing service the listing named.
        if let Some(name) = valid_fn_name
            && !seen_backing.insert((
                project.relative_resource_path(name).unwrap_or(name),
                project.relative_resource_path(svc_name).unwrap_or(svc_name),
            ))
        {
            continue;
        }
        let cached_service = cloud_run.services.items.iter().find(|svc| {
            svc["name"]
                .as_str()
                .is_some_and(|name| project.same_resource(name, svc_name))
        });
        let cached_policy = {
            let mut matched_ok: Option<&Result<Value, SourceError>> = None;
            let mut matched_err: Option<&Result<Value, SourceError>> = None;
            for entry in &cloud_run.service_policies {
                if project.same_resource(&entry.resource, svc_name) {
                    if entry.policy.is_err() {
                        matched_err = Some(&entry.policy);
                        break;
                    }
                    matched_ok.get_or_insert(&entry.policy);
                }
            }
            matched_err.or(matched_ok)
        };
        let service = if let Some(svc) = cached_service {
            Ok(svc.clone())
        } else {
            // Cache miss: resolve the backing service via its region's `run.services.list` rather
            // than `run.services.get`. `roles/iam.securityReviewer` grants `run.services.list`
            // (and not `run.services.get`):
            // https://docs.cloud.google.com/iam/docs/roles-permissions/iam
            // https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services/list
            let svc_loc = svc_name.split('/').nth(3).unwrap_or_default();
            let listed = match fallback_region_services.entry(svc_loc.to_owned()) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(slot) => {
                    let listed = list_all(
                        fetch,
                        &format!("{CLOUD_RUN_V2}/projects/{id}/locations/{svc_loc}/services"),
                        "services",
                        TokenScope::Platform,
                    )
                    .await;
                    slot.insert(listed)
                }
            };
            if let Some(found) = listed.items.iter().find(|svc| {
                svc["name"]
                    .as_str()
                    .is_some_and(|name| project.same_resource(name, svc_name))
            }) {
                Ok(found.clone())
            } else if let Some(&gap) = listed.gaps.first() {
                Err(gap)
            } else {
                Err(SourceError::NotFound)
            }
        };
        let policy = if let Some(pol) = cached_policy {
            pol.clone()
        } else {
            fetch
                .fetch(Request::Get {
                    url: format!(
                        "{CLOUD_RUN_V2}/{svc_name}:getIamPolicy?options.requestedPolicyVersion={POLICY_VERSION}"
                    ),
                    scope: TokenScope::Platform,
                })
                .await
        };
        backing_services.push(BackingCloudRunService {
            function: fn_name,
            service_name: svc_name.to_owned(),
            service,
            policy,
        });
    }

    CloudFunctionsDetailData {
        v1,
        policies,
        backing_services,
    }
}

struct KmsData {
    locations: Listing,
    key_rings: Listing,
    key_ring_gaps: Vec<ResourceGap>,
    key_ring_policies: Vec<ResourcePolicy>,
    crypto_keys: Listing,
    crypto_key_gaps: Vec<ResourceGap>,
    crypto_key_policies: Vec<ResourcePolicy>,
}

async fn collect_kms(fetch: &impl Fetch, project: ProjectRef<'_>) -> KmsData {
    let id = project.id;
    let locations = list_all(
        fetch,
        &format!("{CLOUD_KMS}/projects/{id}/locations"),
        "locations",
        TokenScope::Platform,
    )
    .await;
    let mut key_rings = Listing::default();
    let mut key_ring_gaps = Vec::new();
    let mut seen_locations = BTreeSet::new();
    for location in &locations.items {
        let Some(loc) = valid_location_id(location, project) else {
            key_ring_gaps.push(ResourceGap {
                resource: raw_location_label(location),
                error: SourceError::Unavailable,
            });
            extend_listing(&mut key_rings, Listing::failed(SourceError::Unavailable));
            continue;
        };
        if !seen_locations.insert(loc.clone()) {
            continue;
        }
        let listed = list_all(
            fetch,
            &format!("{CLOUD_KMS}/projects/{id}/locations/{loc}/keyRings"),
            "keyRings",
            TokenScope::Platform,
        )
        .await;
        for gap in &listed.gaps {
            key_ring_gaps.push(ResourceGap {
                resource: loc.clone(),
                error: *gap,
            });
        }
        extend_listing(&mut key_rings, listed);
    }
    let mut key_ring_policies = Vec::new();
    let mut crypto_keys = Listing::default();
    let mut crypto_key_gaps = Vec::new();
    let mut seen_key_rings = BTreeSet::new();
    for key_ring in &key_rings.items {
        let raw_name = key_ring["name"].as_str().unwrap_or_default();
        let Some(kr_name) = valid_nested_resource(raw_name, project, &["locations", "keyRings"])
        else {
            key_ring_policies.push(ResourcePolicy {
                resource: raw_name.to_owned(),
                policy: Err(SourceError::Unavailable),
            });
            crypto_key_gaps.push(ResourceGap {
                resource: raw_name.to_owned(),
                error: SourceError::Unavailable,
            });
            extend_listing(&mut crypto_keys, Listing::failed(SourceError::Unavailable));
            continue;
        };
        let dedup_key = project.relative_resource_path(kr_name).unwrap_or(kr_name);
        if !seen_key_rings.insert(dedup_key.to_owned()) {
            continue;
        }
        let policy = fetch
            .fetch(Request::Get {
                url: format!(
                    "{CLOUD_KMS}/{kr_name}:getIamPolicy?options.requestedPolicyVersion={POLICY_VERSION}"
                ),
                scope: TokenScope::Platform,
            })
            .await;
        key_ring_policies.push(ResourcePolicy {
            resource: kr_name.to_owned(),
            policy,
        });
        let listed = list_all(
            fetch,
            &format!("{CLOUD_KMS}/{kr_name}/cryptoKeys"),
            "cryptoKeys",
            TokenScope::Platform,
        )
        .await;
        for gap in &listed.gaps {
            crypto_key_gaps.push(ResourceGap {
                resource: kr_name.to_owned(),
                error: *gap,
            });
        }
        extend_listing(&mut crypto_keys, listed);
    }
    let mut crypto_key_policies = Vec::new();
    let mut seen_crypto_keys = BTreeSet::new();
    for crypto_key in &crypto_keys.items {
        let raw_name = crypto_key["name"].as_str().unwrap_or_default();
        let Some(ck_name) =
            valid_nested_resource(raw_name, project, &["locations", "keyRings", "cryptoKeys"])
        else {
            crypto_key_policies.push(ResourcePolicy {
                resource: raw_name.to_owned(),
                policy: Err(SourceError::Unavailable),
            });
            continue;
        };
        let dedup_key = project.relative_resource_path(ck_name).unwrap_or(ck_name);
        if !seen_crypto_keys.insert(dedup_key.to_owned()) {
            continue;
        }
        let policy = fetch
            .fetch(Request::Get {
                url: format!(
                    "{CLOUD_KMS}/{ck_name}:getIamPolicy?options.requestedPolicyVersion={POLICY_VERSION}"
                ),
                scope: TokenScope::Platform,
            })
            .await;
        crypto_key_policies.push(ResourcePolicy {
            resource: ck_name.to_owned(),
            policy,
        });
    }
    KmsData {
        locations,
        key_rings,
        key_ring_gaps,
        key_ring_policies,
        crypto_keys,
        crypto_key_gaps,
        crypto_key_policies,
    }
}

async fn collect_bigquery(fetch: &impl Fetch, id: &str) -> (Listing, Vec<BigQueryDataset>) {
    // Pass `all=true` so hidden `_`-prefixed datasets are enumerated and inspected.
    // Reference: https://docs.cloud.google.com/bigquery/docs/reference/rest/v2/datasets/list
    // Hidden datasets: https://docs.cloud.google.com/bigquery/docs/datasets#hidden_datasets
    let mut datasets = list_all(
        fetch,
        &format!("{BIGQUERY}/projects/{id}/datasets?all=true"),
        "datasets",
        TokenScope::ReadOnly,
    )
    .await;
    // BigQuery v2 datasets.list requires no IAM permission and silently omits every dataset on
    // which the caller lacks bigquery.datasets.get. Probe project-level bigquery.datasets.get so
    // a missing roles/bigquery.metadataViewer binding never produces a false pass on an empty list.
    // Reference: https://docs.cloud.google.com/bigquery/docs/reference/rest/v2/datasets/list
    if !datasets.gaps.iter().any(|gap| {
        matches!(
            gap,
            SourceError::ApiDisabled | SourceError::Unauthenticated | SourceError::PermissionDenied
        )
    }) {
        match fetch
            .fetch(Request::Read {
                url: format!("{RESOURCE_MANAGER}/projects/{id}:testIamPermissions"),
                body: json!({ "permissions": ["bigquery.datasets.get"] }),
                scope: TokenScope::ReadOnly,
            })
            .await
        {
            Ok(granted) => {
                let has_get = granted["permissions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|p| p.as_str() == Some("bigquery.datasets.get"));
                if !has_get && !datasets.gaps.contains(&SourceError::PermissionDenied) {
                    datasets.gaps.push(SourceError::PermissionDenied);
                }
            }
            Err(error) => {
                if !datasets.gaps.contains(&error) {
                    datasets.gaps.push(error);
                }
            }
        }
    }
    let mut details = Vec::with_capacity(datasets.items.len());
    for (listing_index, item) in datasets.items.iter().enumerate() {
        let raw_id = item["datasetReference"]["datasetId"]
            .as_str()
            .map(str::trim)
            .unwrap_or_default();
        let project_id = item["datasetReference"]["projectId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        // BigQuery `DatasetReference.projectId` and `Dataset.id` (`projectId:datasetId`) use the
        // alphanumeric project ID, not the numeric project number.
        // Reference: https://docs.cloud.google.com/bigquery/docs/reference/rest/v2/datasets#DatasetReference
        let ref_project_ok = match &item["datasetReference"]["projectId"] {
            Value::Null => true,
            Value::String(project) => project.trim() == id,
            _ => false,
        };
        let qualified_id_project_ok = match &item["id"] {
            Value::Null => true,
            Value::String(qualified) => qualified
                .trim()
                .split_once(':')
                .is_none_or(|(project, _)| project.trim() == id),
            _ => false,
        };
        if !ref_project_ok || !qualified_id_project_ok || !is_safe_path_segment(raw_id) {
            details.push(BigQueryDataset {
                listing_index,
                project_id,
                dataset: Err(SourceError::Unavailable),
            });
            continue;
        }
        // Request `accessPolicyVersion=3` (matching `POLICY_VERSION` on other IAM reads) so
        // BigQuery returns full IAM `condition` objects instead of omitting conditions and
        // appending `_with_conditionalbinding_<hash>` to `role`.
        // Reference: https://docs.cloud.google.com/bigquery/docs/reference/rest/v2/datasets/get
        let dataset = fetch
            .fetch(Request::Get {
                url: format!(
                    "{BIGQUERY}/projects/{id}/datasets/{raw_id}?accessPolicyVersion={POLICY_VERSION}"
                ),
                scope: TokenScope::ReadOnly,
            })
            .await;
        details.push(BigQueryDataset {
            listing_index,
            project_id,
            dataset,
        });
    }
    (datasets, details)
}

fn service_is_enabled(enabled_services: &Listing, service_host: &str) -> bool {
    let target = service_host.to_ascii_lowercase();
    let suffix = format!("/services/{target}");
    enabled_services.items.iter().any(|service| {
        let name_match = service["name"]
            .as_str()
            .and_then(normalize_token_lower)
            .is_some_and(|name| name == target || name.ends_with(&suffix))
            || service["config"]["name"]
                .as_str()
                .and_then(normalize_token_lower)
                .is_some_and(|name| name == target);
        let state_ok = service["state"]
            .as_str()
            .and_then(normalize_enum_upper)
            .is_none_or(|state| state == "ENABLED");
        name_match && state_ok
    })
}

async fn collect_app_control_log_entries(
    fetch: &impl Fetch,
    project_id: &str,
    window_hours: Option<u32>,
    now: DateTime<Utc>,
) -> Listing {
    let Some(window_hours) = window_hours else {
        return Listing::default();
    };
    // Query and compare against one fixed window [cutoff, window_end] anchored at the run's
    // reference time (whole-second RFC 3339 bounds, clamped to Unix epoch for large windows).
    // Entries written while the run is in progress (after `window_end`) fall outside this window
    // rather than being "future".
    let Some((cutoff, window_end)) = log_window_bounds(now, window_hours) else {
        return Listing::default();
    };
    let cutoff_rfc3339 = cutoff.to_rfc3339_opts(SecondsFormat::Secs, true);
    let upper_rfc3339 = window_end.to_rfc3339_opts(SecondsFormat::Secs, true);
    let base_body = json!({
        "resourceNames": [format!("projects/{project_id}")],
        "filter": build_app_control_log_filter(&cutoff_rfc3339, &upper_rfc3339),
        "orderBy": "timestamp desc",
        "pageSize": LOGGING_ENTRIES_MAX_PAGE_SIZE,
    });

    let mut saw_allowed = false;
    let mut saw_blocked = false;
    let mut saw_invalid_timestamp = false;
    let mut saw_any_entry = false;

    list_post_until(
        fetch,
        &format!("{LOGGING}/entries:list"),
        &base_body,
        "entries",
        TokenScope::Platform,
        |items, retained| {
            for entry in items {
                let parsed = entry["timestamp"]
                    .as_str()
                    .and_then(|ts| DateTime::parse_from_rfc3339(ts.trim()).ok())
                    .map(|ts| ts.with_timezone(&Utc));
                match parsed {
                    Some(timestamp) => {
                        if !(cutoff..=window_end).contains(&timestamp) {
                            continue;
                        }
                        let (allowed, blocked) = classify_app_control_event(entry);
                        let mut keep = false;
                        if allowed && !saw_allowed {
                            saw_allowed = true;
                            keep = true;
                        }
                        if blocked && !saw_blocked {
                            saw_blocked = true;
                            keep = true;
                        }
                        if keep || (!saw_any_entry && retained.is_empty()) {
                            retained.push(entry.clone());
                        }
                        saw_any_entry = true;
                    }
                    None => {
                        if !saw_invalid_timestamp {
                            saw_invalid_timestamp = true;
                            retained.push(entry.clone());
                        }
                        saw_any_entry = true;
                    }
                }
            }
            saw_allowed && saw_blocked
        },
    )
    .await
}

pub async fn snapshot(
    fetch: &impl Fetch,
    mut project: Project,
    ancestors_read: &mut AncestorPolicies,
    app_control_log_window_hours: Option<u32>,
    now: DateTime<Utc>,
) -> Snapshot {
    let id = project.id.clone();
    // Resolve this project's numeric ID from Resource Manager v3 `projects.get` when it was not
    // already populated by `collect::projects` in the same run, so nested resource names under
    // either `projects/{project_id}` or `projects/{project_number}` are accepted while foreign
    // projects are rejected:
    // https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects/get
    // https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects#Project
    if project.number.is_none()
        && let Ok(value) = fetch
            .fetch(Request::Get {
                url: format!("{RESOURCE_MANAGER}/projects/{id}"),
                scope: TokenScope::ReadOnly,
            })
            .await
        && let Some(resolved) = self::project(&value).filter(|resolved| resolved.id == id)
    {
        project.number = resolved.number;
    }
    let project_ref = ProjectRef {
        id: &id,
        number: project.number.as_deref(),
    };
    let iam_policy = allow_policy(fetch, &format!("projects/{id}")).await;
    let mut inherited_policies = None;
    if let Some(ancestors) = &project.ancestors {
        let mut policies = Vec::new();
        for resource in ancestors {
            policies.push(InheritedPolicy {
                resource: resource.clone(),
                policy: ancestors_read.of(fetch, resource).await,
            });
        }
        inherited_policies = Some(policies);
    }
    let service_accounts = list_all(
        fetch,
        &format!("{IAM}/projects/{id}/serviceAccounts"),
        "accounts",
        TokenScope::Platform,
    )
    .await;
    let mut keys = Vec::new();
    let mut key_gaps = Vec::new();
    for account in &service_accounts.items {
        let Some(email) = account["email"].as_str() else {
            continue;
        };
        match fetch
            .fetch(Request::Get {
                url: format!(
                    "{IAM}/projects/{id}/serviceAccounts/{email}/keys?keyTypes=USER_MANAGED"
                ),
                scope: TokenScope::Platform,
            })
            .await
        {
            Ok(listed) => keys.extend(listed["keys"].as_array().into_iter().flatten().filter_map(
                |key| {
                    Some(ServiceAccountKey {
                        account: email.to_owned(),
                        key: key["name"]
                            .as_str()?
                            .rsplit('/')
                            .next()
                            .unwrap_or_default()
                            .to_owned(),
                        valid_after: key["validAfterTime"].as_str().map(str::to_owned),
                    })
                },
            )),
            Err(error) => key_gaps.push(error),
        }
    }
    let buckets = list_all(
        fetch,
        &format!("{STORAGE}/b?project={id}&projection=full"),
        "items",
        TokenScope::ReadOnly,
    )
    .await;
    let mut bucket_policies = Vec::new();
    for bucket in &buckets.items {
        let Some(name) = bucket["name"].as_str() else {
            continue;
        };
        let policy = fetch
            .fetch(Request::Get {
                url: format!(
                    "{STORAGE}/b/{name}/iam?optionsRequestedPolicyVersion={POLICY_VERSION}"
                ),
                scope: TokenScope::ReadOnly,
            })
            .await;
        bucket_policies.push(BucketPolicy {
            bucket: name.to_owned(),
            policy,
        });
    }
    let networks = list_all(
        fetch,
        &format!("{COMPUTE}/projects/{id}/global/networks"),
        "items",
        TokenScope::ReadOnly,
    )
    .await;
    let firewalls = list_all(
        fetch,
        &format!("{COMPUTE}/projects/{id}/global/firewalls"),
        "items",
        TokenScope::ReadOnly,
    )
    .await;
    let sql_instances = list_all(
        fetch,
        &format!("{SQL_ADMIN}/projects/{id}/instances"),
        "items",
        TokenScope::Platform,
    )
    .await;

    // Backup and DR (E8-RB: vaults, plans, associations, locations & restore operations).
    let backup_vaults = list_all(
        fetch,
        &format!("{BACKUP_DR}/projects/{id}/locations/-/backupVaults"),
        "backupVaults",
        TokenScope::Platform,
    )
    .await;
    let backup_plans = list_all(
        fetch,
        &format!("{BACKUP_DR}/projects/{id}/locations/-/backupPlans"),
        "backupPlans",
        TokenScope::Platform,
    )
    .await;
    let backup_plan_associations = list_all(
        fetch,
        &format!("{BACKUP_DR}/projects/{id}/locations/-/backupPlanAssociations"),
        "backupPlanAssociations",
        TokenScope::Platform,
    )
    .await;
    let backup_locations = list_all(
        fetch,
        &format!("{BACKUP_DR}/projects/{id}/locations"),
        "locations",
        TokenScope::Platform,
    )
    .await;
    let mut backup_operations = Listing::default();
    for location in &backup_locations.items {
        let Some(name) = location["name"]
            .as_str()
            .and_then(|raw| valid_project_child_resource(raw, project_ref, "locations"))
        else {
            extend_listing(
                &mut backup_operations,
                Listing::failed(SourceError::Unavailable),
            );
            continue;
        };
        let listed = list_all(
            fetch,
            &format!("{BACKUP_DR}/{name}/operations"),
            "operations",
            TokenScope::Platform,
        )
        .await;
        extend_listing(&mut backup_operations, listed);
    }

    // Compute Engine instances + zone-scoped OS Config VM Manager reads.
    let compute_instances = list_aggregated(
        fetch,
        &format!("{COMPUTE}/projects/{id}/aggregated/instances"),
        "instances",
        TokenScope::ReadOnly,
    )
    .await;
    let mut active_zones: BTreeSet<String> = BTreeSet::new();
    let mut osconfig_vuln_reports = Listing::default();
    let mut osconfig_inventories = Listing::default();
    let mut osconfig_policy_assignments = Listing::default();
    let mut osconfig_policy_reports = Listing::default();
    for instance in &compute_instances.items {
        match instance["zone"]
            .as_str()
            .and_then(extract_zone)
            .filter(|zone| is_safe_path_segment(zone))
        {
            Some(zone) => {
                active_zones.insert(zone);
            }
            None => {
                for listing in [
                    &mut osconfig_vuln_reports,
                    &mut osconfig_inventories,
                    &mut osconfig_policy_assignments,
                    &mut osconfig_policy_reports,
                ] {
                    extend_listing(listing, Listing::failed(SourceError::Unavailable));
                }
            }
        }
    }
    for zone in &active_zones {
        extend_listing(
            &mut osconfig_vuln_reports,
            list_all(
                fetch,
                &format!(
                    "{OS_CONFIG}/projects/{id}/locations/{zone}/instances/-/vulnerabilityReports"
                ),
                "vulnerabilityReports",
                TokenScope::Platform,
            )
            .await,
        );
        extend_listing(
            &mut osconfig_inventories,
            list_all(
                fetch,
                &format!(
                    "{OS_CONFIG}/projects/{id}/locations/{zone}/instances/-/inventories?view=FULL"
                ),
                "inventories",
                TokenScope::Platform,
            )
            .await,
        );
        extend_listing(
            &mut osconfig_policy_assignments,
            list_all(
                fetch,
                &format!("{OS_CONFIG}/projects/{id}/locations/{zone}/osPolicyAssignments"),
                "osPolicyAssignments",
                TokenScope::Platform,
            )
            .await,
        );
        extend_listing(
            &mut osconfig_policy_reports,
            list_all(
                fetch,
                &format!("{OS_CONFIG}/projects/{id}/locations/{zone}/instances/-/osPolicyAssignments/-/reports"),
                "osPolicyAssignmentReports",
                TokenScope::Platform,
            )
            .await,
        );
    }

    // Vulnerability scanning cadence (Service Usage + Web Security Scanner).
    let enabled_services = list_all(
        fetch,
        &format!("{SERVICE_USAGE}/projects/{id}/services?filter=state:ENABLED"),
        "services",
        TokenScope::Platform,
    )
    .await;
    let web_scanner_configs = list_all(
        fetch,
        &format!("{WEB_SECURITY_SCANNER}/projects/{id}/scanConfigs"),
        "scanConfigs",
        TokenScope::Platform,
    )
    .await;
    let mut web_scanner_runs = Vec::new();
    for config in &web_scanner_configs.items {
        let raw_name = config["name"].as_str().unwrap_or_default();
        let Some(name) = valid_project_child_resource(raw_name, project_ref, "scanConfigs") else {
            web_scanner_runs.push(ScanConfigRuns {
                scan_config: raw_name.to_owned(),
                runs: Listing::failed(SourceError::Unavailable),
            });
            continue;
        };
        let runs = list_all(
            fetch,
            &format!("{WEB_SECURITY_SCANNER}/{name}/scanRuns"),
            "scanRuns",
            TokenScope::Platform,
        )
        .await;
        web_scanner_runs.push(ScanConfigRuns {
            scan_config: name.to_owned(),
            runs,
        });
    }

    // Security Command Center v2 vulnerability findings.
    let scc_findings = list_all(
        fetch,
        &format!("{SECURITY_CENTER}/projects/{id}/sources/-/locations/-/findings?{SCC_VULNERABILITY_FILTER_QUERY}"),
        "listFindingsResults",
        TokenScope::Platform,
    )
    .await;

    // Cloud Logging sinks and opt-in application control events.
    let logging_sinks = list_all(
        fetch,
        &format!("{LOGGING}/projects/{id}/sinks"),
        "sinks",
        TokenScope::Platform,
    )
    .await;
    let logging_app_control_entries =
        collect_app_control_log_entries(fetch, &id, app_control_log_window_hours, now).await;

    // Online service runtimes (Cloud Functions v2, App Engine, GKE).
    // When Service Usage returned a complete enabled-services listing, skip disabled optional
    // runtime APIs rather than generating false coverage gaps.
    let services_readable = enabled_services.gaps.is_empty();
    let should_query_service = |service_host: &str| {
        !services_readable || service_is_enabled(&enabled_services, service_host)
    };
    let cloud_functions = if should_query_service("cloudfunctions.googleapis.com") {
        list_all(
            fetch,
            &format!("{CLOUD_FUNCTIONS}/projects/{id}/locations/-/functions"),
            "functions",
            TokenScope::Platform,
        )
        .await
    } else {
        Listing::default()
    };
    let app_engine_services = if should_query_service("appengine.googleapis.com") {
        let listed = list_all(
            fetch,
            &format!("{APP_ENGINE}/apps/{id}/services"),
            "services",
            TokenScope::Platform,
        )
        .await;
        // Projects without an initialized App Engine app return 404 NotFound for
        // `apps/{id}/services`; treat that initial 404 as zero services, not a coverage gap.
        if listed.items.is_empty() && listed.gaps == [SourceError::NotFound] {
            Listing::default()
        } else {
            listed
        }
    } else {
        Listing::default()
    };
    let mut app_engine_versions = Listing::default();
    for service in &app_engine_services.items {
        let service_id = service["id"]
            .as_str()
            .map(str::trim)
            .filter(|service_id| is_safe_path_segment(service_id))
            .or_else(|| {
                service["name"]
                    .as_str()
                    .and_then(|raw| raw.trim().strip_prefix(&format!("apps/{id}/services/")))
                    .filter(|service_id| is_safe_path_segment(service_id))
            });
        let Some(service_id) = service_id else {
            extend_listing(
                &mut app_engine_versions,
                Listing::failed(SourceError::Unavailable),
            );
            continue;
        };
        extend_listing(
            &mut app_engine_versions,
            list_all(
                fetch,
                &format!("{APP_ENGINE}/apps/{id}/services/{service_id}/versions"),
                "versions",
                TokenScope::Platform,
            )
            .await,
        );
    }
    let gke_clusters = if should_query_service("container.googleapis.com") {
        list_all(
            fetch,
            &format!("{CONTAINER}/projects/{id}/locations/-/clusters"),
            "clusters",
            TokenScope::Platform,
        )
        .await
    } else {
        Listing::default()
    };

    // Cloud Run (always queried so disabled APIs surface ApiDisabled / InsufficientEvidence).
    let cloud_run = collect_cloud_run(fetch, project_ref).await;

    // Cloud Functions (v1 cross-check, HTTP function IAM policies, 2nd gen backing services).
    let cloud_functions_api_disabled = services_readable
        && !service_is_enabled(&enabled_services, "cloudfunctions.googleapis.com");
    let cloud_functions_detail = collect_cloud_functions_detail(
        fetch,
        project_ref,
        cloud_functions_api_disabled,
        &cloud_functions,
        &cloud_run,
    )
    .await;

    // Cloud KMS (locations, key rings, crypto keys, and IAM policies).
    let kms = collect_kms(fetch, project_ref).await;

    // BigQuery (datasets and per-dataset details).
    let (bq_datasets, bq_dataset_details) = collect_bigquery(fetch, &id).await;

    // Essential Contacts resolved for the project, including the contacts of its folders and
    // organization. `projects.contacts.compute` names the project by its number, and passing
    // `ALL` returns contacts subscribed to any category:
    // https://docs.cloud.google.com/resource-manager/docs/reference/essentialcontacts/rest/v1/projects.contacts/compute
    let essential_contacts = match project.number.as_deref() {
        Some(number) => list_all(
            fetch,
            &format!(
                "{ESSENTIAL_CONTACTS}/projects/{number}/contacts:compute?notificationCategories=ALL"
            ),
            "contacts",
            TokenScope::Platform,
        )
        .await,
        None => Listing::failed(SourceError::NotFound),
    };

    // Security Command Center services and their effective enablement state:
    // https://docs.cloud.google.com/security-command-center/docs/reference/security-center-management/rest/v1/projects.locations.securityCenterServices/list
    let scc_services = list_all(
        fetch,
        &format!(
            "{SECURITY_CENTER_MANAGEMENT}/projects/{id}/locations/global/securityCenterServices"
        ),
        "securityCenterServices",
        TokenScope::Platform,
    )
    .await;

    // Security Command Center v2 threat findings from Event, VM, and Container Threat Detection.
    let scc_threat_findings = list_all(
        fetch,
        &format!(
            "{SECURITY_CENTER}/projects/{id}/sources/-/locations/-/findings?{SCC_THREAT_FILTER_QUERY}"
        ),
        "listFindingsResults",
        TokenScope::Platform,
    )
    .await;

    // Aggregated sinks of the folders and organization above the project:
    // https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/organizations.sinks/list
    let mut ancestor_sinks = Listing::default();
    for ancestor in project.ancestors.iter().flatten() {
        let listing = list_all(
            fetch,
            &format!("{LOGGING}/{ancestor}/sinks"),
            "sinks",
            TokenScope::Platform,
        )
        .await;
        ancestor_sinks.items.extend(listing.items);
        for gap in listing.gaps {
            if !ancestor_sinks.gaps.contains(&gap) {
                ancestor_sinks.gaps.push(gap);
            }
        }
    }

    // Cloud Monitoring alert policies:
    // https://docs.cloud.google.com/monitoring/api/ref_v3/rest/v3/projects.alertPolicies/list
    let alert_policies = list_all(
        fetch,
        &format!("{MONITORING}/projects/{id}/alertPolicies"),
        "alertPolicies",
        TokenScope::Platform,
    )
    .await;

    // Cloud Logging log buckets in every location:
    // https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/projects.locations.buckets/list
    let log_buckets = list_all(
        fetch,
        &format!("{LOGGING}/projects/{id}/locations/-/buckets"),
        "buckets",
        TokenScope::Platform,
    )
    .await;

    Snapshot {
        project,
        iam_policy,
        inherited_policies,
        service_accounts,
        keys,
        key_gaps,
        buckets,
        bucket_policies,
        networks,
        firewalls,
        sql_instances,
        backup_vaults,
        backup_plans,
        backup_plan_associations,
        backup_locations,
        backup_operations,
        compute_instances,
        osconfig_vuln_reports,
        osconfig_inventories,
        osconfig_policy_assignments,
        osconfig_policy_reports,
        enabled_services,
        web_scanner_configs,
        web_scanner_runs,
        scc_findings,
        logging_sinks,
        logging_app_control_entries,
        cloud_functions,
        app_engine_services,
        app_engine_versions,
        gke_clusters,
        cloud_run_locations: cloud_run.locations,
        cloud_run_services: cloud_run.services,
        cloud_run_location_gaps: cloud_run.location_gaps,
        cloud_run_service_policies: cloud_run.service_policies,
        cloud_functions_api_disabled,
        cloud_functions_v1: cloud_functions_detail.v1,
        cloud_function_policies: cloud_functions_detail.policies,
        cloud_function_backing_services: cloud_functions_detail.backing_services,
        kms_locations: kms.locations,
        kms_key_rings: kms.key_rings,
        kms_key_ring_gaps: kms.key_ring_gaps,
        kms_key_ring_policies: kms.key_ring_policies,
        kms_crypto_keys: kms.crypto_keys,
        kms_crypto_key_gaps: kms.crypto_key_gaps,
        kms_crypto_key_policies: kms.crypto_key_policies,
        bq_datasets,
        bq_dataset_details,
        essential_contacts,
        scc_services,
        scc_threat_findings,
        ancestor_sinks,
        alert_policies,
        log_buckets,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use chrono::{TimeDelta, TimeZone};

    use super::*;
    use crate::{
        connector_contract::{CheckResult, CoverageState, Outcome},
        google_cloud::{
            Parameters,
            essential_eight::EssentialEightSettings,
            rules::{self, CLOUD_LOGGING_APP_CONTROL_EVENTS},
        },
    };

    const PROJECT_ID: &str = "northwind-prod-421";

    struct LogFetch {
        entries_pages: HashMap<Option<String>, Value>,
        requests: Mutex<Vec<Request>>,
    }

    impl LogFetch {
        fn new(pages: Vec<(Option<&str>, Value)>) -> Self {
            Self {
                entries_pages: pages
                    .into_iter()
                    .map(|(token, body)| (token.map(str::to_owned), body))
                    .collect(),
                requests: Mutex::new(Vec::new()),
            }
        }

        fn entries_requests(&self) -> Vec<Value> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter_map(|req| match req {
                    Request::Read { url, body, .. } if url.ends_with("/entries:list") => {
                        Some(body.clone())
                    }
                    _ => None,
                })
                .collect()
        }
    }

    impl Fetch for LogFetch {
        async fn fetch(&self, request: Request) -> Result<Value, SourceError> {
            let response = match &request {
                Request::Read { url, body, .. } if url.ends_with("/entries:list") => {
                    let token = body["pageToken"].as_str().map(str::to_owned);
                    Ok(self
                        .entries_pages
                        .get(&token)
                        .cloned()
                        .unwrap_or_else(|| json!({ "entries": [] })))
                }
                Request::Get { url, .. } if url.ends_with("/sinks") => Ok(json!({
                    "sinks": [{
                        "name": "_Default",
                        "disabled": false,
                        "filter": ""
                    }]
                })),
                Request::Get { .. } | Request::Read { .. } => Ok(json!({})),
            };
            self.requests.lock().unwrap().push(request);
            response
        }
    }

    fn test_project() -> Project {
        Project {
            id: PROJECT_ID.to_owned(),
            name: "Northwind production".to_owned(),
            number: None,
            ancestors: None,
        }
    }

    fn log_window_settings(hours: u32) -> EssentialEightSettings {
        EssentialEightSettings::defaults().with_app_control_log_window_hours(hours)
    }

    fn rfc3339(ts: DateTime<Utc>) -> String {
        ts.to_rfc3339_opts(SecondsFormat::Secs, true)
    }

    fn allowed_entry(timestamp: &str) -> Value {
        json!({
            "logName": format!("projects/{PROJECT_ID}/logs/windows_event_log"),
            "timestamp": timestamp,
            "jsonPayload": {
                "Channel": "Microsoft-Windows-AppLocker/EXE and DLL",
                "EventID": 8002
            }
        })
    }

    fn blocked_entry(timestamp: &str) -> Value {
        json!({
            "logName": format!("projects/{PROJECT_ID}/logs/windows_event_log"),
            "timestamp": timestamp,
            "jsonPayload": {
                "Channel": "Microsoft-Windows-CodeIntegrity/Operational",
                "EventID": 3077
            }
        })
    }

    fn log_rule_outcome(results: &[CheckResult]) -> (Outcome, CoverageState) {
        let result = results
            .iter()
            .find(|result| result.collection().rule.id == CLOUD_LOGGING_APP_CONTROL_EVENTS.id)
            .expect("missing cloud-logging-app-control-events result");
        (result.outcome(), result.collection().coverage.state())
    }

    #[tokio::test]
    async fn p2_281_21_entries_list_bounds_fixed_window_and_ignores_in_progress_entries() {
        let started_at = Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();
        let finished_at = started_at + TimeDelta::seconds(15);
        let settings = log_window_settings(24);

        let in_progress_allowed = rfc3339(started_at + TimeDelta::seconds(10));
        let in_progress_blocked = rfc3339(started_at + TimeDelta::seconds(5));
        let window_allowed = rfc3339(started_at - TimeDelta::minutes(10));
        let window_blocked = rfc3339(started_at - TimeDelta::minutes(20));
        let older_allowed = rfc3339(started_at - TimeDelta::hours(2));

        let fetch = LogFetch::new(vec![
            (
                None,
                json!({
                    "entries": [
                        allowed_entry(&in_progress_allowed),
                        blocked_entry(&in_progress_blocked),
                        allowed_entry(&window_allowed),
                        blocked_entry(&window_blocked)
                    ],
                    "nextPageToken": "page-2"
                }),
            ),
            (
                Some("page-2"),
                json!({ "entries": [allowed_entry(&older_allowed)] }),
            ),
        ]);

        let snap = snapshot(
            &fetch,
            test_project(),
            &mut AncestorPolicies::default(),
            settings.app_control_log_window_hours(),
            started_at,
        )
        .await;

        let requests = fetch.entries_requests();
        assert_eq!(
            requests.len(),
            1,
            "entries:list must stop after page 1 once allowed and blocked in-window events are seen"
        );

        let filter = requests[0]["filter"].as_str().unwrap_or_default();
        let expected_cutoff = rfc3339(started_at - TimeDelta::hours(24));
        let expected_upper = rfc3339(started_at);
        let lower_clause = format!("timestamp >= \"{expected_cutoff}\"");
        let upper_clause = format!("timestamp <= \"{expected_upper}\"");
        assert!(
            filter.contains(&lower_clause) && filter.contains(&upper_clause),
            "entries:list filter must bound [{expected_cutoff}, {expected_upper}], got: {filter}"
        );

        assert_eq!(
            snap.logging_app_control_entries.items.len(),
            2,
            "in-progress entries after run start must be outside the fixed window, not retained"
        );
        let retained_post_start = snap.logging_app_control_entries.items.iter().any(|entry| {
            let ts = entry["timestamp"].as_str();
            ts == Some(in_progress_allowed.as_str()) || ts == Some(in_progress_blocked.as_str())
        });
        assert!(
            !retained_post_start,
            "retained snapshot entries must not include entries written after run start"
        );

        let at_start = rules::results_with_settings(
            &snap,
            &Parameters::default(),
            &settings,
            started_at,
            started_at,
        );
        assert_eq!(
            log_rule_outcome(&at_start),
            (Outcome::Passed, CoverageState::Complete),
            "in-progress entries must not trigger false InsufficientEvidence as future timestamps"
        );

        let at_finish = rules::results_with_settings(
            &snap,
            &Parameters::default(),
            &settings,
            started_at,
            finished_at,
        );
        assert_eq!(
            log_rule_outcome(&at_finish),
            (Outcome::Passed, CoverageState::Complete),
            "valid in-window entries must pass when evaluated after collection finishes"
        );
    }

    #[tokio::test]
    async fn p2_281_21_only_in_progress_entries_are_outside_window_not_future_or_partial() {
        let started_at = Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();
        let finished_at = started_at + TimeDelta::seconds(15);
        let settings = log_window_settings(24);

        let in_progress_allowed = rfc3339(started_at + TimeDelta::seconds(10));
        let in_progress_blocked = rfc3339(started_at + TimeDelta::seconds(5));

        let fetch = LogFetch::new(vec![(
            None,
            json!({
                "entries": [
                    allowed_entry(&in_progress_allowed),
                    blocked_entry(&in_progress_blocked)
                ]
            }),
        )]);

        let snap = snapshot(
            &fetch,
            test_project(),
            &mut AncestorPolicies::default(),
            settings.app_control_log_window_hours(),
            started_at,
        )
        .await;

        assert!(
            snap.logging_app_control_entries.items.is_empty(),
            "entries written between run start and collection are outside the fixed window"
        );

        let results = rules::results_with_settings(
            &snap,
            &Parameters::default(),
            &settings,
            started_at,
            finished_at,
        );
        assert_eq!(
            log_rule_outcome(&results),
            (Outcome::Failed, CoverageState::Complete),
            "post-start entries leave zero events in the fixed window, not InsufficientEvidence"
        );

        let malformed_fetch = LogFetch::new(vec![(
            None,
            json!({ "entries": [allowed_entry("not-a-timestamp")] }),
        )]);
        let malformed_snap = snapshot(
            &malformed_fetch,
            test_project(),
            &mut AncestorPolicies::default(),
            settings.app_control_log_window_hours(),
            started_at,
        )
        .await;
        let malformed_results = rules::results_with_settings(
            &malformed_snap,
            &Parameters::default(),
            &settings,
            started_at,
            finished_at,
        );
        assert_eq!(
            log_rule_outcome(&malformed_results),
            (Outcome::InsufficientEvidence, CoverageState::Complete),
            "malformed log entry timestamps must still yield InsufficientEvidence"
        );
    }

    #[tokio::test]
    async fn p2_281_21_rule_evaluation_uses_same_reference_time_as_log_query_window() {
        let started_at = Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();
        let finished_at = started_at + TimeDelta::seconds(15);
        let settings = log_window_settings(24);

        // Inside the fixed window [started_at - 24h, started_at], but older than
        // finished_at - 24h if rule evaluation wrongly used finished_at instead of started_at.
        let near_start = rfc3339(started_at - TimeDelta::hours(24) + TimeDelta::seconds(5));
        let at_window_end = rfc3339(started_at);

        let fetch = LogFetch::new(vec![(
            None,
            json!({
                "entries": [
                    blocked_entry(&at_window_end),
                    allowed_entry(&near_start)
                ]
            }),
        )]);

        let snap = snapshot(
            &fetch,
            test_project(),
            &mut AncestorPolicies::default(),
            settings.app_control_log_window_hours(),
            started_at,
        )
        .await;

        let results = rules::results_with_settings(
            &snap,
            &Parameters::default(),
            &settings,
            started_at,
            finished_at,
        );
        assert_eq!(
            log_rule_outcome(&results),
            (Outcome::Passed, CoverageState::Complete),
            "entries in [started_at - window, started_at] must pass after finished_at"
        );
    }

    #[test]
    fn valid_nested_resource_accepts_project_id_and_own_project_number_and_rejects_foreign() {
        assert_eq!(
            extract_project_number(&json!({ "name": "projects/415104041262" })).as_deref(),
            Some("415104041262")
        );
        assert_eq!(
            extract_project_number(&json!({ "name": "projects/not-a-number" })),
            None
        );
        assert_eq!(
            extract_project_number(&json!({ "name": "folders/415104041262" })),
            None
        );

        let with_number = ProjectRef {
            id: PROJECT_ID,
            number: Some("415104041262"),
        };
        let without_number = ProjectRef {
            id: PROJECT_ID,
            number: None,
        };
        let by_id = format!("projects/{PROJECT_ID}/locations/us-central1/services/api");
        let by_own_num = "projects/415104041262/locations/us-central1/services/api";
        let by_other_id = "projects/other-project/locations/us-central1/services/api";
        let by_other_num = "projects/999999999999/locations/us-central1/services/api";

        assert_eq!(
            valid_nested_resource(&by_id, with_number, &["locations", "services"]),
            Some(by_id.as_str())
        );
        assert_eq!(
            valid_nested_resource(by_own_num, with_number, &["locations", "services"]),
            Some(by_own_num)
        );
        assert!(with_number.same_resource(&by_id, by_own_num));
        assert_eq!(
            valid_nested_resource(by_other_id, with_number, &["locations", "services"]),
            None
        );
        assert_eq!(
            valid_nested_resource(by_other_num, with_number, &["locations", "services"]),
            None
        );
        assert_eq!(
            valid_nested_resource(by_own_num, without_number, &["locations", "services"]),
            None
        );
        assert_eq!(
            valid_location_id(
                &json!({ "name": "projects/415104041262/locations/us-central1" }),
                with_number
            )
            .as_deref(),
            Some("us-central1")
        );
        assert_eq!(
            valid_location_id(
                &json!({ "name": "projects/999999999999/locations/us-central1" }),
                with_number
            ),
            None
        );
    }

    #[test]
    fn valid_folder_name_accepts_numeric_folders_and_rejects_malformed() {
        assert_eq!(valid_folder_name("folders/77"), Some("folders/77"));
        assert_eq!(
            valid_folder_name("  folders/123456789012  "),
            Some("folders/123456789012")
        );
        for bad in [
            "",
            "folders/",
            "folders/abc",
            "folders/77/sub",
            "folders/../organizations/1234",
            "folders/77&extra=1",
            "folders/77?x=1",
            "folders/77#frag",
            "organizations/1234",
        ] {
            assert_eq!(
                valid_folder_name(bad),
                None,
                "expected malformed folder name {bad:?} to be rejected"
            );
        }
    }
}
