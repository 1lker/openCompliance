//! Reads one project's resources for the shipped tests, and the projects in scope.

use std::collections::{BTreeSet, HashMap};

use serde_json::{Value, json};

use super::{
    Scope,
    essential_eight_constants::{LOGGING_ENTRIES_MAX_PAGE_SIZE, extract_zone},
    source::{
        APP_ENGINE, BACKUP_DR, CLOUD_FUNCTIONS, COMPUTE, CONTAINER, Fetch, IAM, LOGGING, Listing,
        OS_CONFIG, RESOURCE_MANAGER, Request, SECURITY_CENTER, SERVICE_USAGE, SQL_ADMIN, STORAGE,
        SourceError, TokenScope, WEB_SECURITY_SCANNER, list_aggregated, list_all, list_post,
    },
};

/// Allow policy version 3 returns conditional bindings as they are.
const POLICY_VERSION: u8 = 3;

/// Security Command Center v2 AIP-160 query filter for active, unmuted vulnerability findings.
pub(crate) const SCC_VULNERABILITY_FILTER_QUERY: &str = "filter=state%3D%22ACTIVE%22%20AND%20NOT%20mute%3D%22MUTED%22%20AND%20findingClass%3D%22VULNERABILITY%22";

/// Cloud Logging v2 filter targeting application control channels (Windows CodeIntegrity /
/// AppLocker via Ops Agent, or Linux fapolicyd / auditd). No recency timestamp is embedded here:
/// the lookback window comes strictly from operator configuration.
pub(crate) const APP_CONTROL_LOG_FILTER: &str =
    "logName:(Microsoft-Windows-CodeIntegrity OR Microsoft-Windows-AppLocker OR fapolicyd OR auditd)";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Project {
    pub id: String,
    pub name: String,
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

fn project(value: &Value) -> Option<Project> {
    let id = value["projectId"].as_str()?.to_owned();
    let name = value["displayName"]
        .as_str()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or(&id)
        .to_owned();
    Some(Project {
        id,
        name,
        ancestors: None,
    })
}

/// The configured projects with the name Google shows for each (the ID when the project
/// cannot be read), or every active project under the organization: the walk starts at the
/// organization and lists the projects and folders of each parent, as Resource Manager
/// lists only direct children.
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
                let name = read
                    .ok()
                    .and_then(|value| project(&value))
                    .filter(|project| &project.id == id)
                    .map_or_else(|| id.clone(), |project| project.name);
                result.projects.push(Project {
                    id: id.clone(),
                    name,
                    ancestors: None,
                });
            }
        }
        Scope::Organization(organization) => {
            let root = format!("organizations/{organization}");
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
                result.projects.extend(
                    projects
                        .items
                        .iter()
                        .filter(|item| item["state"].as_str().is_none_or(|state| state == "ACTIVE"))
                        .filter_map(project)
                        .map(|project| Project {
                            ancestors: Some(chain.clone()),
                            ..project
                        }),
                );
                let folders = list_all(
                    fetch,
                    &format!("{RESOURCE_MANAGER}/folders?parent={parent}"),
                    "folders",
                    TokenScope::ReadOnly,
                )
                .await;
                result.gaps.extend(folders.gaps);
                parents.extend(
                    folders
                        .items
                        .iter()
                        .filter(|item| item["state"].as_str().is_none_or(|state| state == "ACTIVE"))
                        .filter_map(|item| item["name"].as_str())
                        .map(|folder| {
                            let mut above = vec![folder.to_owned()];
                            above.extend(chain.iter().cloned());
                            (folder.to_owned(), above)
                        }),
                );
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

/// Validates a provider-returned resource name of the exact form
/// `projects/{project_id}/{collection}/{segment}` so untrusted responses cannot redirect follow-up
/// reads to another project or inject path traversal / query parameters.
fn valid_project_child_resource<'a>(
    raw: &'a str,
    project_id: &str,
    collection: &str,
) -> Option<&'a str> {
    let trimmed = raw.trim();
    let prefix = format!("projects/{project_id}/{collection}/");
    let segment = trimmed.strip_prefix(&prefix)?;
    is_safe_path_segment(segment).then_some(trimmed)
}

pub async fn snapshot(
    fetch: &impl Fetch,
    project: Project,
    ancestors_read: &mut AncestorPolicies,
) -> Snapshot {
    let id = project.id.clone();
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
            .and_then(|raw| valid_project_child_resource(raw, &id, "locations"))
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
        let Some(name) = valid_project_child_resource(raw_name, &id, "scanConfigs") else {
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

    // Cloud Logging sinks and application control events.
    let logging_sinks = list_all(
        fetch,
        &format!("{LOGGING}/projects/{id}/sinks"),
        "sinks",
        TokenScope::Platform,
    )
    .await;
    let logging_app_control_entries = list_post(
        fetch,
        &format!("{LOGGING}/entries:list"),
        &json!({
            "resourceNames": [format!("projects/{id}")],
            "filter": APP_CONTROL_LOG_FILTER,
            "pageSize": LOGGING_ENTRIES_MAX_PAGE_SIZE
        }),
        "entries",
        TokenScope::Platform,
    )
    .await;

    // Online service runtimes (Cloud Functions v2, App Engine, GKE).
    let cloud_functions = list_all(
        fetch,
        &format!("{CLOUD_FUNCTIONS}/projects/{id}/locations/-/functions"),
        "functions",
        TokenScope::Platform,
    )
    .await;
    let app_engine_services = list_all(
        fetch,
        &format!("{APP_ENGINE}/apps/{id}/services"),
        "services",
        TokenScope::Platform,
    )
    .await;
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
    let gke_clusters = list_all(
        fetch,
        &format!("{CONTAINER}/projects/{id}/locations/-/clusters"),
        "clusters",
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
    }
}
