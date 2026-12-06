//! Reads one project's resources for the shipped tests, and the projects in scope.

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use serde_json::{Value, json};

use super::{
    Parameters, Scope,
    essential_eight::classify_app_control_event,
    essential_eight_constants::{
        LOGGING_ENTRIES_MAX_PAGE_SIZE, extract_zone, hours_to_seconds, normalize_enum_upper,
        normalize_token_lower,
    },
    source::{
        APP_ENGINE, BACKUP_DR, CLOUD_FUNCTIONS, COMPUTE, CONTAINER, Fetch, IAM, LOGGING, Listing,
        OS_CONFIG, RESOURCE_MANAGER, Request, SECURITY_CENTER, SERVICE_USAGE, SQL_ADMIN, STORAGE,
        SourceError, TokenScope, WEB_SECURITY_SCANNER, list_aggregated, list_all, list_post_until,
    },
};

/// Allow policy version 3 returns conditional bindings as they are.
const POLICY_VERSION: u8 = 3;

/// Security Command Center v2 AIP-160 query filter for active, unmuted vulnerability findings.
pub(crate) const SCC_VULNERABILITY_FILTER_QUERY: &str = "filter=state%3D%22ACTIVE%22%20AND%20NOT%20mute%3D%22MUTED%22%20AND%20findingClass%3D%22VULNERABILITY%22";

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

impl Snapshot {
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
    let Some(window_secs) = hours_to_seconds(i64::from(window_hours)) else {
        return Listing::default();
    };
    // Query and compare against one fixed window [cutoff, window_end] anchored at the run's
    // reference time (whole-second RFC 3339 bounds). Entries written while the run is in progress
    // (after `window_end`) fall outside this window rather than being "future".
    let Some(window_end) = DateTime::from_timestamp(now.timestamp(), 0) else {
        return Listing::default();
    };
    let Some(delta) = TimeDelta::try_seconds(window_secs) else {
        return Listing::default();
    };
    let Some(cutoff) = window_end.checked_sub_signed(delta) else {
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
    project: Project,
    ancestors_read: &mut AncestorPolicies,
    parameters: &Parameters,
    now: DateTime<Utc>,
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

    // Cloud Logging sinks and opt-in application control events.
    let logging_sinks = list_all(
        fetch,
        &format!("{LOGGING}/projects/{id}/sinks"),
        "sinks",
        TokenScope::Platform,
    )
    .await;
    let logging_app_control_entries =
        collect_app_control_log_entries(fetch, &id, parameters.app_control_log_window_hours, now)
            .await;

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

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use chrono::TimeZone;

    use super::*;
    use crate::{
        connector_contract::{CheckResult, CoverageState, Outcome},
        google_cloud::rules::{self, CLOUD_LOGGING_APP_CONTROL_EVENTS},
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
            ancestors: None,
        }
    }

    fn log_window_params(hours: u32) -> Parameters {
        Parameters {
            app_control_log_window_hours: Some(hours),
            ..Parameters::default()
        }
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
        let params = log_window_params(24);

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
            &params,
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

        let at_start = rules::results(&snap, &params, started_at, started_at);
        assert_eq!(
            log_rule_outcome(&at_start),
            (Outcome::Passed, CoverageState::Complete),
            "in-progress entries must not trigger false InsufficientEvidence as future timestamps"
        );

        let at_finish = rules::results(&snap, &params, started_at, finished_at);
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
        let params = log_window_params(24);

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
            &params,
            started_at,
        )
        .await;

        assert!(
            snap.logging_app_control_entries.items.is_empty(),
            "entries written between run start and collection are outside the fixed window"
        );

        let results = rules::results(&snap, &params, started_at, finished_at);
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
            &params,
            started_at,
        )
        .await;
        let malformed_results = rules::results(&malformed_snap, &params, started_at, finished_at);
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
        let params = log_window_params(24);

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
            &params,
            started_at,
        )
        .await;

        let results = rules::results(&snap, &params, started_at, finished_at);
        assert_eq!(
            log_rule_outcome(&results),
            (Outcome::Passed, CoverageState::Complete),
            "entries in [started_at - window, started_at] must pass after finished_at"
        );
    }
}
