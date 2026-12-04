//! Reads one project's resources for the shipped tests, and the projects in scope.

use serde_json::{Value, json};

use super::{
    Scope,
    source::{
        COMPUTE, Fetch, IAM, Listing, RESOURCE_MANAGER, Request, SQL_ADMIN, STORAGE, SourceError,
        TokenScope, list_all,
    },
};

/// Allow policy version 3 returns conditional bindings as they are.
const POLICY_VERSION: u8 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Project {
    pub(crate) id: String,
    pub(crate) name: String,
}

/// The projects a run reads, and whether the organization walk could list all of them.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Projects {
    pub(crate) projects: Vec<Project>,
    pub(crate) gaps: Vec<SourceError>,
}

fn project(value: &Value) -> Option<Project> {
    let id = value["projectId"].as_str()?.to_owned();
    let name = value["displayName"]
        .as_str()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or(&id)
        .to_owned();
    Some(Project { id, name })
}

/// The configured projects with the name Google shows for each (the ID when the project
/// cannot be read), or every active project under the organization: the walk starts at the
/// organization and lists the projects and folders of each parent, as Resource Manager
/// lists only direct children.
pub(crate) async fn projects(fetch: &impl Fetch, scope: &Scope) -> Projects {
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
                });
            }
        }
        Scope::Organization(organization) => {
            let mut parents = vec![format!("organizations/{organization}")];
            while let Some(parent) = parents.pop() {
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
                        .filter_map(project),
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
                        .filter_map(|item| item["name"].as_str().map(str::to_owned)),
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

/// Everything the shipped tests read in one project.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Snapshot {
    pub(crate) project: Project,
    pub(crate) iam_policy: Result<Value, SourceError>,
    pub(crate) service_accounts: Listing,
    pub(crate) keys: Vec<ServiceAccountKey>,
    pub(crate) key_gaps: Vec<SourceError>,
    pub(crate) buckets: Listing,
    pub(crate) bucket_policies: Vec<BucketPolicy>,
    pub(crate) networks: Listing,
    pub(crate) firewalls: Listing,
    pub(crate) sql_instances: Listing,
}

pub(crate) async fn snapshot(fetch: &impl Fetch, project: Project) -> Snapshot {
    let id = project.id.clone();
    let iam_policy = fetch
        .fetch(Request::Read {
            url: format!("{RESOURCE_MANAGER}/projects/{id}:getIamPolicy"),
            body: json!({ "options": { "requestedPolicyVersion": POLICY_VERSION } }),
            scope: TokenScope::ReadOnly,
        })
        .await;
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
    Snapshot {
        project,
        iam_policy,
        service_accounts,
        keys,
        key_gaps,
        buckets,
        bucket_policies,
        networks,
        firewalls,
        sql_instances,
    }
}
