//! Reads one project's resources for the shipped tests, and the projects in scope.

use std::collections::HashMap;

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
    /// The folders and the organization above the project, nearest first, when the
    /// organization walk found it. Empty for configured projects: their inherited policies
    /// are not read.
    pub(crate) ancestors: Option<Vec<String>>,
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

/// Everything the shipped tests read in one project.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Snapshot {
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
pub(crate) struct AncestorPolicies {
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

pub(crate) async fn snapshot(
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
    }
}
