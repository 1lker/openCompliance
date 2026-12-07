//! Optional Microsoft Entra ID group membership resolution for Azure RBAC rules (IAN-445).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    future::Future,
    pin::Pin,
};

use super::source::SourceError;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Whether an Entra ID / Microsoft Graph read error is tenant-wide or token-wide and should stop
/// remaining group lookups within one run (HTTP 403, 401, 429). Per-object failures such as 404
/// NotFound do not stop lookups for other groups.
pub fn stops_remaining_lookups(error: SourceError) -> bool {
    matches!(
        error,
        SourceError::PermissionDenied | SourceError::CredentialExpired | SourceError::RateLimited
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupMemberKind {
    User,
    ServicePrincipal,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMember {
    pub id: String,
    pub kind: GroupMemberKind,
    pub display_name: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupResolutionError {
    /// Microsoft Entra ID is not configured for this workspace.
    EntraNotConfigured,
    /// Microsoft Entra ID is disconnected on the Connectors screen.
    EntraDisconnected,
    /// Microsoft Entra ID is configured for a different tenant than the Azure subscription.
    DifferentTenant,
    /// Reading the group's members through Entra ID failed.
    ReadFailed(SourceError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMembers {
    pub members: Vec<GroupMember>,
    pub error: Option<GroupResolutionError>,
}

impl GroupMembers {
    pub fn resolved(members: Vec<GroupMember>) -> Self {
        Self {
            members,
            error: None,
        }
    }

    pub fn failed(error: GroupResolutionError) -> Self {
        Self {
            members: Vec::new(),
            error: Some(error),
        }
    }
}

/// Per-run Microsoft Entra ID group lookup session. Holds any HTTP client, OAuth token, cached
/// group memberships, and tenant-wide or token-wide abort state across every subscription in
/// one run.
pub trait GroupSession: Send {
    /// Resolves transitive members for each valid group object ID in `group_ids`, reusing any
    /// cached results and OAuth token from earlier subscriptions in this run and stopping
    /// remaining lookups after a tenant-wide or token-wide failure (403, 401, 429).
    fn resolve_groups<'a>(
        &'a mut self,
        group_ids: &'a [String],
    ) -> BoxFuture<'a, BTreeMap<String, GroupMembers>>;
}

/// Resolves transitive members of Microsoft Entra ID groups using the workspace's connected
/// Microsoft Entra ID connector. Provided by the API router so `open-compliance-azure` never
/// depends on sibling crate `open-compliance-entra`.
pub trait GroupDirectory: Send + Sync {
    /// Tenant ID the Entra connector is configured for, if configured for `workspace`.
    fn tenant_for(&self, workspace: &str) -> Option<&str>;

    /// Resolves transitive members for each valid group object ID in `group_ids`.
    fn resolve_groups<'a>(
        &'a self,
        workspace: &'a str,
        group_ids: &'a [String],
    ) -> BoxFuture<'a, BTreeMap<String, GroupMembers>>;

    /// Starts a per-run lookup session for `workspace` that caches resolved group memberships and
    /// short-circuits remaining lookups after a tenant-wide or token-wide failure across
    /// subscriptions in one run. Implementations that acquire OAuth tokens override this to reuse
    /// one HTTP client and token across the run.
    fn open_session<'a>(&'a self, workspace: &'a str) -> Box<dyn GroupSession + 'a> {
        Box::new(CachingGroupSession::new(self, workspace))
    }
}

struct CachingGroupSession<'a, D: GroupDirectory + ?Sized> {
    directory: &'a D,
    workspace: &'a str,
    cache: BTreeMap<String, GroupMembers>,
    aborted: Option<SourceError>,
}

impl<'a, D: GroupDirectory + ?Sized> CachingGroupSession<'a, D> {
    fn new(directory: &'a D, workspace: &'a str) -> Self {
        Self {
            directory,
            workspace,
            cache: BTreeMap::new(),
            aborted: None,
        }
    }
}

impl<D: GroupDirectory + ?Sized> GroupSession for CachingGroupSession<'_, D> {
    fn resolve_groups<'a>(
        &'a mut self,
        group_ids: &'a [String],
    ) -> BoxFuture<'a, BTreeMap<String, GroupMembers>> {
        Box::pin(async move {
            let mut result = BTreeMap::new();
            let mut missing = Vec::new();
            let mut seen_missing = BTreeSet::new();
            for raw_id in group_ids {
                let id = raw_id.trim().to_ascii_lowercase();
                if let Some(cached) = self.cache.get(&id) {
                    result.insert(id, cached.clone());
                } else if let Some(err) = self.aborted {
                    result.insert(
                        id,
                        GroupMembers::failed(GroupResolutionError::ReadFailed(err)),
                    );
                } else if seen_missing.insert(id.clone()) {
                    missing.push(id);
                }
            }
            if !missing.is_empty() {
                let mut fetched: BTreeMap<String, GroupMembers> = self
                    .directory
                    .resolve_groups(self.workspace, &missing)
                    .await
                    .into_iter()
                    .map(|(key, value)| (key.trim().to_ascii_lowercase(), value))
                    .collect();
                for id in missing {
                    if let Some(err) = self.aborted {
                        let members = fetched.remove(&id).unwrap_or_else(|| {
                            GroupMembers::failed(GroupResolutionError::ReadFailed(err))
                        });
                        if members.error.is_none() || !members.members.is_empty() {
                            self.cache.insert(id.clone(), members.clone());
                        }
                        result.insert(id, members);
                        continue;
                    }
                    let members = fetched.remove(&id).unwrap_or_else(|| {
                        GroupMembers::failed(GroupResolutionError::ReadFailed(
                            SourceError::Unavailable,
                        ))
                    });
                    if let Some(GroupResolutionError::ReadFailed(err)) = members.error
                        && stops_remaining_lookups(err)
                    {
                        self.aborted = Some(err);
                        if !members.members.is_empty() {
                            self.cache.insert(id.clone(), members.clone());
                        }
                    } else {
                        self.cache.insert(id.clone(), members.clone());
                    }
                    result.insert(id, members);
                }
            }
            result
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) enum GroupContext<'a> {
    NotConfigured,
    Disconnected,
    Connected {
        directory: &'a dyn GroupDirectory,
        workspace: &'a str,
    },
}

/// Per-run Microsoft Entra ID group resolver shared across all subscriptions in a single run.
pub(crate) struct GroupRun<'a> {
    context: GroupContext<'a>,
    session: Option<Box<dyn GroupSession + 'a>>,
}

impl<'a> GroupRun<'a> {
    pub(crate) fn new(context: GroupContext<'a>) -> Self {
        Self {
            context,
            session: None,
        }
    }

    /// Resolves `group_ids` for one subscription belonging to `tenant`, reusing the per-run Entra
    /// session (HTTP client, OAuth token, cached group memberships, and tenant-wide or token-wide
    /// failure state) across every subscription in the run.
    pub(crate) async fn resolve_for_subscription(
        &mut self,
        tenant: &str,
        group_ids: &BTreeSet<String>,
    ) -> HashMap<String, GroupMembers> {
        let mut entra_group_members = HashMap::new();
        if group_ids.is_empty() {
            return entra_group_members;
        }
        match self.context {
            GroupContext::NotConfigured => {
                for group_id in group_ids {
                    entra_group_members.insert(
                        group_id.clone(),
                        GroupMembers::failed(GroupResolutionError::EntraNotConfigured),
                    );
                }
            }
            GroupContext::Disconnected => {
                for group_id in group_ids {
                    entra_group_members.insert(
                        group_id.clone(),
                        GroupMembers::failed(GroupResolutionError::EntraDisconnected),
                    );
                }
            }
            GroupContext::Connected {
                directory,
                workspace,
            } => match directory.tenant_for(workspace) {
                None => {
                    for group_id in group_ids {
                        entra_group_members.insert(
                            group_id.clone(),
                            GroupMembers::failed(GroupResolutionError::EntraNotConfigured),
                        );
                    }
                }
                Some(entra_tenant) if !entra_tenant.eq_ignore_ascii_case(tenant) => {
                    for group_id in group_ids {
                        entra_group_members.insert(
                            group_id.clone(),
                            GroupMembers::failed(GroupResolutionError::DifferentTenant),
                        );
                    }
                }
                Some(_) => {
                    let mut valid_ids = Vec::new();
                    for group_id in group_ids {
                        if super::valid_guid(group_id) {
                            valid_ids.push(group_id.clone());
                        } else {
                            entra_group_members.insert(
                                group_id.clone(),
                                GroupMembers::failed(GroupResolutionError::ReadFailed(
                                    SourceError::Unavailable,
                                )),
                            );
                        }
                    }
                    if !valid_ids.is_empty() {
                        let session = self
                            .session
                            .get_or_insert_with(|| directory.open_session(workspace));
                        let mut resolved: HashMap<String, GroupMembers> = session
                            .resolve_groups(&valid_ids)
                            .await
                            .into_iter()
                            .map(|(key, value)| (key.trim().to_ascii_lowercase(), value))
                            .collect();
                        for group_id in valid_ids {
                            let members = resolved.remove(&group_id).unwrap_or_else(|| {
                                GroupMembers::failed(GroupResolutionError::ReadFailed(
                                    SourceError::Unavailable,
                                ))
                            });
                            entra_group_members.insert(group_id, members);
                        }
                    }
                }
            },
        }
        entra_group_members
    }
}
